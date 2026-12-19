//! Safe `hyper` async I/O adapter, header byte budget tracker, and SSRF-pinned HTTP/1.1 + HTTP/2
//! connection pool (`feature = "net"`).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::{http1, http2};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::pool::{
    DEFAULT_IDLE_TIMEOUT, DEFAULT_MAX_IDLE_PER_KEY, DEFAULT_MAX_TOTAL_IDLE, PoolKey,
};
use super::url_util::HttpScheme;

/// Safe `hyper::rt::Executor` backed by `tokio::spawn`.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct TokioExecutor;

impl<F> hyper::rt::Executor<F> for TokioExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// Tracks HTTP/1.1 response header bytes on the wire before `hyper` parses them so strict
/// `HttpFetchLimits::max_header_bytes` budgets (including small test budgets below `hyper`'s
/// 8 KiB internal buffer minimum and oversized status-line reason phrases) are enforced.
#[derive(Debug)]
struct HeaderBudgetState {
    active: bool,
    limit: usize,
    seen_bytes: usize,
    /// Trailing 3 bytes from the previous read chunk to detect `\r\n\r\n` across read boundaries.
    tail: [u8; 3],
    tail_len: usize,
    /// Leading 12 bytes of the current response head to detect `1xx` interim status lines.
    head_prefix: [u8; 12],
    head_prefix_len: usize,
    exceeded: bool,
    received_any_bytes: bool,
}

#[derive(Debug)]
pub(super) struct HeaderBudget {
    state: Mutex<HeaderBudgetState>,
}

impl HeaderBudget {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            state: Mutex::new(HeaderBudgetState {
                active: false,
                limit,
                seen_bytes: 0,
                tail: [0; 3],
                tail_len: 0,
                head_prefix: [0; 12],
                head_prefix_len: 0,
                exceeded: false,
                received_any_bytes: false,
            }),
        }
    }

    pub(super) fn arm(&self, limit: usize) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.active = true;
        guard.limit = limit;
        guard.seen_bytes = 0;
        guard.tail = [0; 3];
        guard.tail_len = 0;
        guard.head_prefix = [0; 12];
        guard.head_prefix_len = 0;
        guard.exceeded = false;
        guard.received_any_bytes = false;
    }

    pub(super) fn is_exceeded(&self) -> bool {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.exceeded
    }

    pub(super) fn received_any_bytes(&self) -> bool {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.received_any_bytes
    }

    fn observe(&self, chunk: &[u8]) -> bool {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !chunk.is_empty() {
            guard.received_any_bytes = true;
        }
        if !guard.active {
            return false;
        }
        let mut idx = 0usize;
        while idx < chunk.len() && guard.active {
            let b = chunk[idx];
            if guard.head_prefix_len < guard.head_prefix.len() {
                let pos = guard.head_prefix_len;
                guard.head_prefix[pos] = b;
                guard.head_prefix_len += 1;
            }
            guard.seen_bytes = guard.seen_bytes.saturating_add(1);
            if guard.seen_bytes > guard.limit {
                guard.exceeded = true;
                guard.active = false;
                return true;
            }

            // Shift into the 4-byte sliding window (`tail[..tail_len]` + `b`) to detect `\r\n\r\n`.
            let matched_end = guard.tail_len == 3
                && guard.tail[0] == b'\r'
                && guard.tail[1] == b'\n'
                && guard.tail[2] == b'\r'
                && b == b'\n';
            if guard.tail_len < 3 {
                let pos = guard.tail_len;
                guard.tail[pos] = b;
                guard.tail_len += 1;
            } else {
                guard.tail[0] = guard.tail[1];
                guard.tail[1] = guard.tail[2];
                guard.tail[2] = b;
            }

            if matched_end {
                let is_interim_1xx = guard.head_prefix_len >= 12
                    && guard.head_prefix.starts_with(b"HTTP/1.")
                    && guard.head_prefix[8] == b' '
                    && guard.head_prefix[9] == b'1'
                    && !(guard.head_prefix[10] == b'0' && guard.head_prefix[11] == b'1');
                if is_interim_1xx {
                    // Reset header budget for the next response head after a 1xx interim response.
                    guard.seen_bytes = 0;
                    guard.tail = [0; 3];
                    guard.tail_len = 0;
                    guard.head_prefix = [0; 12];
                    guard.head_prefix_len = 0;
                } else {
                    guard.active = false;
                }
            }
            idx += 1;
        }
        false
    }
}

/// 100% safe (`#![forbid(unsafe_code)]`) adapter bridging `tokio::io::{AsyncRead, AsyncWrite}`
/// to `hyper::rt::{Read, Write}`.
pub(super) struct TokioIo<T> {
    inner: T,
    header_budget: Option<Arc<HeaderBudget>>,
}

impl<T> TokioIo<T> {
    pub(super) fn new(inner: T) -> Self {
        Self {
            inner,
            header_budget: None,
        }
    }

    pub(super) fn with_budget(inner: T, budget: Arc<HeaderBudget>) -> Self {
        Self {
            inner,
            header_budget: Some(budget),
        }
    }
}

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut scratch = [0u8; 16 * 1024];
        let cap = buf.remaining().min(scratch.len());
        let mut read_buf = ReadBuf::new(&mut scratch[..cap]);
        match Pin::new(&mut this.inner).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled();
                if let Some(ref budget) = this.header_budget
                    && budget.observe(filled)
                {
                    return Poll::Ready(Err(io::Error::other(
                        "HTTP response headers exceeded configured byte limit",
                    )));
                }
                buf.put_slice(filled);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

struct H1PoolEntry {
    sender: http1::SendRequest<Full<Bytes>>,
    budget: Arc<HeaderBudget>,
    idle_since: Instant,
    seq: u64,
}

struct H2PoolEntry {
    sender: http2::SendRequest<Full<Bytes>>,
    idle_since: Instant,
    seq: u64,
}

struct HyperPoolInner {
    h1: HashMap<PoolKey, VecDeque<H1PoolEntry>>,
    h2: HashMap<PoolKey, Vec<H2PoolEntry>>,
    total_idle: usize,
    next_seq: u64,
    max_idle_per_key: usize,
    max_total_idle: usize,
    idle_timeout: Duration,
}

impl HyperPoolInner {
    fn evict_stale(&mut self, now: Instant) {
        let timeout = self.idle_timeout;
        let mut removed = 0usize;
        self.h1.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|entry| {
                !entry.sender.is_closed()
                    && now.saturating_duration_since(entry.idle_since) < timeout
            });
            removed = removed.saturating_add(before.saturating_sub(queue.len()));
            !queue.is_empty()
        });
        self.h2.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|entry| {
                !entry.sender.is_closed()
                    && now.saturating_duration_since(entry.idle_since) < timeout
            });
            removed = removed.saturating_add(before.saturating_sub(entries.len()));
            !entries.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn evict_globally_oldest(&mut self) {
        let oldest_h1 = self
            .h1
            .iter()
            .filter_map(|(k, q)| q.front().map(|e| (k.clone(), e.seq)))
            .min_by_key(|(_, seq)| *seq);
        let oldest_h2 = self
            .h2
            .iter()
            .filter_map(|(k, v)| {
                v.iter()
                    .enumerate()
                    .min_by_key(|(_, e)| e.seq)
                    .map(|(idx, e)| (k.clone(), idx, e.seq))
            })
            .min_by_key(|(_, _, seq)| *seq);

        match (oldest_h1, oldest_h2) {
            (Some((k1, s1)), Some((_, _, s2))) if s1 <= s2 => {
                if let Some(q) = self.h1.get_mut(&k1) {
                    if q.pop_front().is_some() {
                        self.total_idle = self.total_idle.saturating_sub(1);
                    }
                    if q.is_empty() {
                        self.h1.remove(&k1);
                    }
                }
            }
            (Some((k1, _)), None) => {
                if let Some(q) = self.h1.get_mut(&k1) {
                    if q.pop_front().is_some() {
                        self.total_idle = self.total_idle.saturating_sub(1);
                    }
                    if q.is_empty() {
                        self.h1.remove(&k1);
                    }
                }
            }
            (_, Some((k2, idx, _))) => {
                if let Some(v) = self.h2.get_mut(&k2) {
                    if idx < v.len() {
                        v.remove(idx);
                        self.total_idle = self.total_idle.saturating_sub(1);
                    }
                    if v.is_empty() {
                        self.h2.remove(&k2);
                    }
                }
            }
            (None, None) => {}
        }
    }
}

/// Thread-safe SSRF-pinned per-origin connection pool for both HTTP/1.1 keep-alive and
/// HTTP/2 multiplexed `hyper` connections.
pub(super) struct HyperConnectionPool {
    inner: Mutex<HyperPoolInner>,
}

impl HyperConnectionPool {
    pub(super) fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_IDLE_PER_KEY,
            DEFAULT_MAX_TOTAL_IDLE,
            DEFAULT_IDLE_TIMEOUT,
        )
    }

    pub(super) fn with_config(
        max_idle_per_key: usize,
        max_total_idle: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            inner: Mutex::new(HyperPoolInner {
                h1: HashMap::new(),
                h2: HashMap::new(),
                total_idle: 0,
                next_seq: 0,
                max_idle_per_key,
                max_total_idle,
                idle_timeout,
            }),
        }
    }

    pub(super) fn checkout_h2(
        &self,
        scheme: HttpScheme,
        host: &str,
        port: u16,
        validated_addrs: &[SocketAddr],
    ) -> Option<(http2::SendRequest<Full<Bytes>>, IpAddr)> {
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.evict_stale(now);

        for addr in validated_addrs {
            let key = PoolKey {
                scheme,
                host: host.to_owned(),
                port,
                resolved_ip: addr.ip(),
            };
            if let Some(entries) = guard.h2.get_mut(&key)
                && let Some(entry) = entries.iter_mut().find(|e| !e.sender.is_closed())
            {
                entry.idle_since = now;
                return Some((entry.sender.clone(), addr.ip()));
            }
        }
        None
    }

    pub(super) fn checkin_h2(&self, key: PoolKey, sender: http2::SendRequest<Full<Bytes>>) {
        if sender.is_closed() {
            return;
        }
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let inner = &mut *guard;
        if inner.max_idle_per_key == 0 || inner.max_total_idle == 0 || inner.idle_timeout.is_zero()
        {
            return;
        }
        inner.evict_stale(now);

        let max_per_key = inner.max_idle_per_key;
        let max_total = inner.max_total_idle;

        if let Some(entries) = inner.h2.get_mut(&key) {
            while entries.len() >= max_per_key {
                entries.remove(0);
                inner.total_idle = inner.total_idle.saturating_sub(1);
            }
        }
        while inner.total_idle >= max_total {
            inner.evict_globally_oldest();
            if inner.h1.is_empty() && inner.h2.is_empty() {
                break;
            }
        }

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner.h2.entry(key).or_default().push(H2PoolEntry {
            sender,
            idle_since: now,
            seq,
        });
        inner.total_idle = inner.total_idle.saturating_add(1);
    }

    pub(super) fn checkout_h1(
        &self,
        scheme: HttpScheme,
        host: &str,
        port: u16,
        validated_addrs: &[SocketAddr],
    ) -> Option<(http1::SendRequest<Full<Bytes>>, Arc<HeaderBudget>, IpAddr)> {
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let inner = &mut *guard;
        inner.evict_stale(now);

        for addr in validated_addrs {
            let key = PoolKey {
                scheme,
                host: host.to_owned(),
                port,
                resolved_ip: addr.ip(),
            };
            loop {
                let popped = if let Some(queue) = inner.h1.get_mut(&key) {
                    let item = queue.pop_back();
                    if item.is_some() {
                        inner.total_idle = inner.total_idle.saturating_sub(1);
                    }
                    let empty = queue.is_empty();
                    (item, empty)
                } else {
                    (None, false)
                };
                if popped.1 {
                    inner.h1.remove(&key);
                }
                let Some(entry) = popped.0 else {
                    break;
                };
                if !entry.sender.is_closed() {
                    return Some((entry.sender, entry.budget, addr.ip()));
                }
            }
        }
        None
    }

    pub(super) fn checkin_h1(
        &self,
        key: PoolKey,
        sender: http1::SendRequest<Full<Bytes>>,
        budget: Arc<HeaderBudget>,
    ) {
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let inner = &mut *guard;
        if inner.max_idle_per_key == 0 || inner.max_total_idle == 0 || inner.idle_timeout.is_zero()
        {
            return;
        }
        inner.evict_stale(now);

        let max_per_key = inner.max_idle_per_key;
        let max_total = inner.max_total_idle;

        if let Some(queue) = inner.h1.get_mut(&key) {
            while queue.len() >= max_per_key {
                if queue.pop_front().is_some() {
                    inner.total_idle = inner.total_idle.saturating_sub(1);
                }
            }
        }
        while inner.total_idle >= max_total {
            inner.evict_globally_oldest();
            if inner.h1.is_empty() && inner.h2.is_empty() {
                break;
            }
        }

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner.h1.entry(key).or_default().push_back(H1PoolEntry {
            sender,
            budget,
            idle_since: now,
            seq,
        });
        inner.total_idle = inner.total_idle.saturating_add(1);
    }

    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        let timeout = guard.idle_timeout;
        let mut removed = 0usize;
        guard.h1.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|e| now.saturating_duration_since(e.idle_since) < timeout);
            removed = removed.saturating_add(before.saturating_sub(queue.len()));
            !queue.is_empty()
        });
        guard.h2.retain(|_, entries| {
            let before = entries.len();
            entries.retain(|e| now.saturating_duration_since(e.idle_since) < timeout);
            removed = removed.saturating_add(before.saturating_sub(entries.len()));
            !entries.is_empty()
        });
        guard.total_idle = guard.total_idle.saturating_sub(removed);
        guard.total_idle
    }
}
