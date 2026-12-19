//! SSRF-safe bounded HTTP/1.1 keep-alive connection pool.
//!
//! Pooled idle connections are keyed by `(scheme, host, port, resolved_ip)` so a socket is only
//! ever checked out after URL policy validation, DNS resolution, and SSRF validation of **every**
//! resolved IP address for the target hop.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::url_util::HttpScheme;

/// Default maximum idle connections retained per `(scheme, host, port, resolved_ip)` key.
pub(super) const DEFAULT_MAX_IDLE_PER_KEY: usize = 4;

/// Default maximum total idle connections retained across all keys in a fetcher.
pub(super) const DEFAULT_MAX_TOTAL_IDLE: usize = 32;

/// Default maximum idle duration before a pooled connection is considered stale and evicted.
pub(super) const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Pool lookup key binding transport scheme, canonical host, port, and validated resolved IP.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct PoolKey {
    pub(super) scheme: HttpScheme,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) resolved_ip: IpAddr,
}

/// An idle keep-alive transport stored in [`ConnectionPool`].
#[cfg_attr(feature = "net", allow(dead_code))]
pub(super) enum PooledTransport {
    /// Plaintext HTTP/1.1 TCP stream.
    Http(TcpStream),
    /// Established Pure-Rust `rustls` TLS session over a TCP stream.
    #[cfg(feature = "net")]
    Https(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

#[cfg_attr(feature = "net", allow(dead_code))]
impl PooledTransport {
    /// Returns a reference to the underlying [`TcpStream`].
    pub(super) fn tcp_stream(&self) -> &TcpStream {
        match self {
            Self::Http(stream) => stream,
            #[cfg(feature = "net")]
            Self::Https(tls_stream) => &tls_stream.sock,
        }
    }

    /// Checks whether the underlying socket is still open and free of unexpected idle bytes
    /// (for plaintext HTTP) using a non-blocking 1-byte `peek`.
    fn is_reusable(&self) -> bool {
        let tcp = self.tcp_stream();
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let mut probe = [0u8; 1];
        let peek_result = tcp.peek(&mut probe);
        let restored = tcp.set_nonblocking(false).is_ok();
        if !restored {
            return false;
        }
        match (self, peek_result) {
            // No unread bytes and peer has not closed the socket -> healthy idle connection.
            (_, Err(err)) if err.kind() == io::ErrorKind::WouldBlock => true,
            // Peer closed the TCP connection (EOF) -> stale socket.
            (_, Ok(0)) => false,
            // Plaintext HTTP socket has unexpected unread/trailing bytes while idle -> discard.
            (Self::Http(_), Ok(_)) => false,
            // TLS socket may have a post-handshake NewSessionTicket record buffered; let rustls
            // process it on next read (and if it is a close_notify, idempotent retry handles it).
            #[cfg(feature = "net")]
            (Self::Https(_), Ok(_)) => true,
            // Any socket error -> discard.
            (_, Err(_)) => false,
        }
    }
}

#[cfg_attr(feature = "net", allow(dead_code))]
struct IdleConnection {
    transport: PooledTransport,
    idle_since: Instant,
    seq: u64,
}

#[cfg_attr(feature = "net", allow(dead_code))]
struct PoolInner {
    queues: HashMap<PoolKey, VecDeque<IdleConnection>>,
    total_idle: usize,
    next_seq: u64,
    max_idle_per_key: usize,
    max_total_idle: usize,
    idle_timeout: Duration,
}

#[cfg_attr(feature = "net", allow(dead_code))]
impl PoolInner {
    fn evict_expired(&mut self, now: Instant) {
        let timeout = self.idle_timeout;
        let mut removed = 0usize;
        self.queues.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|entry| now.saturating_duration_since(entry.idle_since) < timeout);
            removed = removed.saturating_add(before.saturating_sub(queue.len()));
            !queue.is_empty()
        });
        self.total_idle = self.total_idle.saturating_sub(removed);
    }

    fn evict_globally_oldest(&mut self) {
        let oldest_key = self
            .queues
            .iter()
            .filter_map(|(key, queue)| queue.front().map(|entry| (key, entry.seq)))
            .min_by_key(|(_, seq)| *seq)
            .map(|(key, _)| key.clone());

        if let Some(key) = oldest_key {
            let remove_key = if let Some(queue) = self.queues.get_mut(&key) {
                if queue.pop_front().is_some() {
                    self.total_idle = self.total_idle.saturating_sub(1);
                }
                queue.is_empty()
            } else {
                false
            };
            if remove_key {
                self.queues.remove(&key);
            }
        }
    }
}

/// Thread-safe bounded idle HTTP/1.1 keep-alive connection pool.
#[cfg_attr(feature = "net", allow(dead_code))]
pub(super) struct ConnectionPool {
    inner: Mutex<PoolInner>,
}

impl Default for ConnectionPool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(feature = "net", allow(dead_code))]
impl ConnectionPool {
    /// Creates a new [`ConnectionPool`] with default capacity and idle expiration bounds.
    pub(super) fn new() -> Self {
        Self::with_config(
            DEFAULT_MAX_IDLE_PER_KEY,
            DEFAULT_MAX_TOTAL_IDLE,
            DEFAULT_IDLE_TIMEOUT,
        )
    }

    /// Creates a new [`ConnectionPool`] with explicit per-key capacity, total capacity, and idle
    /// expiration duration.
    pub(super) fn with_config(
        max_idle_per_key: usize,
        max_total_idle: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            inner: Mutex::new(PoolInner {
                queues: HashMap::new(),
                total_idle: 0,
                next_seq: 0,
                max_idle_per_key,
                max_total_idle,
                idle_timeout,
            }),
        }
    }

    /// Checks out a live idle pooled transport matching `(scheme, host, port)` and one of the
    /// already-SSRF-validated `validated_addrs`.
    pub(super) fn checkout(
        &self,
        scheme: HttpScheme,
        host: &str,
        port: u16,
        validated_addrs: &[SocketAddr],
    ) -> Option<(PooledTransport, IpAddr)> {
        let now = Instant::now();
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let inner = &mut *guard;
        inner.evict_expired(now);

        for addr in validated_addrs {
            let key = PoolKey {
                scheme,
                host: host.to_owned(),
                port,
                resolved_ip: addr.ip(),
            };
            loop {
                let popped = if let Some(queue) = inner.queues.get_mut(&key) {
                    // LIFO checkout prefers the most recently used (freshest) socket.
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
                    inner.queues.remove(&key);
                }
                let Some(entry) = popped.0 else {
                    break;
                };
                if entry.transport.is_reusable() {
                    return Some((entry.transport, addr.ip()));
                }
            }
        }
        None
    }

    /// Returns a clean, reusable HTTP/1.1 transport to the pool under `key`.
    pub(super) fn checkin(&self, key: PoolKey, transport: PooledTransport) {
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
        inner.evict_expired(now);

        let max_per_key = inner.max_idle_per_key;
        let max_total = inner.max_total_idle;

        if let Some(queue) = inner.queues.get_mut(&key) {
            while queue.len() >= max_per_key {
                if queue.pop_front().is_some() {
                    inner.total_idle = inner.total_idle.saturating_sub(1);
                }
            }
        }

        while inner.total_idle >= max_total {
            inner.evict_globally_oldest();
            if inner.queues.is_empty() {
                break;
            }
        }

        let seq = inner.next_seq;
        inner.next_seq = inner.next_seq.wrapping_add(1);
        inner
            .queues
            .entry(key)
            .or_default()
            .push_back(IdleConnection {
                transport,
                idle_since: now,
                seq,
            });
        inner.total_idle = inner.total_idle.saturating_add(1);
    }

    /// Returns the total number of idle connections currently stored in the pool.
    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.evict_expired(Instant::now());
        guard.total_idle
    }
}
