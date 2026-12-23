//! Cooperative cancellation support for in-flight HTTP/HTTPS fetches.

use std::collections::BTreeMap;
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg_attr(feature = "net", allow(dead_code))]
const MAX_TRACKED_CANCEL_STREAMS: usize = 64;

#[derive(Debug, Default)]
struct FetchCancellationInner {
    cancelled: AtomicBool,
    #[cfg_attr(feature = "net", allow(dead_code))]
    next_token: AtomicU64,
    active_streams: Mutex<BTreeMap<u64, TcpStream>>,
    #[cfg(feature = "net")]
    notify: tokio::sync::Notify,
}

/// Cooperative cancellation handle for in-flight [`HttpFetcher`](super::HttpFetcher) requests.
///
/// Backed solely by Rust `std` primitives (`AtomicBool`, `AtomicU64`, and a bounded
/// `Mutex<BTreeMap<u64, TcpStream>>`), calling [`Self::cancel`] sets the cancellation flag and
/// invokes [`TcpStream::shutdown`] with [`Shutdown::Both`] on every registered active socket so
/// concurrent stalled reads, writes, or TLS handshakes unblock immediately.
#[derive(Debug, Clone, Default)]
pub struct FetchCancellation {
    inner: Arc<FetchCancellationInner>,
}

impl FetchCancellation {
    /// Creates a new uncancelled [`FetchCancellation`] handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if [`Self::cancel`] has been called on this handle or any clone of it.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Marks the request cancelled and shuts down every currently registered [`TcpStream`] in both
    /// directions so concurrent blocking socket reads/writes unblock immediately.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        #[cfg(feature = "net")]
        self.inner.notify.notify_waiters();
        let streams = {
            let mut guard = match self.inner.active_streams.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            std::mem::take(&mut *guard)
        };
        for (_, stream) in streams {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }

    /// Asynchronously waits until [`Self::cancel`] has been invoked.
    #[cfg(feature = "net")]
    pub(crate) async fn cancelled_async(&self) {
        loop {
            let mut notified = std::pin::pin!(self.inner.notify.notified());
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
            if self.is_cancelled() {
                return;
            }
        }
    }

    /// Registers a cloned handle to `stream` under a monotonically increasing token so
    /// [`Self::cancel`] can shut down all concurrent in-flight sockets immediately.
    ///
    /// Returns `None` (and shuts down `stream`) if cancellation was already requested before
    /// registration completed.
    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(crate) fn register_stream(&self, stream: &TcpStream) -> Option<u64> {
        if self.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
            return None;
        }
        let cloned = stream.try_clone().ok();
        let mut guard = match self.inner.active_streams.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.is_cancelled() {
            let _ = stream.shutdown(Shutdown::Both);
            if let Some(dup) = cloned {
                let _ = dup.shutdown(Shutdown::Both);
            }
            return None;
        }
        let token = self
            .inner
            .next_token
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if let Some(dup) = cloned
            && guard.len() < MAX_TRACKED_CANCEL_STREAMS
        {
            guard.insert(token, dup);
        }
        Some(token)
    }

    /// Removes the registered active [`TcpStream`] handle for `token` once a network hop completes.
    #[cfg_attr(feature = "net", allow(dead_code))]
    pub(crate) fn unregister_stream(&self, token: u64) {
        let mut guard = match self.inner.active_streams.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.remove(&token);
    }
}
