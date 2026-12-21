//! Cooperative cancellation and deadline-enforced TCP stream wrappers.

use std::io::{self, IoSlice, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::net::{FetchCancellation, HttpFetchError};

#[cfg(not(feature = "net"))]
pub(super) struct ActiveStreamGuard<'a> {
    pub(super) cancellation: Option<(&'a FetchCancellation, u64)>,
}

#[cfg(not(feature = "net"))]
impl Drop for ActiveStreamGuard<'_> {
    fn drop(&mut self) {
        if let Some((cancel, token)) = self.cancellation {
            cancel.unregister_stream(token);
        }
    }
}

/// Maximum socket poll slice used for cooperative cancellation checks when a [`FetchCancellation`]
/// handle is attached.
///
/// On Unix/macOS, [`FetchCancellation::cancel`] also shuts down the active socket immediately via
/// `Shutdown::Both`. On Windows (Winsock), `shutdown()` from another thread does not wake a thread
/// already blocked inside synchronous `recv()`/`send()`, so slicing socket timeouts into short
/// cooperative intervals ensures cancellation unblocks promptly (<200ms) on all platforms while
/// enforcing the overall read/write deadline.
#[cfg_attr(feature = "net", allow(dead_code))]
const CANCELLATION_POLL_SLICE: Duration = Duration::from_millis(25);

/// Minimum non-zero socket timeout slice passed to `set_read_timeout`/`set_write_timeout` so
/// sub-millisecond remaining budgets never become `0` (which Winsock treats as infinite).
#[cfg_attr(feature = "net", allow(dead_code))]
const MIN_POLL_SLICE: Duration = Duration::from_millis(1);

/// Builds the I/O error returned by [`CancellableTcpStream`] when cancellation is observed.
///
/// Must NEVER use [`io::ErrorKind::Interrupted`]: Rust's `std::io` helpers (`Write::write_all`,
/// `Read::read_exact`, `Read::read_to_end`, `BufRead::read_until`) automatically retry
/// `Interrupted` in an unbounded loop, which would spin at 100% CPU forever on cancellation.
#[cfg_attr(feature = "net", allow(dead_code))]
fn cancelled_io_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "HTTP request cancelled")
}

/// Cooperative cancellation & deadline wrapper around [`TcpStream`].
///
/// When `cancellation` is `None`, reads and writes delegate directly to the underlying
/// [`TcpStream`] with its configured timeouts. When `cancellation` is `Some(_)`, socket timeouts
/// are sliced into [`CANCELLATION_POLL_SLICE`] intervals clamped to the remaining hop deadline,
/// retrying `WouldBlock` / `TimedOut` / `Interrupted` until data arrives, cancellation is
/// observed, or the overall deadline expires.
#[cfg_attr(feature = "net", allow(dead_code))]
pub(in crate::net) struct CancellableTcpStream<'a> {
    stream: TcpStream,
    cancellation: Option<&'a FetchCancellation>,
    read_deadline: Option<Instant>,
    write_deadline: Option<Instant>,
    current_read_timeout: Option<Duration>,
    current_write_timeout: Option<Duration>,
}

#[cfg_attr(feature = "net", allow(dead_code))]
impl<'a> CancellableTcpStream<'a> {
    pub(in crate::net) fn new(
        stream: TcpStream,
        cancellation: Option<&'a FetchCancellation>,
        read_timeout: Duration,
        write_timeout: Duration,
    ) -> Self {
        let now = Instant::now();
        Self {
            stream,
            cancellation,
            read_deadline: now.checked_add(read_timeout),
            write_deadline: now.checked_add(write_timeout),
            current_read_timeout: Some(read_timeout),
            current_write_timeout: Some(write_timeout),
        }
    }

    #[cfg(not(feature = "net"))]
    pub(super) fn into_inner(self) -> TcpStream {
        self.stream
    }

    fn is_cancelled(&self) -> bool {
        self.cancellation
            .is_some_and(FetchCancellation::is_cancelled)
    }

    fn next_slice(deadline: Option<Instant>, timeout_msg: &'static str) -> io::Result<Duration> {
        let Some(deadline) = deadline else {
            return Ok(CANCELLATION_POLL_SLICE);
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, timeout_msg));
        }
        Ok(remaining.min(CANCELLATION_POLL_SLICE).max(MIN_POLL_SLICE))
    }

    fn ensure_read_slice(&mut self, slice: Duration) -> io::Result<()> {
        if self.current_read_timeout != Some(slice) {
            if let Err(err) = self.stream.set_read_timeout(Some(slice)) {
                if self.is_cancelled() {
                    return Err(cancelled_io_error());
                }
                return Err(err);
            }
            self.current_read_timeout = Some(slice);
        }
        Ok(())
    }

    fn ensure_write_slice(&mut self, slice: Duration) -> io::Result<()> {
        if self.current_write_timeout != Some(slice) {
            if let Err(err) = self.stream.set_write_timeout(Some(slice)) {
                if self.is_cancelled() {
                    return Err(cancelled_io_error());
                }
                return Err(err);
            }
            self.current_write_timeout = Some(slice);
        }
        Ok(())
    }
}

impl Read for CancellableTcpStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.read(buf);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.read_deadline, "socket read timed out")?;
            self.ensure_read_slice(slice)?;

            match self.stream.read(buf) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.read_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket read timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }
}

impl Write for CancellableTcpStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.write(buf);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.write_deadline, "socket write timed out")?;
            self.ensure_write_slice(slice)?;

            match self.stream.write(buf) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.write_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket write timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.cancellation.is_none() {
            return self.stream.write_vectored(bufs);
        }

        loop {
            if self.is_cancelled() {
                return Err(cancelled_io_error());
            }
            let slice = Self::next_slice(self.write_deadline, "socket write timed out")?;
            self.ensure_write_slice(slice)?;

            match self.stream.write_vectored(bufs) {
                Ok(n) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Ok(n);
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    if let Some(deadline) = self.write_deadline
                        && Instant::now() >= deadline
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "socket write timed out",
                        ));
                    }
                }
                Err(err) => {
                    if self.is_cancelled() {
                        return Err(cancelled_io_error());
                    }
                    return Err(err);
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.is_cancelled() {
            return Err(cancelled_io_error());
        }
        self.stream.flush()
    }
}

pub(super) fn check_cancelled(
    cancellation: Option<&FetchCancellation>,
    redacted_url: &str,
) -> Result<(), HttpFetchError> {
    if cancellation.is_some_and(FetchCancellation::is_cancelled) {
        return Err(HttpFetchError::Cancelled {
            redacted_url: redacted_url.to_owned(),
        });
    }
    Ok(())
}
