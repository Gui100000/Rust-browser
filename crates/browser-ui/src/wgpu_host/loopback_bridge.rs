//! Strictly loopback (`127.0.0.1`) Pure-Rust control bridge for optional detached background mode.
//!
//! When an operator explicitly detaches the desktop window from Settings, the persistent
//! single-use `winit::EventLoop` stays alive while [`LoopbackControlBridge`] accepts local-only
//! `ATTACH`, `SHUTDOWN`, and `PING` commands and forwards [`UiHostCommand::AttachSurface`] or
//! [`UiHostCommand::Shutdown`] through [`WgpuHostProxy`].

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, compiler_fence};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use browser_core::ViewportSize;

use crate::host::{GraphicsStackProfile, UiHostCommand};
use crate::wgpu_host::runner::WgpuHostProxy;

/// Maximum number of bytes accepted for a single control command line on the loopback bridge.
const MAX_CONTROL_LINE_BYTES: usize = 256;
/// Poll interval while waiting for local control connections so [`Drop`] exits promptly.
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Poll interval while reading/writing a non-blocking client stream so [`LoopbackControlBridge::stop`]
/// interrupts slowloris clients within milliseconds.
const CLIENT_IO_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Total per-connection deadline so a slow local client cannot stall the bridge worker thread.
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);
/// Short write deadline for sending compact single-line responses on a non-blocking client stream.
const CLIENT_WRITE_TIMEOUT: Duration = Duration::from_millis(100);

/// Caller-supplied secret token authenticating local TCP commands on [`LoopbackControlBridge`].
///
/// Redacts its value in [`fmt::Debug`] and zeroizes its backing bytes on [`Drop`].
#[derive(Clone)]
pub struct LoopbackBridgeSecret {
    secret: Vec<u8>,
}

impl fmt::Debug for LoopbackBridgeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoopbackBridgeSecret([REDACTED])")
    }
}

impl Drop for LoopbackBridgeSecret {
    fn drop(&mut self) {
        self.secret.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

impl LoopbackBridgeSecret {
    /// Wraps a caller-supplied non-empty secret token.
    ///
    /// Returns `None` if `token` is empty or contains whitespace or ASCII control characters.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            || token.chars().any(char::is_whitespace)
        {
            return None;
        }
        Some(Self {
            secret: token.as_bytes().to_vec(),
        })
    }

    /// Compares two [`LoopbackBridgeSecret`] values in constant time.
    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.secret, &other.secret)
    }

    /// Verifies a candidate token string in constant time without leaking secret bytes.
    #[must_use]
    pub fn verify_token(&self, candidate: &str) -> bool {
        constant_time_eq(&self.secret, candidate.as_bytes())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Local-only loopback TCP control bridge that keeps a detached [`super::WgpuEguiUiHost`]
/// recoverable via authenticated `ATTACH <token>`, `SHUTDOWN <token>`, and `PING <token>`
/// commands without exposing any remote network surface.
pub struct LoopbackControlBridge {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl fmt::Debug for LoopbackControlBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackControlBridge")
            .field("local_addr", &self.local_addr)
            .field("stopped", &self.stop_flag.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl LoopbackControlBridge {
    /// Binds a new authenticated control bridge on an ephemeral `127.0.0.1:0` loopback port.
    ///
    /// # Errors
    /// Returns an [`std::io::Error`] if the loopback listener cannot be bound or the worker thread
    /// cannot be spawned.
    pub fn bind_ephemeral(
        proxy: WgpuHostProxy,
        viewport: ViewportSize,
        stack: GraphicsStackProfile,
        secret: LoopbackBridgeSecret,
    ) -> std::io::Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Self::bind(addr, proxy, viewport, stack, secret)
    }

    /// Binds a new authenticated control bridge to `addr`, failing closed if `addr` is not a
    /// loopback address.
    ///
    /// # Errors
    /// Returns [`std::io::ErrorKind::PermissionDenied`] if `addr.ip()` is not loopback, or any
    /// underlying OS bind/thread-spawn error.
    pub fn bind(
        addr: SocketAddr,
        proxy: WgpuHostProxy,
        viewport: ViewportSize,
        stack: GraphicsStackProfile,
        secret: LoopbackBridgeSecret,
    ) -> std::io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "loopback control bridge refuses to bind to non-loopback address",
            ));
        }
        let listener = TcpListener::bind(addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let worker = thread::Builder::new()
            .name("rust-browser-loopback-bridge".to_owned())
            .spawn(move || {
                run_bridge_loop(&listener, &proxy, viewport, stack, &secret, &thread_stop);
            })?;

        Ok(Self {
            local_addr,
            stop_flag,
            worker: Some(worker),
        })
    }

    /// Returns the bound loopback [`SocketAddr`] (always `127.0.0.1:<port>` or `[::1]:<port>`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Signals the background listener thread to stop and waits for it to exit cleanly.
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for LoopbackControlBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_bridge_loop(
    listener: &TcpListener,
    proxy: &WgpuHostProxy,
    viewport: ViewportSize,
    stack: GraphicsStackProfile,
    secret: &LoopbackBridgeSecret,
    stop_flag: &AtomicBool,
) {
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if !peer_addr.ip().is_loopback() {
                    continue;
                }
                if handle_client_connection(stream, proxy, viewport, stack, secret, stop_flag) {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
}

enum ReadLineOutcome {
    Line(String),
    LineTooLong,
    TimedOut,
    Stopped,
    IoError,
}

fn read_control_line(
    stream: &mut TcpStream,
    stop_flag: &AtomicBool,
    deadline: Instant,
) -> ReadLineOutcome {
    let mut buf = [0u8; MAX_CONTROL_LINE_BYTES + 1];
    let mut len = 0usize;

    loop {
        if stop_flag.load(Ordering::Acquire) {
            return ReadLineOutcome::Stopped;
        }
        let now = Instant::now();
        if now >= deadline {
            return ReadLineOutcome::TimedOut;
        }

        match stream.read(&mut buf[len..]) {
            Ok(0) => {
                if len == 0 {
                    return ReadLineOutcome::IoError;
                }
                // EOF without a terminating newline: reject explicitly before token verification.
                return ReadLineOutcome::LineTooLong;
            }
            Ok(n) => {
                let prev_len = len;
                len += n;
                if let Some(rel_pos) = buf[prev_len..len].iter().position(|&b| b == b'\n') {
                    let newline_idx = prev_len + rel_pos;
                    if newline_idx + 1 > MAX_CONTROL_LINE_BYTES {
                        return ReadLineOutcome::LineTooLong;
                    }
                    return match std::str::from_utf8(&buf[..=newline_idx]) {
                        Ok(line) => ReadLineOutcome::Line(line.to_owned()),
                        Err(_) => ReadLineOutcome::IoError,
                    };
                }
                if len > MAX_CONTROL_LINE_BYTES {
                    return ReadLineOutcome::LineTooLong;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return ReadLineOutcome::TimedOut;
                }
                thread::sleep(remaining.min(CLIENT_IO_POLL_INTERVAL));
            }
            Err(_) => return ReadLineOutcome::IoError,
        }
    }
}

fn write_response(stream: &mut TcpStream, payload: &[u8], stop_flag: &AtomicBool) {
    let deadline = Instant::now() + CLIENT_WRITE_TIMEOUT;
    let mut written = 0usize;

    while written < payload.len() {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match stream.write(&payload[written..]) {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                thread::sleep(remaining.min(CLIENT_IO_POLL_INTERVAL));
            }
            Err(_) => break,
        }
    }

    let _ = stream.shutdown(Shutdown::Write);

    // Drain a small bounded amount of already-buffered unread bytes (non-blocking, zero sleep)
    // so closing the socket after rejecting an oversized line sends a clean FIN rather than RST.
    let mut discard = [0u8; 256];
    for _ in 0..16 {
        match stream.read(&mut discard) {
            Ok(0) => break,
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Handles a single loopback control connection, returning `true` if an authenticated `SHUTDOWN`
/// was processed.
fn handle_client_connection(
    mut stream: TcpStream,
    proxy: &WgpuHostProxy,
    viewport: ViewportSize,
    stack: GraphicsStackProfile,
    secret: &LoopbackBridgeSecret,
    stop_flag: &AtomicBool,
) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }

    let deadline = Instant::now() + CLIENT_IO_TIMEOUT;
    let line = match read_control_line(&mut stream, stop_flag, deadline) {
        ReadLineOutcome::Line(line) => line,
        ReadLineOutcome::LineTooLong => {
            write_response(&mut stream, b"ERR line too long\n", stop_flag);
            return false;
        }
        ReadLineOutcome::TimedOut => {
            write_response(&mut stream, b"ERR read timeout\n", stop_flag);
            return false;
        }
        ReadLineOutcome::Stopped => return false,
        ReadLineOutcome::IoError => {
            write_response(&mut stream, b"ERR read failed\n", stop_flag);
            return false;
        }
    };

    let mut parts = line.split_whitespace();
    let command = parts.next();
    let token = parts.next();
    let extra = parts.next();

    let (Some(raw_command), Some(candidate_token), None) = (command, token, extra) else {
        write_response(&mut stream, b"ERR unauthorized\n", stop_flag);
        return false;
    };

    if !secret.verify_token(candidate_token) {
        write_response(&mut stream, b"ERR unauthorized\n", stop_flag);
        return false;
    }

    let command_upper = raw_command.to_ascii_uppercase();
    match command_upper.as_str() {
        "ATTACH" => match proxy.send_command(UiHostCommand::AttachSurface { viewport, stack }) {
            Ok(()) => {
                write_response(&mut stream, b"OK attach\n", stop_flag);
                false
            }
            Err(_) => {
                write_response(&mut stream, b"ERR host shut down\n", stop_flag);
                true
            }
        },
        "SHUTDOWN" => {
            let _ = proxy.send_command(UiHostCommand::Shutdown);
            write_response(&mut stream, b"OK shutdown\n", stop_flag);
            true
        }
        "PING" => {
            write_response(&mut stream, b"OK pong\n", stop_flag);
            false
        }
        _ => {
            write_response(
                &mut stream,
                b"ERR unknown command (expected ATTACH <token>, SHUTDOWN <token>, or PING <token>)\n",
                stop_flag,
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    use browser_core::ViewportSize;

    use super::{LoopbackBridgeSecret, LoopbackControlBridge};
    use crate::host::GraphicsStackProfile;
    use crate::wgpu_host::runner::WgpuHostProxy;

    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn spawn_test_bridge() -> (LoopbackControlBridge, WgpuHostProxy) {
        let proxy = WgpuHostProxy::recording();
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let stack = GraphicsStackProfile::UnifiedWgpu30Egui;
        let secret = LoopbackBridgeSecret::from_token(TEST_TOKEN).expect("valid test token");
        let bridge = LoopbackControlBridge::bind_ephemeral(proxy.clone(), viewport, stack, secret)
            .expect("bind ephemeral loopback bridge");
        (bridge, proxy)
    }

    #[test]
    fn slowloris_client_aborts_within_total_deadline_and_stop_returns_promptly() {
        let (mut bridge, proxy) = spawn_test_bridge();
        let addr = bridge.local_addr();

        // Part 1: Send 1 byte every 100 ms; total deadline (500 ms) must abort well under 1 s.
        let mut slow_stream = TcpStream::connect(addr).expect("connect slowloris client");
        slow_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("set client read timeout");
        let started = Instant::now();
        let payload = format!("ATTACH {TEST_TOKEN}\n");
        for byte in payload.as_bytes() {
            if slow_stream.write_all(&[*byte]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            if started.elapsed() >= Duration::from_millis(900) {
                break;
            }
        }
        let mut reply = String::new();
        let _ = slow_stream.read_to_string(&mut reply);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "slowloris connection must abort within total deadline (<1s), took {elapsed:?}"
        );
        assert!(
            reply.starts_with("ERR read timeout"),
            "expected ERR read timeout for slowloris client, got {reply:?}"
        );
        assert!(
            proxy.drain_recorded_commands().is_empty(),
            "timed-out slowloris connection must not trigger any UiHostCommand"
        );
        drop(slow_stream);

        // Part 2: Keep a slow local client connected while calling stop(); stop() must return <200ms.
        let mut stalled_client = TcpStream::connect(addr).expect("connect stalled client");
        stalled_client
            .write_all(b"P")
            .expect("write single byte to enter handle_client_connection");
        thread::sleep(Duration::from_millis(40));

        let stop_started = Instant::now();
        bridge.stop();
        let stop_elapsed = stop_started.elapsed();
        assert!(
            stop_elapsed < Duration::from_millis(200),
            "LoopbackControlBridge::stop() must return in <200ms under slow client, took {stop_elapsed:?}"
        );
        drop(stalled_client);
    }

    #[test]
    fn oversized_and_unterminated_lines_are_rejected_before_token_verification() {
        let (mut bridge, proxy) = spawn_test_bridge();
        let addr = bridge.local_addr();

        // 300-byte line starting with a valid ATTACH <token> prefix must return ERR line too long
        // and never trigger AttachSurface or Shutdown.
        for cmd in ["ATTACH", "SHUTDOWN"] {
            let prefix = format!("{cmd} {TEST_TOKEN} ");
            let padding = "x".repeat(300 - prefix.len() - 1);
            let oversized = format!("{prefix}{padding}\n");
            assert_eq!(oversized.len(), 300);

            let mut stream = TcpStream::connect(addr).expect("connect oversized client");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            stream
                .write_all(oversized.as_bytes())
                .expect("write oversized line");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("read reply");
            assert_eq!(
                reply, "ERR line too long\n",
                "300-byte {cmd} line must be rejected with ERR line too long"
            );
            assert!(
                proxy.drain_recorded_commands().is_empty(),
                "300-byte {cmd} line must never trigger AttachSurface or Shutdown"
            );
        }

        // Unterminated line (valid command + token, EOF without '\n') must also be rejected.
        {
            let mut stream = TcpStream::connect(addr).expect("connect unterminated client");
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("set read timeout");
            stream
                .write_all(format!("ATTACH {TEST_TOKEN}").as_bytes())
                .expect("write unterminated command");
            stream.shutdown(Shutdown::Write).expect("shutdown write");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("read reply");
            assert_eq!(
                reply, "ERR line too long\n",
                "unterminated line without trailing newline must be rejected with ERR line too long"
            );
            assert!(
                proxy.drain_recorded_commands().is_empty(),
                "unterminated ATTACH line must not trigger AttachSurface"
            );
        }

        bridge.stop();
    }
}
