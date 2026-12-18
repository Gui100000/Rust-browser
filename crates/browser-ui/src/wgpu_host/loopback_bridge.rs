//! Strictly loopback (`127.0.0.1`) Pure-Rust control bridge for optional detached background mode.
//!
//! When an operator explicitly detaches the desktop window from Settings, the persistent
//! single-use `winit::EventLoop` stays alive while [`LoopbackControlBridge`] accepts local-only
//! `ATTACH`, `SHUTDOWN`, and `PING` commands and forwards [`UiHostCommand::AttachSurface`] or
//! [`UiHostCommand::Shutdown`] through [`WgpuHostProxy`].

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use browser_core::ViewportSize;

use crate::host::{GraphicsStackProfile, UiHostCommand};
use crate::wgpu_host::runner::WgpuHostProxy;

/// Maximum number of bytes accepted for a single control command line on the loopback bridge.
const MAX_CONTROL_LINE_BYTES: usize = 256;
/// Poll interval while waiting for local control connections so [`Drop`] exits promptly.
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(25);
/// Per-connection read/write timeout so a stalled local client cannot block the bridge thread.
const CLIENT_IO_TIMEOUT: Duration = Duration::from_millis(500);

/// Local-only loopback TCP control bridge that keeps a detached [`super::WgpuEguiUiHost`]
/// recoverable via `ATTACH` and `SHUTDOWN` commands without exposing any remote network surface.
pub struct LoopbackControlBridge {
    local_addr: SocketAddr,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for LoopbackControlBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackControlBridge")
            .field("local_addr", &self.local_addr)
            .field("stopped", &self.stop_flag.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl LoopbackControlBridge {
    /// Binds a new control bridge on an ephemeral `127.0.0.1:0` loopback port.
    ///
    /// # Errors
    /// Returns an [`std::io::Error`] if the loopback listener cannot be bound or the worker thread
    /// cannot be spawned.
    pub fn bind_ephemeral(
        proxy: WgpuHostProxy,
        viewport: ViewportSize,
        stack: GraphicsStackProfile,
    ) -> std::io::Result<Self> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        Self::bind(addr, proxy, viewport, stack)
    }

    /// Binds a new control bridge to `addr`, failing closed if `addr` is not a loopback address.
    ///
    /// # Errors
    /// Returns [`std::io::ErrorKind::PermissionDenied`] if `addr.ip()` is not loopback, or any
    /// underlying OS bind/thread-spawn error.
    pub fn bind(
        addr: SocketAddr,
        proxy: WgpuHostProxy,
        viewport: ViewportSize,
        stack: GraphicsStackProfile,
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
                run_bridge_loop(&listener, &proxy, viewport, stack, &thread_stop);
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
    stop_flag: &AtomicBool,
) {
    while !stop_flag.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer_addr)) => {
                if !peer_addr.ip().is_loopback() {
                    continue;
                }
                if handle_client_connection(stream, proxy, viewport, stack) {
                    stop_flag.store(true, Ordering::Release);
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
}

/// Handles a single loopback control connection, returning `true` if `SHUTDOWN` was processed.
fn handle_client_connection(
    mut stream: TcpStream,
    proxy: &WgpuHostProxy,
    viewport: ViewportSize,
    stack: GraphicsStackProfile,
) -> bool {
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let mut line = String::new();
    let read_ok = {
        let mut reader = BufReader::new((&mut stream).take(MAX_CONTROL_LINE_BYTES as u64));
        reader.read_line(&mut line).is_ok()
    };
    if !read_ok {
        let _ = stream.write_all(b"ERR read failed\n");
        return false;
    }

    let command = line.trim().to_ascii_uppercase();
    match command.as_str() {
        "ATTACH" => match proxy.send_command(UiHostCommand::AttachSurface { viewport, stack }) {
            Ok(()) => {
                let _ = stream.write_all(b"OK attach\n");
                false
            }
            Err(_) => {
                let _ = stream.write_all(b"ERR host shut down\n");
                true
            }
        },
        "SHUTDOWN" => {
            let _ = proxy.send_command(UiHostCommand::Shutdown);
            let _ = stream.write_all(b"OK shutdown\n");
            true
        }
        "PING" => {
            let _ = stream.write_all(b"OK pong\n");
            false
        }
        _ => {
            let _ = stream.write_all(b"ERR unknown command (expected ATTACH, SHUTDOWN, or PING)\n");
            false
        }
    }
}
