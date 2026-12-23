//! Listener lifecycle, handle, and `rmcp` Streamable-HTTP configuration mapping.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig as RmcpHttpConfig;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::http_transport::{
    HttpTransportError, McpSessionStore, OrchestratorHost, StreamableHttpConfig,
};
use crate::protocol::MCP_PROTOCOL_VERSION;

use super::super::codec::write_http_response_async;
use super::super::{HostRmcpTarget, RmcpDispatchTarget};
use super::connection::handle_async_connection;

/// Converts a [`StreamableHttpConfig`] into the corresponding `rmcp`
/// [`rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig`].
#[must_use]
pub fn rmcp_streamable_http_server_config(config: &StreamableHttpConfig) -> RmcpHttpConfig {
    let mut cfg = RmcpHttpConfig::default();
    cfg.sse_keep_alive = Some(config.effective_sse_keepalive_interval());
    cfg
}

/// Handle to a running [`RmcpStreamableHttpServer`] Tokio listener task.
pub struct RmcpStreamableHttpHandle {
    local_addr: SocketAddr,
    shutdown: Arc<Notify>,
    shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    accept_task: Option<JoinHandle<()>>,
}

impl RmcpStreamableHttpHandle {
    /// Returns the actual bound loopback [`SocketAddr`].
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the full `http://<addr>/mcp` endpoint URL.
    #[must_use]
    pub fn endpoint_url(&self) -> String {
        format!("http://{}/mcp", self.local_addr)
    }

    /// Signals the accept loop and active SSE streams to shut down cleanly.
    pub fn shutdown(&self) {
        self.shutdown_flag
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.shutdown.notify_waiters();
    }

    /// Awaits clean termination of the background accept task.
    pub async fn join(mut self) {
        self.shutdown();
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for RmcpStreamableHttpHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
    }
}

/// Async Tokio + `rmcp` loopback Streamable-HTTP MCP `2026-07-28` server.
pub struct RmcpStreamableHttpServer;

impl RmcpStreamableHttpServer {
    /// Binds and starts the async loopback Streamable-HTTP server against any
    /// [`RmcpDispatchTarget`].
    ///
    /// # Errors
    /// - Returns [`HttpTransportError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    ///   loopback (`127.0.0.1` or `[::1]`).
    /// - Returns [`HttpTransportError::Io`] if binding the TCP listener fails.
    pub async fn bind<T: RmcpDispatchTarget + 'static>(
        target: Arc<T>,
        config: StreamableHttpConfig,
    ) -> Result<RmcpStreamableHttpHandle, HttpTransportError> {
        if !config.bind_addr.ip().is_loopback() {
            return Err(HttpTransportError::NonLoopbackBindDenied(config.bind_addr));
        }

        let _rmcp_cfg = rmcp_streamable_http_server_config(&config);
        let listener = TcpListener::bind(config.bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let shutdown = Arc::new(Notify::new());
        let shutdown_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sessions = Arc::new(Mutex::new(McpSessionStore::with_ttl(
            config.max_sessions,
            config.effective_session_ttl(),
        )));
        let conn_sem = Arc::new(Semaphore::new(
            config.effective_max_concurrent_connections(),
        ));

        let accept_shutdown = Arc::clone(&shutdown);
        let accept_flag = Arc::clone(&shutdown_flag);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = accept_shutdown.notified() => break,
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _peer)) = accept_res else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            let _ = write_http_response_async(
                                &mut stream,
                                503,
                                "Service Unavailable",
                                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                                "application/json",
                                br#"{"error":"too many concurrent connections"}"#,
                            ).await;
                            let _ = stream.shutdown().await;
                            continue;
                        };
                        let tgt = Arc::clone(&target);
                        let sess = Arc::clone(&sessions);
                        let stop = Arc::clone(&accept_shutdown);
                        let stop_flag = Arc::clone(&accept_flag);
                        let cfg = config.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_async_connection(
                                stream,
                                local_addr,
                                tgt,
                                sess,
                                stop,
                                stop_flag,
                                cfg,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(RmcpStreamableHttpHandle {
            local_addr,
            shutdown,
            shutdown_flag,
            accept_task: Some(accept_task),
        })
    }

    /// Binds and starts the async loopback Streamable-HTTP server against an
    /// [`OrchestratorHost`] (such as `BrowserAppSession`).
    ///
    /// # Errors
    /// Same as [`Self::bind`].
    pub async fn bind_host(
        host: Arc<dyn OrchestratorHost>,
        config: StreamableHttpConfig,
    ) -> Result<RmcpStreamableHttpHandle, HttpTransportError> {
        Self::bind(Arc::new(HostRmcpTarget::new(host)), config).await
    }
}
