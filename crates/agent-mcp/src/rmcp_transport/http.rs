//! Async Tokio + `rmcp` Streamable-HTTP MCP `2026-07-28` transport shell.
//!
//! Enforces every security invariant from [`crate::http_transport::StreamableHttpServer`]
//! (loopback-only binding, bound-port `Host` & `Origin` pinning, `LaunchSecret` bearer auth,
//! 128-bit `getrandom` CSPRNG `Mcp-Session-Id` tokens with non-evicting bounded capacity,
//! mandatory `Mcp-Session-Id` on all non-`initialize` requests, bounded `Content-Length` and
//! `Transfer-Encoding: chunked` POST decoding) while driving `GET /mcp` SSE streams and
//! `handoff_status` waits asynchronously on [`crate::HandoffWaitGate`] and
//! [`crate::SubscriptionEventNotifier`] with zero polling loops and zero locks held across
//! `.await`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_core::redact_sensitive_text;
use rmcp::transport::streamable_http_server::tower::StreamableHttpServerConfig as RmcpHttpConfig;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::governance_core::SubscriptionEventNotifier;
use crate::handoff_gate::HandoffWaitGate;
use crate::http_transport::{
    HttpReadError, HttpRequest, HttpTransportError, McpSessionStore, OrchestratorHost,
    SessionCreateError, StreamableHttpConfig, validate_loopback_host_header_for_port,
    validate_loopback_origin_for_port,
};
use crate::protocol::jsonrpc_resources::parse_subscription_filter;
use crate::protocol::{JsonRpcNotification, MCP_PROTOCOL_VERSION, McpJsonRpcDispatcher};

use super::codec::{
    read_http_request_async, write_http_response_async, write_sse_comment_async,
    write_sse_event_async, write_sse_headers_async,
};
use super::{HostRmcpTarget, RmcpDispatchTarget};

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

async fn handle_async_connection<T: RmcpDispatchTarget + 'static>(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    target: Arc<T>,
    sessions: Arc<Mutex<McpSessionStore>>,
    shutdown: Arc<Notify>,
    shutdown_flag: Arc<std::sync::atomic::AtomicBool>,
    config: StreamableHttpConfig,
) {
    let max_body_bytes = config.effective_max_frame_bytes();
    let req = match tokio::time::timeout(
        config.read_timeout,
        read_http_request_async(&mut stream, max_body_bytes),
    )
    .await
    {
        Ok(Ok(req)) => req,
        Ok(Err(HttpReadError::Eof)) => return,
        Err(_) | Ok(Err(HttpReadError::Timeout)) => {
            let _ = write_http_response_async(
                &mut stream,
                408,
                "Request Timeout",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"HTTP request exceeded cumulative read deadline"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::BodyTooLarge { max_bytes })) => {
            let body = json!({
                "error": format!("request body exceeds maximum size of {max_bytes} bytes")
            })
            .to_string();
            let _ = write_http_response_async(
                &mut stream,
                413,
                "Payload Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::HeadersTooLarge)) => {
            let _ = write_http_response_async(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"HTTP headers exceed maximum allowed size"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::UnsupportedTransferEncoding)) => {
            let _ = write_http_response_async(
                &mut stream,
                411,
                "Length Required",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unsupported Transfer-Encoding; send Content-Length or chunked"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::MalformedRequest(msg))) => {
            let body = json!({ "error": redact_sensitive_text(&msg) }).to_string();
            let _ = write_http_response_async(
                &mut stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                body.as_bytes(),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        Ok(Err(HttpReadError::Io(_))) => return,
    };

    // Bound-port Origin and Host pinning against DNS rebinding and cross-port attacks.
    let origins_valid = req
        .header_values("origin")
        .all(|origin| validate_loopback_origin_for_port(Some(origin), local_addr.port()));
    if !origins_valid
        || !validate_loopback_host_header_for_port(req.header("host"), local_addr.port())
    {
        let _ = write_http_response_async(
            &mut stream,
            403,
            "Forbidden",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"origin or host header rejected by loopback DNS-rebinding policy"}"#,
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    // Fail-closed LaunchSecret bearer auth when configured.
    // Rejects missing, malformed, duplicate, or mismatched Authorization headers.
    if let Some(ref secret) = config.launch_secret {
        let mut auth_headers = req.header_values("authorization");
        let auth_ok = match (auth_headers.next(), auth_headers.next()) {
            (Some(val), None) => secret.verify_authorization_header(Some(val)),
            _ => false,
        };
        if !auth_ok {
            let _ = write_http_response_async(
                &mut stream,
                401,
                "Unauthorized",
                &[
                    ("WWW-Authenticate", "Bearer realm=\"rust-browser-mcp\""),
                    ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                ],
                "application/json",
                br#"{"error":"missing or invalid Authorization bearer token"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
    }

    if req.path != "/mcp" {
        let _ = write_http_response_async(
            &mut stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"not found; use /mcp"}"#,
        )
        .await;
        let _ = stream.shutdown().await;
        return;
    }

    match req.method.as_str() {
        "POST" => {
            handle_post_mcp_async(&mut stream, &req, target.as_ref(), &sessions, &config).await;
            let _ = stream.shutdown().await;
        }
        "GET" => {
            handle_get_mcp_sse_async(
                &mut stream,
                &req,
                target.as_ref(),
                &sessions,
                &shutdown,
                &shutdown_flag,
                &config,
            )
            .await;
            let _ = stream.shutdown().await;
        }
        "DELETE" => {
            handle_delete_mcp_async(&mut stream, &req, target.as_ref(), &sessions).await;
            let _ = stream.shutdown().await;
        }
        _ => {
            let _ = write_http_response_async(
                &mut stream,
                405,
                "Method Not Allowed",
                &[
                    ("Allow", "GET, POST, DELETE"),
                    ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
                ],
                "application/json",
                br#"{"error":"method not allowed"}"#,
            )
            .await;
            let _ = stream.shutdown().await;
        }
    }
}

fn is_json_content_type(header_val: Option<&str>) -> bool {
    let Some(raw) = header_val else {
        return false;
    };
    let media_type = raw.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

async fn handle_post_mcp_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
    config: &StreamableHttpConfig,
) {
    if !is_json_content_type(req.header("content-type")) {
        let _ = write_http_response_async(
            stream,
            415,
            "Unsupported Media Type",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"POST /mcp requires Content-Type: application/json"}"#,
        )
        .await;
        return;
    }

    let Ok(raw_body) = std::str::from_utf8(&req.body) else {
        let _ = write_http_response_async(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error: request body must be valid UTF-8"}}"#,
        )
        .await;
        return;
    };

    let parsed_method: Option<(String, Option<Value>)> =
        serde_json::from_str::<Value>(raw_body).ok().and_then(|v| {
            let obj = v.as_object()?;
            let method = obj.get("method")?.as_str()?.to_owned();
            let params = obj.get("params").cloned();
            Some((method, params))
        });

    let is_initialize = parsed_method
        .as_ref()
        .is_some_and(|(m, _)| m == "initialize");

    let client_session_id = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    if !is_initialize {
        let Some(ref sid) = client_session_id else {
            let _ = write_http_response_async(
                stream,
                400,
                "Bad Request",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"missing Mcp-Session-Id header; call initialize first"}"#,
            )
            .await;
            return;
        };
        let valid = sessions
            .lock()
            .map(|mut store| store.touch(sid))
            .unwrap_or(false);
        if !valid {
            let _ = write_http_response_async(
                stream,
                404,
                "Not Found",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"unknown or terminated Mcp-Session-Id"}"#,
            )
            .await;
            return;
        }
    }

    let dispatcher = McpJsonRpcDispatcher::new()
        .with_server_info(config.server_info.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level());

    let response = target.dispatch_mcp_json(&dispatcher, raw_body).await;

    let mut assigned_session_id = if is_initialize {
        None
    } else {
        client_session_id
    };

    if is_initialize && response.as_ref().is_some_and(|r| r.error.is_none()) {
        let created = { sessions.lock().ok().map(|mut store| store.create_session()) };
        let Some(created) = created else {
            let _ = write_http_response_async(
                stream,
                500,
                "Internal Server Error",
                &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                "application/json",
                br#"{"error":"session registry unavailable"}"#,
            )
            .await;
            return;
        };
        match created {
            Ok(sid) => assigned_session_id = Some(sid),
            Err(SessionCreateError::CapacityExceeded { .. }) => {
                let _ = write_http_response_async(
                    stream,
                    503,
                    "Service Unavailable",
                    &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                    "application/json",
                    br#"{"error":"maximum active MCP sessions reached"}"#,
                )
                .await;
                return;
            }
            Err(SessionCreateError::EntropyUnavailable(_)) => {
                let _ = write_http_response_async(
                    stream,
                    500,
                    "Internal Server Error",
                    &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
                    "application/json",
                    br#"{"error":"failed to generate cryptographic session token"}"#,
                )
                .await;
                return;
            }
        }
    }

    if response.as_ref().is_some_and(|r| r.error.is_none())
        && let Some((ref method, ref params)) = parsed_method
        && method == "subscriptions/listen"
        && let Some(ref sid) = assigned_session_id
        && let Ok(filter) = parse_subscription_filter(params.as_ref())
        && let Ok(mut store) = sessions.lock()
    {
        store.set_filter(sid, filter);
    }

    let mut extra_headers: Vec<(&str, &str)> = vec![("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)];
    if let Some(ref sid) = assigned_session_id {
        extra_headers.push(("Mcp-Session-Id", sid.as_str()));
    }

    match response {
        None => {
            let _ = write_http_response_async(
                stream,
                202,
                "Accepted",
                &extra_headers,
                "application/json",
                b"",
            )
            .await;
        }
        Some(rpc_resp) => {
            let body = rpc_resp.to_json_string().unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            });
            let _ = write_http_response_async(
                stream,
                200,
                "OK",
                &extra_headers,
                "application/json",
                body.as_bytes(),
            )
            .await;
        }
    }
}

async fn handle_get_mcp_sse_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
    shutdown: &Arc<Notify>,
    shutdown_flag: &Arc<std::sync::atomic::AtomicBool>,
    config: &StreamableHttpConfig,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        let _ = write_http_response_async(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        )
        .await;
        return;
    };

    let valid = sessions
        .lock()
        .map(|mut store| store.touch(&sid))
        .unwrap_or(false);
    if !valid {
        let _ = write_http_response_async(
            stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"unknown or terminated Mcp-Session-Id"}"#,
        )
        .await;
        return;
    }

    let extra_headers = [
        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
        ("Mcp-Session-Id", sid.as_str()),
    ];
    if write_sse_headers_async(stream, &extra_headers)
        .await
        .is_err()
    {
        return;
    }

    let keepalive_interval = config.effective_sse_keepalive_interval();
    let event_notifier = target.subscription_event_notifier();
    let mut last_write = Instant::now();
    let mut was_paused = false;

    while !shutdown_flag.load(std::sync::atomic::Ordering::SeqCst) {
        // Capture generation before checking session existence and subscription state so
        // concurrent DELETE /mcp or tab handoff resume notifications cannot be missed.
        let gen_before = event_notifier
            .as_ref()
            .map(|n| n.current_generation())
            .unwrap_or(0);

        let (filter, mut cursor) = match sessions.lock() {
            Ok(mut store) => match store.get_filter_cursor_and_touch(&sid) {
                Some(pair) => pair,
                None => break,
            },
            Err(_) => break,
        };

        let Some((paused, events)) = target.poll_subscription_events_since(&mut cursor, &filter)
        else {
            break;
        };

        if let Ok(mut store) = sessions.lock() {
            store.update_event_cursor(&sid, cursor);
        }

        if paused {
            if !was_paused {
                was_paused = true;
                if write_sse_comment_async(stream, "zero-token-sleep")
                    .await
                    .is_err()
                {
                    break;
                }
                last_write = Instant::now();
            }
            let remaining = keepalive_interval
                .saturating_sub(last_write.elapsed())
                .max(Duration::from_millis(50));
            let gate = target.handoff_gate(filter.tab_id);
            match park_sse_stream(
                stream,
                shutdown,
                gate.as_deref(),
                event_notifier.as_deref(),
                gen_before,
                remaining,
            )
            .await
            {
                SseParkOutcome::Disconnect => break,
                SseParkOutcome::Wake => {}
                SseParkOutcome::Keepalive => {
                    if write_sse_comment_async(stream, "keepalive").await.is_err() {
                        break;
                    }
                    last_write = Instant::now();
                }
            }
        } else {
            was_paused = false;
            let delivered_any = !events.is_empty();
            for event in events {
                let payload = serde_json::to_value(&event).unwrap_or_else(|_| json!({}));
                let notification = JsonRpcNotification::new(
                    "notifications/resources/updated",
                    Some(json!({
                        "uri": event.resource_uri(),
                        "tab_id": event.tab_id(),
                        "kind": event.kind(),
                        "event": payload,
                    })),
                );
                if let Ok(encoded) = serde_json::to_string(&notification) {
                    if write_sse_event_async(stream, "message", &encoded)
                        .await
                        .is_err()
                    {
                        return;
                    }
                    last_write = Instant::now();
                }
            }

            if !delivered_any {
                let remaining = keepalive_interval
                    .saturating_sub(last_write.elapsed())
                    .max(Duration::from_millis(50));
                match park_sse_stream(
                    stream,
                    shutdown,
                    None,
                    event_notifier.as_deref(),
                    gen_before,
                    remaining,
                )
                .await
                {
                    SseParkOutcome::Disconnect => break,
                    SseParkOutcome::Wake => {}
                    SseParkOutcome::Keepalive => {
                        if write_sse_comment_async(stream, "keepalive").await.is_err() {
                            break;
                        }
                        last_write = Instant::now();
                    }
                }
            }
        }
    }
}

enum SseParkOutcome {
    Wake,
    Keepalive,
    Disconnect,
}

async fn wait_for_peer_close(stream: &TcpStream) {
    let mut probe = [0u8; 64];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut probe) {
            Ok(0) => return,
            Ok(_) => {}
            Err(ref err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) => {}
            Err(_) => return,
        }
    }
}

async fn park_sse_stream(
    stream: &TcpStream,
    shutdown: &Notify,
    gate: Option<&HandoffWaitGate>,
    event_notifier: Option<&SubscriptionEventNotifier>,
    gen_before: u64,
    remaining: Duration,
) -> SseParkOutcome {
    let gate_fut = async {
        match gate {
            Some(g) => {
                let _ = g.wait_until_resumed().await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    let notifier_fut = async {
        match event_notifier {
            Some(n) => {
                let _ = n.wait_async(gen_before).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        biased;
        () = shutdown.notified() => SseParkOutcome::Disconnect,
        () = wait_for_peer_close(stream) => SseParkOutcome::Disconnect,
        () = gate_fut => SseParkOutcome::Wake,
        () = notifier_fut => SseParkOutcome::Wake,
        () = tokio::time::sleep(remaining) => SseParkOutcome::Keepalive,
    }
}

async fn handle_delete_mcp_async<T: RmcpDispatchTarget + ?Sized>(
    stream: &mut TcpStream,
    req: &HttpRequest,
    target: &T,
    sessions: &Arc<Mutex<McpSessionStore>>,
) {
    let Some(sid) = req
        .header("mcp-session-id")
        .filter(|s| !s.trim().is_empty())
    else {
        let _ = write_http_response_async(
            stream,
            400,
            "Bad Request",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"missing Mcp-Session-Id header"}"#,
        )
        .await;
        return;
    };

    let removed = sessions
        .lock()
        .map(|mut store| store.remove(sid))
        .unwrap_or(false);

    if removed {
        if let Some(notifier) = target.subscription_event_notifier() {
            notifier.notify_all();
        }
        let _ = write_http_response_async(
            stream,
            204,
            "No Content",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            b"",
        )
        .await;
    } else {
        let _ = write_http_response_async(
            stream,
            404,
            "Not Found",
            &[("MCP-Protocol-Version", MCP_PROTOCOL_VERSION)],
            "application/json",
            br#"{"error":"unknown Mcp-Session-Id"}"#,
        )
        .await;
    }
}
