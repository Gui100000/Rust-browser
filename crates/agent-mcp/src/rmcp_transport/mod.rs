//! Feature-gated (`rmcp-transport`) 100% Pure-Rust `rmcp` + `tokio` transport shell for
//! MCP `2026-07-28` stdio (`transport-io`) and Streamable-HTTP (`transport-streamable-http-server`).
//!
//! All governance, taint-firewall gating, fail-closed `TrustLevel::UntrustedWebContent` clamping,
//! actor spoofing protection, non-blocking `HandoffTicket` elicitation, and secret redaction
//! remain inside [`McpJsonRpcDispatcher`] and the orchestrator governance core. This module
//! provides strictly the thin async transport wiring over `rmcp` and `tokio`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codec;
mod http;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use browser_core::{HandoffState, TabId};
use serde_json::Value;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use web_engine::{WebEngineBackend, WebEngineFactory};

use crate::async_orchestrator::AsyncSharedStateOrchestrator;
use crate::governance_core::{SubscriptionEventNotifier, parse_capped_wait_secs};
use crate::handoff_gate::{BoxFuture, HandoffWaitGate};
use crate::http_transport::OrchestratorHost;
use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::{
    JsonRpcResponse, McpJsonRpcDispatcher, McpServerInfo, SubscriptionEvent, SubscriptionFilter,
    SyncOrchestratorAsyncAdapter,
};
use crate::stdio_transport::{JsonRpcFraming, StdioTransportConfig, StdioTransportStats};

pub use http::{
    RmcpStreamableHttpHandle, RmcpStreamableHttpServer, rmcp_streamable_http_server_config,
};

/// Async dispatch target bridging [`AsyncSharedStateOrchestrator`],
/// [`SyncOrchestratorAsyncAdapter`], or any [`OrchestratorHost`] (such as `BrowserAppSession`)
/// into the `rmcp` stdio and Streamable-HTTP transport shell without holding synchronous locks
/// across `.await` points.
pub trait RmcpDispatchTarget: Send + Sync {
    /// Dispatches a raw JSON-RPC 2.0 MCP frame asynchronously through `dispatcher`.
    fn dispatch_mcp_json<'a>(
        &'a self,
        dispatcher: &'a McpJsonRpcDispatcher,
        raw_body: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>>;

    /// Non-destructively reads subscription events with sequence numbers strictly greater than
    /// `*cursor`, advancing `*cursor` for the caller's session without stealing events from
    /// concurrent SSE clients.
    ///
    /// Returns `Some((true, Vec::new()))` when Zero-Token Sleep is active, `Some((false, events))`
    /// when active, or `None` if the underlying state is unavailable.
    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)>;

    /// Returns the event-driven [`HandoffWaitGate`] for `tab_id` (or the active tab when `None`).
    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>>;

    /// Returns a shared handle to the event-driven [`SubscriptionEventNotifier`].
    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>>;
}

impl<F: WebEngineFactory + Send + Sync + 'static> RmcpDispatchTarget
    for AsyncSharedStateOrchestrator<F>
{
    fn dispatch_mcp_json<'a>(
        &'a self,
        dispatcher: &'a McpJsonRpcDispatcher,
        raw_body: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        dispatcher.handle_raw_json_async(self, raw_body)
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        if self.is_paused_for_filter(filter) {
            Some((true, Vec::new()))
        } else {
            let events = self.read_subscription_events_since(cursor, filter);
            Some((false, events))
        }
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        let target = tab_id.or_else(|| self.active_tab_id())?;
        self.tab_handoff_gate(target).ok()
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        Some(AsyncSharedStateOrchestrator::subscription_event_notifier(
            self,
        ))
    }
}

impl<E: WebEngineBackend + Send + 'static> RmcpDispatchTarget for SyncOrchestratorAsyncAdapter<E> {
    fn dispatch_mcp_json<'a>(
        &'a self,
        dispatcher: &'a McpJsonRpcDispatcher,
        raw_body: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            // Park asynchronously on HandoffWaitGate when `handoff_status` requests wait_secs > 0
            // during WaitingForHuman, releasing the orchestrator mutex before `.await`.
            if let Some((tab_id, wait_secs)) = extract_handoff_status_wait(raw_body) {
                let gate_opt = {
                    let orch = self.orchestrator().lock().ok();
                    orch.and_then(|guard| {
                        if matches!(
                            guard.handoff().state(),
                            HandoffState::WaitingForHuman { .. }
                        ) {
                            let target = tab_id.unwrap_or_else(|| guard.active_tab_id());
                            guard.tab_handoff_gate(target).ok()
                        } else {
                            None
                        }
                    })
                };
                if let Some(gate) = gate_opt {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(wait_secs),
                        gate.wait_until_resumed(),
                    )
                    .await;
                }
            }

            let Ok(mut guard) = self.orchestrator().lock() else {
                return Some(JsonRpcResponse::err(
                    crate::protocol::JsonRpcId::Null,
                    crate::protocol::JsonRpcError::internal_error(
                        "orchestrator state lock poisoned",
                    ),
                ));
            };
            dispatcher.handle_raw_json_sync(&mut *guard, raw_body)
        })
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        let guard = self.orchestrator().lock().ok()?;
        if !guard.handoff().can_emit_agent_updates() {
            Some((true, Vec::new()))
        } else {
            let events = guard.read_subscription_events_since(cursor, filter);
            Some((false, events))
        }
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        let guard = self.orchestrator().lock().ok()?;
        let target = tab_id.unwrap_or_else(|| guard.active_tab_id());
        guard.tab_handoff_gate(target).ok()
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        let guard = self.orchestrator().lock().ok()?;
        Some(guard.subscription_event_notifier())
    }
}

impl<E: WebEngineBackend + Send + 'static> RmcpDispatchTarget
    for Mutex<SharedStateOrchestrator<E>>
{
    fn dispatch_mcp_json<'a>(
        &'a self,
        dispatcher: &'a McpJsonRpcDispatcher,
        raw_body: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            if let Some((tab_id, wait_secs)) = extract_handoff_status_wait(raw_body) {
                let gate_opt = {
                    let guard = self.lock().ok();
                    guard.and_then(|orch| {
                        if matches!(orch.handoff().state(), HandoffState::WaitingForHuman { .. }) {
                            let target = tab_id.unwrap_or_else(|| orch.active_tab_id());
                            orch.tab_handoff_gate(target).ok()
                        } else {
                            None
                        }
                    })
                };
                if let Some(gate) = gate_opt {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(wait_secs),
                        gate.wait_until_resumed(),
                    )
                    .await;
                }
            }

            let Ok(mut guard) = self.lock() else {
                return Some(JsonRpcResponse::err(
                    crate::protocol::JsonRpcId::Null,
                    crate::protocol::JsonRpcError::internal_error(
                        "orchestrator state lock poisoned",
                    ),
                ));
            };
            dispatcher.handle_raw_json_sync(&mut *guard, raw_body)
        })
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        OrchestratorHost::poll_subscription_events_since(self, cursor, filter)
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        OrchestratorHost::handoff_gate(self, tab_id)
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        OrchestratorHost::subscription_event_notifier(self)
    }
}

/// Wrapper adapting any [`Arc<dyn OrchestratorHost>`] (such as `BrowserAppSession`) to
/// [`RmcpDispatchTarget`] with zero-polling async `HandoffWaitGate` parking.
#[derive(Clone)]
pub struct HostRmcpTarget {
    host: Arc<dyn OrchestratorHost>,
}

impl HostRmcpTarget {
    /// Wraps an [`OrchestratorHost`] behind [`RmcpDispatchTarget`].
    #[must_use]
    pub fn new(host: Arc<dyn OrchestratorHost>) -> Self {
        Self { host }
    }
}

impl RmcpDispatchTarget for HostRmcpTarget {
    fn dispatch_mcp_json<'a>(
        &'a self,
        dispatcher: &'a McpJsonRpcDispatcher,
        raw_body: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            if let Some((tab_id, wait_secs)) = extract_handoff_status_wait(raw_body)
                && let Some(gate) = self.host.handoff_gate(tab_id)
                && gate.is_suspended()
            {
                let _ =
                    tokio::time::timeout(Duration::from_secs(wait_secs), gate.wait_until_resumed())
                        .await;
            }
            match self.host.dispatch_mcp_json_sync(dispatcher, raw_body) {
                Some(resp) => resp,
                None => Some(JsonRpcResponse::err(
                    crate::protocol::JsonRpcId::Null,
                    crate::protocol::JsonRpcError::internal_error("orchestrator host unavailable"),
                )),
            }
        })
    }

    fn poll_subscription_events_since(
        &self,
        cursor: &mut u64,
        filter: &SubscriptionFilter,
    ) -> Option<(bool, Vec<SubscriptionEvent>)> {
        self.host.poll_subscription_events_since(cursor, filter)
    }

    fn handoff_gate(&self, tab_id: Option<TabId>) -> Option<Arc<HandoffWaitGate>> {
        self.host.handoff_gate(tab_id)
    }

    fn subscription_event_notifier(&self) -> Option<Arc<SubscriptionEventNotifier>> {
        self.host.subscription_event_notifier()
    }
}

fn extract_handoff_status_wait(raw_body: &str) -> Option<(Option<TabId>, u64)> {
    let val: Value = serde_json::from_str(raw_body).ok()?;
    let obj = val.as_object()?;
    if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    let params = obj.get("params")?.as_object()?;
    if params.get("name").and_then(Value::as_str) != Some("handoff_status") {
        return None;
    }
    let args = params.get("arguments").unwrap_or(&Value::Null);
    let wait_secs = parse_capped_wait_secs(args).ok()?;
    if wait_secs == 0 {
        return None;
    }
    let tab_id = params.get("tab_id").and_then(Value::as_u64).map(TabId);
    Some((tab_id, wait_secs))
}

fn build_stdio_dispatcher(config: &StdioTransportConfig) -> McpJsonRpcDispatcher {
    McpJsonRpcDispatcher::new()
        .with_server_info(McpServerInfo {
            name: config.server_name.clone(),
            version: config.server_version.clone(),
        })
        .with_protocol_version(config.protocol_version.clone())
        .with_max_frame_bytes(config.effective_max_frame_bytes())
        .with_max_trust_level(config.effective_max_trust_level())
        .with_bound_actor(config.bound_actor.clone())
        .with_legacy_dual_text_content(config.legacy_dual_text_content)
}

/// Serves MCP `2026-07-28` over process stdin/stdout using `rmcp::transport::io::stdio_pipes`
/// (non-blocking Linux pipe driver with cross-platform Tokio fallback) routed through
/// [`McpJsonRpcDispatcher`].
///
/// # Errors
/// Returns any underlying [`std::io::Error`] from reading stdin or writing stdout.
pub async fn serve_rmcp_stdio<T: RmcpDispatchTarget + ?Sized>(
    target: &T,
    config: StdioTransportConfig,
) -> std::io::Result<StdioTransportStats> {
    let (reader, writer) = rmcp::transport::io::stdio_pipes();
    let buf_reader = BufReader::new(reader);
    serve_rmcp_stdio_io(target, buf_reader, writer, config).await
}

/// Serves MCP `2026-07-28` over any Tokio [`AsyncBufRead`] + [`AsyncWrite`] pair using
/// bounded framing (NDJSON and `Content-Length`) routed through [`McpJsonRpcDispatcher`].
///
/// # Errors
/// Returns any underlying [`std::io::Error`] from reading `reader` or writing `writer`.
pub async fn serve_rmcp_stdio_io<T, R, W>(
    target: &T,
    mut reader: R,
    mut writer: W,
    config: StdioTransportConfig,
) -> std::io::Result<StdioTransportStats>
where
    T: RmcpDispatchTarget + ?Sized,
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let max_bytes = config.effective_max_frame_bytes();
    let dispatcher = build_stdio_dispatcher(&config);
    let mut stats = StdioTransportStats::default();

    loop {
        match read_next_async_frame(&mut reader, config.framing, max_bytes).await? {
            AsyncFrameOutcome::Eof => break,
            AsyncFrameOutcome::Oversized { framing, terminate } => {
                stats.oversized_frames_rejected = stats.oversized_frames_rejected.saturating_add(1);
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let resp = JsonRpcResponse::err(
                    crate::protocol::JsonRpcId::Null,
                    crate::protocol::JsonRpcError::invalid_request(format!(
                        "frame exceeds maximum size of {max_bytes} bytes"
                    )),
                );
                if let Ok(json_text) = resp.to_json_string() {
                    write_async_frame(&mut writer, framing, &json_text).await?;
                }
                if terminate {
                    break;
                }
            }
            AsyncFrameOutcome::InvalidFrame { framing, message } => {
                stats.errors_returned = stats.errors_returned.saturating_add(1);
                let resp = JsonRpcResponse::err(
                    crate::protocol::JsonRpcId::Null,
                    crate::protocol::JsonRpcError::invalid_request(message),
                );
                if let Ok(json_text) = resp.to_json_string() {
                    write_async_frame(&mut writer, framing, &json_text).await?;
                }
            }
            AsyncFrameOutcome::Frame { payload, framing } => {
                if payload.trim().is_empty() {
                    continue;
                }
                match target.dispatch_mcp_json(&dispatcher, &payload).await {
                    Some(resp) => {
                        stats.requests_handled = stats.requests_handled.saturating_add(1);
                        if resp.error.is_some() {
                            stats.errors_returned = stats.errors_returned.saturating_add(1);
                        }
                        if let Ok(json_text) = resp.to_json_string() {
                            write_async_frame(&mut writer, framing, &json_text).await?;
                        }
                    }
                    None => {
                        stats.notifications_handled = stats.notifications_handled.saturating_add(1);
                    }
                }
            }
        }
    }

    Ok(stats)
}

const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADER_COUNT: usize = 32;
const MAX_OVERFLOW_HEADER_DRAIN_LINES: usize = 256;
const MAX_OVERSIZED_BODY_DRAIN_BYTES: usize = 64 * 1024;

enum AsyncFrameOutcome {
    Eof,
    Oversized {
        framing: JsonRpcFraming,
        terminate: bool,
    },
    InvalidFrame {
        framing: JsonRpcFraming,
        message: String,
    },
    Frame {
        payload: String,
        framing: JsonRpcFraming,
    },
}

async fn read_next_async_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    mode: JsonRpcFraming,
    max_bytes: usize,
) -> std::io::Result<AsyncFrameOutcome> {
    let mut line_buf = Vec::new();
    let max_line = max_bytes.saturating_add(2);
    loop {
        line_buf.clear();
        let n = read_bounded_line(reader, &mut line_buf, max_line).await?;
        if n == 0 {
            return Ok(AsyncFrameOutcome::Eof);
        }
        if line_buf.len() > max_line {
            let reply_framing = match mode {
                JsonRpcFraming::ContentLength => JsonRpcFraming::ContentLength,
                JsonRpcFraming::NewlineDelimited | JsonRpcFraming::AutoDetect => {
                    JsonRpcFraming::NewlineDelimited
                }
            };
            return Ok(AsyncFrameOutcome::Oversized {
                framing: reply_framing,
                terminate: false,
            });
        }
        let trimmed = trim_ascii_whitespace(&line_buf);
        if trimmed.is_empty() {
            continue;
        }
        let is_content_length =
            trimmed.len() >= 15 && trimmed[..15].eq_ignore_ascii_case(b"content-length:");
        if is_content_length
            && matches!(
                mode,
                JsonRpcFraming::ContentLength | JsonRpcFraming::AutoDetect
            )
        {
            return read_content_length_frame(reader, trimmed, max_bytes).await;
        }
        if line_buf.len() > max_bytes {
            return Ok(AsyncFrameOutcome::Oversized {
                framing: JsonRpcFraming::NewlineDelimited,
                terminate: false,
            });
        }
        let payload = match String::from_utf8(line_buf) {
            Ok(s) => s,
            Err(_) => {
                return Ok(AsyncFrameOutcome::InvalidFrame {
                    framing: JsonRpcFraming::NewlineDelimited,
                    message: "Parse error: frame is not valid UTF-8".to_owned(),
                });
            }
        };
        return Ok(AsyncFrameOutcome::Frame {
            payload,
            framing: JsonRpcFraming::NewlineDelimited,
        });
    }
}

async fn drain_bounded_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    content_len: usize,
) -> std::io::Result<bool> {
    if content_len > MAX_OVERSIZED_BODY_DRAIN_BYTES {
        return Ok(false);
    }
    let mut remaining = content_len;
    let mut sink = [0u8; 4096];
    while remaining > 0 {
        let chunk = remaining.min(sink.len());
        let n = reader.read(&mut sink[..chunk]).await?;
        if n == 0 {
            return Ok(false);
        }
        remaining -= n;
    }
    Ok(true)
}

async fn read_content_length_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    first_header: &[u8],
    max_bytes: usize,
) -> std::io::Result<AsyncFrameOutcome> {
    let Ok(header_str) = std::str::from_utf8(first_header) else {
        return Ok(AsyncFrameOutcome::InvalidFrame {
            framing: JsonRpcFraming::ContentLength,
            message: "invalid UTF-8 in Content-Length header".to_owned(),
        });
    };
    let Some((_, val)) = header_str.split_once(':') else {
        return Ok(AsyncFrameOutcome::InvalidFrame {
            framing: JsonRpcFraming::ContentLength,
            message: "malformed Content-Length header".to_owned(),
        });
    };
    let Ok(content_len) = val.trim().parse::<usize>() else {
        return Ok(AsyncFrameOutcome::InvalidFrame {
            framing: JsonRpcFraming::ContentLength,
            message: "invalid Content-Length integer".to_owned(),
        });
    };

    // Consume remaining header lines until blank separator line, enforcing MAX_HEADER_COUNT.
    let mut header_count: usize = 1;
    let mut header_line = Vec::new();
    loop {
        header_line.clear();
        let n = read_bounded_line(reader, &mut header_line, MAX_HEADER_LINE_BYTES).await?;
        if n == 0 {
            return Ok(AsyncFrameOutcome::Eof);
        }
        if header_line.len() > MAX_HEADER_LINE_BYTES {
            return Ok(AsyncFrameOutcome::Oversized {
                framing: JsonRpcFraming::ContentLength,
                terminate: true,
            });
        }
        if trim_ascii_whitespace(&header_line).is_empty() {
            break;
        }
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT {
            let mut drained_lines: usize = 0;
            let mut saw_header_end = false;
            while drained_lines < MAX_OVERFLOW_HEADER_DRAIN_LINES {
                drained_lines = drained_lines.saturating_add(1);
                header_line.clear();
                let n = read_bounded_line(reader, &mut header_line, MAX_HEADER_LINE_BYTES).await?;
                if n == 0 {
                    break;
                }
                if header_line.len() <= MAX_HEADER_LINE_BYTES
                    && trim_ascii_whitespace(&header_line).is_empty()
                {
                    saw_header_end = true;
                    break;
                }
            }
            let aligned = if saw_header_end {
                drain_bounded_body(reader, content_len).await?
            } else {
                false
            };
            return Ok(AsyncFrameOutcome::Oversized {
                framing: JsonRpcFraming::ContentLength,
                terminate: !aligned,
            });
        }
    }

    if content_len > max_bytes {
        let aligned = drain_bounded_body(reader, content_len).await?;
        return Ok(AsyncFrameOutcome::Oversized {
            framing: JsonRpcFraming::ContentLength,
            terminate: !aligned,
        });
    }

    let mut body = vec![0u8; content_len];
    reader.read_exact(&mut body).await?;
    let payload = match String::from_utf8(body) {
        Ok(s) => s,
        Err(_) => {
            return Ok(AsyncFrameOutcome::InvalidFrame {
                framing: JsonRpcFraming::ContentLength,
                message: "Parse error: frame is not valid UTF-8".to_owned(),
            });
        }
    };
    Ok(AsyncFrameOutcome::Frame {
        payload,
        framing: JsonRpcFraming::ContentLength,
    })
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<usize> {
    let mut total = 0usize;
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Ok(total);
        }
        let newline_pos = buf.iter().position(|&b| b == b'\n');
        let take = newline_pos.map_or(buf.len(), |pos| pos + 1);
        if out.len() <= limit {
            let allow = (limit + 1).saturating_sub(out.len());
            out.extend_from_slice(&buf[..take.min(allow)]);
        }
        reader.consume(take);
        total = total.saturating_add(take);
        if newline_pos.is_some() {
            return Ok(total);
        }
    }
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

async fn write_async_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    framing: JsonRpcFraming,
    payload: &str,
) -> std::io::Result<()> {
    match framing {
        JsonRpcFraming::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", payload.len());
            writer.write_all(header.as_bytes()).await?;
            writer.write_all(payload.as_bytes()).await?;
        }
        JsonRpcFraming::NewlineDelimited | JsonRpcFraming::AutoDetect => {
            writer.write_all(payload.as_bytes()).await?;
            writer.write_all(b"\n").await?;
        }
    }
    writer.flush().await
}
