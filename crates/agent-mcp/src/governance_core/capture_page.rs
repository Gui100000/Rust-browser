//! Shared `capture_page` response formatting and error mapping for sync and async orchestrators.

use browser_core::{TabId, TrustLevel};
use serde_json::json;
use web_engine::{CaptureError, RenderedFrame, SetOfMarkOverlay};

use crate::protocol::{AgentError, McpToolResponse};
use crate::wasi_runtime::encode_base64;

use super::CapturePageRequest;

/// Maps a [`CaptureError`] from `web-engine` into a plain-language [`AgentError`].
pub(crate) fn map_capture_error(err: CaptureError) -> AgentError {
    match err {
        CaptureError::Engine(engine_err) => AgentError::Engine(engine_err),
        other => AgentError::Protocol(format!("capture_page failed: {other}")),
    }
}

/// Builds the canonical untrusted-tagged MCP response payload for `capture_page`.
pub(crate) fn build_capture_page_response(
    target_tab: TabId,
    req: CapturePageRequest,
    url: String,
    frame: RenderedFrame,
    set_of_mark: Option<SetOfMarkOverlay>,
) -> McpToolResponse {
    McpToolResponse {
        success: true,
        payload: json!({
            "tab_id": target_tab,
            "mode": req.mode.as_str(),
            "url": url,
            "mime_type": "image/png",
            "width": frame.width,
            "height": frame.height,
            "png_base64": encode_base64(&frame.png_bytes),
            "set_of_mark": set_of_mark,
            "trust": TrustLevel::UntrustedWebContent,
            "content_tag": "UntrustedData",
        }),
    }
}
