//! Pure-Rust JSON-RPC 2.0 / MCP `2026-07-28` stdio transport wiring for [`BrowserApp`].
//!
//! Connects [`agent_mcp::StdioMcpServer`] directly to the live [`BrowserApp`] orchestrator
//! (`SharedStateOrchestrator<PureRustWebEngine>`) over any [`std::io::BufRead`] +
//! [`std::io::Write`] pair (such as `stdin().lock()` and `stdout().lock()`) without adding
//! any external dependencies.

use std::io::{self, BufRead, Write};

use agent_mcp::{JsonRpcFraming, StdioMcpServer, StdioTransportConfig, StdioTransportStats};

use crate::BrowserApp;

/// Parses a CLI `--mcp-framing` value into a [`JsonRpcFraming`] mode.
///
/// Supported values (case-insensitive):
/// - `auto` (aliases: `auto-detect`, `auto_detect`) -> [`JsonRpcFraming::AutoDetect`]
/// - `ndjson` (aliases: `newline`, `newline-delimited`, `newline_delimited`) -> [`JsonRpcFraming::NewlineDelimited`]
/// - `content-length` (aliases: `content_length`, `lsp`) -> [`JsonRpcFraming::ContentLength`]
///
/// # Errors
///
/// Returns an error message describing the valid framing values when `value` is not recognized.
pub fn parse_mcp_framing(value: &str) -> Result<JsonRpcFraming, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" | "auto-detect" | "auto_detect" => Ok(JsonRpcFraming::AutoDetect),
        "ndjson" | "newline" | "newline-delimited" | "newline_delimited" => {
            Ok(JsonRpcFraming::NewlineDelimited)
        }
        "content-length" | "content_length" | "lsp" => Ok(JsonRpcFraming::ContentLength),
        other => Err(format!(
            "invalid --mcp-framing value `{other}`; expected one of: auto, ndjson, content-length"
        )),
    }
}

/// Constructs a [`StdioTransportConfig`] for `browser-app --mcp-stdio` using the requested
/// [`JsonRpcFraming`] mode.
#[must_use]
pub fn default_mcp_stdio_config(framing: JsonRpcFraming) -> StdioTransportConfig {
    StdioTransportConfig {
        framing,
        ..StdioTransportConfig::default()
    }
}

impl BrowserApp {
    /// Drives [`StdioMcpServer`] over `reader` and `writer` backed by this application's live
    /// [`agent_mcp::SharedStateOrchestrator`] and [`web_engine::PureRustWebEngine`].
    ///
    /// Serves JSON-RPC 2.0 / MCP `2026-07-28` messages (`initialize`, `notifications/initialized`,
    /// `ping`, `tools/list`, and `tools/call`) until `reader` reaches EOF.
    ///
    /// # Errors
    ///
    /// Returns any underlying [`io::Error`] encountered while reading from `reader` or writing
    /// to `writer`. Malformed JSON-RPC payloads, invalid parameters, and oversized frames are
    /// handled in-band as JSON-RPC error responses and do not abort the loop.
    pub fn serve_mcp_stdio<R: BufRead, W: Write>(
        &mut self,
        reader: R,
        writer: W,
        config: StdioTransportConfig,
    ) -> Result<StdioTransportStats, io::Error> {
        let mut server = StdioMcpServer::new(self.orchestrator_mut(), config);
        server.serve(reader, writer)
    }
}
