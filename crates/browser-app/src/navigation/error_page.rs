//! Plain-language `about:error` HTML generation and typed engine/agent navigation error mapping.

use browser_core::{CoreError, redact_sensitive_text};
use web_engine::EngineError;

pub(crate) fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn classify_navigation_failure_explanation(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("dns") || lower.contains("resolution") || lower.contains("resolve") {
        "The site's address could not be found."
    } else if lower.contains("tls") || lower.contains("certificate") || lower.contains("handshake")
    {
        if lower.contains("web-engine/net") || lower.contains("feature") {
            "Secure network requests are unavailable in this build."
        } else {
            "A secure connection to this site could not be established."
        }
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "The site took too long to respond."
    } else if lower.contains("redirect loop")
        || lower.contains("too many redirects")
        || lower.contains("invalid redirect")
    {
        "The site redirected too many times and could not be loaded."
    } else if lower.contains("exceeded limit")
        || lower.contains("too large")
        || lower.contains("header limit")
    {
        "The page response was too large to display safely."
    } else if lower.contains("decompression") || lower.contains("protocol error") {
        "The site sent a response that could not be read."
    } else if lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("network i/o")
        || lower.contains("unreachable")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
    {
        "The connection to the site was interrupted or refused."
    } else {
        "The page could not be reached right now."
    }
}

/// Builds a sanitized, plain-language HTML document for `about:error` navigation failures.
///
/// Redacts sensitive URL/reason fragments and HTML-escapes all dynamic text so credentials,
/// raw engine prefixes, and untrusted markup never leak into the rendered error page.
#[must_use]
pub fn build_navigation_error_html(url: &str, reason: &str) -> String {
    let safe_url = escape_html_text(&redact_sensitive_text(url));
    let redacted_reason = redact_sensitive_text(reason);
    let safe_explanation =
        escape_html_text(classify_navigation_failure_explanation(&redacted_reason));
    format!(
        "<html><head><title>Unable to load page</title></head><body>\
         <main><h1>Unable to load page</h1>\
         <p>{safe_explanation}</p>\
         <p>{safe_url}</p>\
         <p>Check your internet connection and web address, then select Reload to try again.</p>\
         </main></body></html>"
    )
}

pub(super) fn map_engine_error(err: &EngineError) -> CoreError {
    let redacted = redact_sensitive_text(&err.to_string());
    if err.is_policy_block() {
        CoreError::NavigationBlocked(redacted)
    } else {
        CoreError::NavigationFailed(redacted)
    }
}

pub(super) fn map_agent_error(agent_err: &agent_mcp::AgentError) -> (CoreError, String) {
    match agent_err {
        agent_mcp::AgentError::Engine(engine_err) => {
            (map_engine_error(engine_err), engine_err.to_string())
        }
        agent_mcp::AgentError::Core(core_err) => (core_err.clone(), core_err.to_string()),
        agent_mcp::AgentError::NavigationBlocked(reason) => (
            CoreError::NavigationBlocked(redact_sensitive_text(reason)),
            reason.clone(),
        ),
        other => (
            CoreError::NavigationFailed(redact_sensitive_text(&other.to_string())),
            other.to_string(),
        ),
    }
}
