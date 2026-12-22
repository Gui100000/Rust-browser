use browser_core::{
    ActionSensitivity, ActorIdentity, HandoffReason, TerminalCommandRequest, TrustLevel,
    redact_sensitive_text,
};
use serde_json::json;
use web_engine::{SemanticDiff, SemanticGraph};

use crate::multi_agent_bridge::ParticipantRole;
use crate::protocol::{AgentError, GroundingRequest, McpToolResponse};
use crate::rollback::RollbackNotice;

use super::{ALLOWED_RESOURCE_SCHEME, MAX_RESOURCE_URI_LEN};

pub(crate) fn attach_rollback_notice(response: &mut McpToolResponse, notice: &RollbackNotice) {
    if let serde_json::Value::Object(ref mut map) = response.payload
        && let Ok(val) = serde_json::to_value(notice)
    {
        map.insert("rollback_notice".to_owned(), val);
    }
}

pub(crate) fn bounded_semantic_diff_json(
    diff: &SemanticDiff,
    max_diff_nodes: usize,
) -> (serde_json::Value, bool, usize) {
    let total_changed_nodes = diff.added.len() + diff.modified.len() + diff.removed.len();
    let mut remaining = max_diff_nodes;

    let added_take = diff.added.len().min(remaining);
    remaining -= added_take;
    let modified_take = diff.modified.len().min(remaining);
    remaining -= modified_take;
    let removed_take = diff.removed.len().min(remaining);

    let truncated = total_changed_nodes > max_diff_nodes;
    let diff_json = json!({
        "previous_root_hash": diff.previous_root_hash,
        "current_root_hash": diff.current_root_hash,
        "added": &diff.added[..added_take],
        "modified": &diff.modified[..modified_take],
        "removed": &diff.removed[..removed_take],
    });
    (diff_json, truncated, total_changed_nodes)
}

pub(crate) fn validate_resource_uri(resource_uri: &str) -> Result<(), AgentError> {
    if resource_uri.is_empty() {
        return Err(AgentError::Protocol(
            "resource URI must not be empty".to_owned(),
        ));
    }
    if resource_uri.len() > MAX_RESOURCE_URI_LEN {
        return Err(AgentError::Protocol(format!(
            "resource URI exceeds maximum length of {MAX_RESOURCE_URI_LEN} bytes"
        )));
    }
    if resource_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AgentError::Protocol(
            "resource URI must not contain whitespace or control characters".to_owned(),
        ));
    }
    let Some(path) = resource_uri.strip_prefix(ALLOWED_RESOURCE_SCHEME) else {
        return Err(AgentError::Protocol(format!(
            "resource URI must use the `{ALLOWED_RESOURCE_SCHEME}` scheme"
        )));
    };
    if path.is_empty() || path.trim_matches('/').is_empty() {
        return Err(AgentError::Protocol(format!(
            "resource URI must include a non-empty path after `{ALLOWED_RESOURCE_SCHEME}`"
        )));
    }
    Ok(())
}

pub(crate) fn validate_resource_uri_prefix(prefix: &str) -> Result<(), AgentError> {
    if prefix.is_empty() {
        return Err(AgentError::Protocol(
            "subscription resource URI prefix must not be empty".to_owned(),
        ));
    }
    if prefix.len() > MAX_RESOURCE_URI_LEN {
        return Err(AgentError::Protocol(format!(
            "subscription resource URI prefix exceeds maximum length of {MAX_RESOURCE_URI_LEN} bytes"
        )));
    }
    if prefix.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AgentError::Protocol(
            "subscription resource URI prefix must not contain whitespace or control characters"
                .to_owned(),
        ));
    }
    if !prefix.starts_with(ALLOWED_RESOURCE_SCHEME) {
        return Err(AgentError::Protocol(format!(
            "subscription resource URI prefix must use the `{ALLOWED_RESOURCE_SCHEME}` scheme"
        )));
    }
    Ok(())
}

pub(crate) const fn handoff_reason_slug(reason: HandoffReason) -> &'static str {
    match reason {
        HandoffReason::CaptchaDetected => "captcha",
        HandoffReason::TwoFactorAuth => "two_factor_auth",
        HandoffReason::PaymentConfirmation => "payment_confirmation",
        HandoffReason::CircuitBreakerTripped => "circuit_breaker",
        HandoffReason::ManualEmergencyStop => "emergency_stop",
        HandoffReason::UserRequested => "user_requested",
    }
}

pub(crate) fn redacted_terminal_command_summary(request: &TerminalCommandRequest) -> String {
    let program = redact_sensitive_text(request.program.trim());
    let redacted_args: Vec<String> = request
        .args
        .iter()
        .map(|arg| redact_sensitive_text(arg))
        .collect();
    let mut parts = vec![format!("terminal command `{program}`")];
    if !redacted_args.is_empty() {
        parts.push(format!("args={redacted_args:?}"));
    }
    if let Some(ref cwd) = request.working_dir {
        parts.push(format!("cwd={:?}", redact_sensitive_text(cwd)));
    }
    if !request.env.is_empty() {
        parts.push(format!("env_vars=[REDACTED ({} vars)]", request.env.len()));
    }
    parts.join(" ")
}

/// Classifies an MCP tool name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized tools.
pub(crate) fn classify_mcp_tool(tool_name: &str) -> ActionSensitivity {
    match tool_name {
        "noop_probe"
        | "read_dom"
        | "extract_semantic_graph"
        | "get_semantic_diff"
        | "get_url"
        | "screenshot"
        | "capture_page"
        | "list_skills"
        | "get_skill"
        | "list_byok_providers"
        | "list_action_checkpoints"
        | "run_wasi_tool"
        // Bridge registration/messaging and handoff workspace mutations are
        // state-mutating operations that enforce dedicated fail-closed policy gates
        // directly in `GovernanceCore` / `MultiAgentBridge` / `SessionHandoffWorkspace`:
        // `bridge_register_participant` enforces `validate_bridge_register_actor_policy`
        // (rejecting `UntrustedWebContent` / `AnonymousUntrusted` callers fail-closed and
        // requiring server-bound `ActorIdentity` matching for non-privileged callers),
        // UserDirect-only Human gates, anti-overwrite, and hard participant/channel caps,
        // while `bridge_send_message` and `handoff_workspace_*` enforce sender binding and
        // trust-tier deletion/clear bounds. Keeping them out of `DefaultTaintFirewall`'s
        // generic `FormSubmission` approval tier allows authenticated `ExternalToolOutput`
        // agents with a verified bound `ActorIdentity` to collaborate without triggering
        // Zero-Token Sleep while still rejecting untrusted callers fail-closed.
        | "bridge_register_participant"
        | "bridge_send_message"
        | "bridge_inspect_stream"
        | "handoff_workspace_save"
        | "handoff_workspace_load"
        | "handoff_workspace_list"
        | "handoff_workspace_delete"
        | "action_log_query"
        | "action_log_analyze"
        | "action_log_export"
        | "pre_auth_check"
        | "tab_context_inspect"
        | "get_agent_translation_override"
        | "translate_page"
        // Inline exact_copy_text reads remain ReadOnly; disk exports
        // (`char_count > max_inline_chars`) for `caller_trust < TrustLevel::UserDirect`
        // are escalated to `ActionSensitivity::LocalFileUpload` via
        // `GovernanceCore::evaluate_taint_policy` before any filesystem write, and
        // `export_dir` overrides are restricted to `UserDirect` confined to the
        // configured export root.
        | "exact_copy_text"
        | "edit_captured_media"
        | "export_captured_media"
        | "inspect_file_metadata"
        | "handoff_status"
        | "resume_handoff" => ActionSensitivity::ReadOnly,
        "navigate" | "go_back" | "go_forward" | "reload" | "download" => {
            ActionSensitivity::Navigation
        }
        "submit_form" | "click_submit" | "fill_form" | "type_text" => {
            ActionSensitivity::FormSubmission
        }
        "upload_file" | "attach_file" | "select_file" => ActionSensitivity::LocalFileUpload,
        "read_cookies"
        | "get_credentials"
        | "autofill_password"
        | "read_vault"
        | "access_credentials"
        | "request_byok_credential"
        | "use_byok_key" => ActionSensitivity::CredentialAccess,
        "submit_payment"
        | "checkout"
        | "purchase"
        | "delete_account"
        | "execute_payment"
        | "run_terminal_command" => ActionSensitivity::PaymentOrDestructive,
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a CDP method name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized methods.
pub(crate) fn classify_cdp_method(method: &str) -> ActionSensitivity {
    match method {
        "DOM.getDocument"
        | "DOM.enable"
        | "DOM.disable"
        | "DOM.querySelector"
        | "DOM.querySelectorAll"
        | "Page.enable"
        | "Page.disable"
        | "Page.captureScreenshot"
        | "Runtime.enable"
        | "Runtime.disable"
        | "Runtime.getProperties"
        | "Target.getTargets"
        | "Target.setDiscoverTargets"
        | "Browser.getVersion" => ActionSensitivity::ReadOnly,
        "Page.navigate"
        | "Page.reload"
        | "Page.navigateToHistoryEntry"
        | "Target.createTarget"
        | "Target.activateTarget" => ActionSensitivity::Navigation,
        "Input.dispatchMouseEvent" | "Input.dispatchKeyEvent" | "Input.insertText" => {
            ActionSensitivity::FormSubmission
        }
        "DOM.setFileInputFiles" => ActionSensitivity::LocalFileUpload,
        "Network.getCookies"
        | "Network.getAllCookies"
        | "Storage.getCookies"
        | "Browser.getWindowForTarget" => ActionSensitivity::CredentialAccess,
        "Runtime.evaluate"
        | "Runtime.callFunctionOn"
        | "Target.closeTarget"
        | "Page.addScriptToEvaluateOnNewDocument"
        | "Network.setCookie"
        | "Network.deleteCookies" => ActionSensitivity::PaymentOrDestructive,
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a [`GroundingRequest`] into its [`ActionSensitivity`] tier.
pub(crate) const fn classify_grounding_request(_request: &GroundingRequest) -> ActionSensitivity {
    ActionSensitivity::Navigation
}

/// Enforces fail-closed trust and server-bound [`ActorIdentity`] verification for the
/// state-mutating `bridge_register_participant` MCP tool.
///
/// Privileged local [`TrustLevel::UserDirect`] and [`TrustLevel::TrustedSystem`] callers
/// retain orchestrator registration authority; [`TrustLevel::UntrustedWebContent`] and
/// [`ActorIdentity::AnonymousUntrusted`] callers are rejected fail-closed; and
/// [`TrustLevel::ExternalToolOutput`] callers must hold a server-bound [`ActorIdentity`]
/// whose identifier and role match the requested participant.
pub(crate) fn validate_bridge_register_actor_policy(
    actor: &ActorIdentity,
    caller_trust: TrustLevel,
    participant_id: &str,
    role: ParticipantRole,
) -> Result<(), String> {
    if matches!(
        caller_trust,
        TrustLevel::UserDirect | TrustLevel::TrustedSystem
    ) {
        return Ok(());
    }
    if caller_trust == TrustLevel::UntrustedWebContent {
        return Err(
            "Untrusted web content is not allowed to register bridge participants.".to_owned(),
        );
    }
    match actor {
        ActorIdentity::AnonymousUntrusted => Err(
            "Anonymous or unauthenticated callers cannot register bridge participants.".to_owned(),
        ),
        ActorIdentity::Human => Err(
            "Human callers require direct user trust to register bridge participants.".to_owned(),
        ),
        ActorIdentity::AutonomousAgent { agent_id } => {
            if agent_id != participant_id {
                Err(format!(
                    "Agent `{}` cannot register a different participant ID `{}`.",
                    redact_sensitive_text(agent_id),
                    redact_sensitive_text(participant_id)
                ))
            } else if role != ParticipantRole::AiAgent {
                Err(format!(
                    "Agent `{}` can only register as an AI agent participant.",
                    redact_sensitive_text(agent_id)
                ))
            } else {
                Ok(())
            }
        }
        ActorIdentity::HeadlessGrounding { client_id } => {
            if client_id != participant_id {
                Err(format!(
                    "Grounding client `{}` cannot register a different participant ID `{}`.",
                    redact_sensitive_text(client_id),
                    redact_sensitive_text(participant_id)
                ))
            } else if role != ParticipantRole::NonAgenticLlm {
                Err(format!(
                    "Grounding client `{}` can only register as a non-agentic LLM participant.",
                    redact_sensitive_text(client_id)
                ))
            } else {
                Ok(())
            }
        }
    }
}

/// Extracts a canonical `(scheme, host, port)` origin key from a URL so cross-origin
/// navigations reset incremental [`SemanticDiff`] baselines.
pub(crate) fn extract_origin(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.eq_ignore_ascii_case("about:blank") {
        return "about:blank".to_owned();
    }
    let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
        return trimmed.to_ascii_lowercase();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return trimmed.to_ascii_lowercase();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..authority_end].to_ascii_lowercase();
    if authority.is_empty() {
        return format!("{scheme}://");
    }

    let default_port = match scheme.as_str() {
        "http" => Some("80"),
        "https" => Some("443"),
        _ => None,
    };

    if let Some(after_open) = authority.strip_prefix('[')
        && let Some((ipv6, remainder)) = after_open.split_once(']')
    {
        let port_part = remainder.strip_prefix(':');
        return match (port_part, default_port) {
            (Some(port), Some(def)) if port == def => format!("{scheme}://[{ipv6}]"),
            (Some(port), _) if !port.is_empty() => format!("{scheme}://[{ipv6}]:{port}"),
            _ => format!("{scheme}://[{ipv6}]"),
        };
    }

    if let Some((host, port)) = authority.rsplit_once(':') {
        let host = host.trim_end_matches('.');
        return match default_port {
            Some(def) if port == def => format!("{scheme}://{host}"),
            _ => format!("{scheme}://{host}:{port}"),
        };
    }

    let host = authority.trim_end_matches('.');
    format!("{scheme}://{host}")
}

/// Builds plain-text/Markdown content from a [`SemanticGraph`] for [`DocumentNormalizer`].
pub(crate) fn build_page_text_for_normalization(graph: &SemanticGraph) -> Option<String> {
    let mut parts = Vec::new();
    let title = graph.title.trim();
    if !title.is_empty() {
        parts.push(format!("# {title}"));
    }
    for node in graph.nodes.values() {
        let text = node.text.trim();
        if !text.is_empty() {
            parts.push(text.to_owned());
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n\n"))
    }
}
