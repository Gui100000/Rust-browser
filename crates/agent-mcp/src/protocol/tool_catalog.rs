use serde_json::{Value, json};

use super::jsonrpc::McpToolDefinition;

fn tool_def(
    name: &str,
    description: &str,
    properties: Value,
    required: &[&str],
) -> McpToolDefinition {
    let input_schema = if required.is_empty() {
        json!({ "type": "object", "properties": properties })
    } else {
        json!({ "type": "object", "properties": properties, "required": required })
    };
    McpToolDefinition {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
    }
}

/// Returns the structured MCP `tools/list` catalog covering core browser, navigation, semantic
/// diff, capture, translation, BYOK metadata, WASI, terminal, rollback, multi-agent bridge,
/// handoff workspace, action log, and pre-authorization tools.
#[must_use]
pub fn mcp_tool_catalog() -> Vec<McpToolDefinition> {
    vec![
        tool_def(
            "navigate",
            "Navigate the target tab to a policy-validated URL and return an incremental semantic diff.",
            json!({ "url": { "type": "string" } }),
            &["url"],
        ),
        tool_def(
            "download",
            "Validate and initiate a policy-checked download URL with optional sanitized filename.",
            json!({ "url": { "type": "string" }, "filename": { "type": "string" } }),
            &["url"],
        ),
        tool_def(
            "noop_probe",
            "Inspect the current tab Merkle root hash while advancing the 3-action anti-loop circuit breaker.",
            json!({}),
            &[],
        ),
        tool_def(
            "get_semantic_diff",
            "Return the bounded incremental DOM/ARIA semantic diff for the target tab.",
            json!({ "refresh": { "type": "boolean" }, "max_diff_nodes": { "type": "integer", "minimum": 1 } }),
            &[],
        ),
        tool_def(
            "capture_page",
            "Capture a granular viewport, full_page, region, or Set-of-Mark visual/DOM snapshot of the target tab.",
            json!({
                "mode": { "type": "string", "enum": ["viewport", "full_page", "region", "set_of_mark"] },
                "viewport_width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "viewport_height": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "region": {
                    "type": "object",
                    "description": "Pixel crop rectangle (required when mode is `region`, disallowed for other modes).",
                    "properties": {
                        "x": { "type": "integer", "minimum": 0 },
                        "y": { "type": "integer", "minimum": 0 },
                        "width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                        "height": { "type": "integer", "minimum": 1, "maximum": 4096 }
                    },
                    "required": ["x", "y", "width", "height"]
                }
            }),
            &[],
        ),
        tool_def(
            "translate_page",
            "Translate the active tab's semantic graph for AI agents (defaults fail-closed to exact English `en`, honors per-tab UserDirect AuthorizedAgentTranslationOverride, preserves code/URLs verbatim, and tags output as UntrustedWebContent).",
            json!({
                "target_language": { "type": "string" },
                "source_language": { "type": "string" }
            }),
            &[],
        ),
        tool_def(
            "handoff_status",
            "Query non-blocking human handoff status with bounded wait cap (<= 25 seconds).",
            json!({ "wait_secs": { "type": "integer", "minimum": 0, "maximum": 25 } }),
            &[],
        ),
        tool_def(
            "resume_handoff",
            "Correlate a completed handoff_id and opaque request_state after human intervention.",
            json!({ "handoff_id": { "type": "string" }, "request_state": { "type": "string" } }),
            &["handoff_id", "request_state"],
        ),
        tool_def(
            "list_skills",
            "List available built-in and registered agent guidance skills.",
            json!({}),
            &[],
        ),
        tool_def(
            "get_skill",
            "Retrieve the full markdown guidance body for a named skill.",
            json!({ "name": { "type": "string" } }),
            &["name"],
        ),
        tool_def(
            "list_byok_providers",
            "List configured BYOK LLM provider metadata handles without ever exposing raw secrets.",
            json!({}),
            &[],
        ),
        tool_def(
            "request_byok_credential",
            "Request fail-closed vault authorization metadata for a configured BYOK provider handle.",
            json!({ "provider": { "type": "string" } }),
            &["provider"],
        ),
        tool_def(
            "run_wasi_tool",
            "Execute a Pure-Rust wasmi 2.0 WASI module under strict fuel, memory, and output caps.",
            json!({
                "module_id": { "type": "string" },
                "module_bytes": { "type": "string" },
                "args": { "type": "array", "items": { "type": "string" } }
            }),
            &["module_id"],
        ),
        tool_def(
            "run_terminal_command",
            "Request desktop-only OS terminal execution subject to mandatory human-in-the-loop approval.",
            json!({ "program": { "type": "string" }, "args": { "type": "array", "items": { "type": "string" } } }),
            &["program"],
        ),
        tool_def(
            "list_action_checkpoints",
            "List compact metadata-only agent action checkpoint summaries and any pending rollback notice for the target tab.",
            json!({
                "limit": { "type": "integer", "minimum": 0 },
                "offset": { "type": "integer", "minimum": 0 }
            }),
            &[],
        ),
        tool_def(
            "rollback_agent_steps",
            "Roll back 1 or N mutating agent actions (or restore to checkpoint_id) with a mandatory human_reason.",
            json!({
                "steps": { "type": "integer", "minimum": 1 },
                "checkpoint_id": { "type": "integer", "minimum": 1 },
                "human_reason": { "type": "string" }
            }),
            &["human_reason"],
        ),
        tool_def(
            "bridge_register_participant",
            "Register an AI agent, LLM, or human participant on the taint-monotonic multi-agent bridge.",
            json!({
                "participant_id": { "type": "string" },
                "display_name": { "type": "string" },
                "role": { "type": "string" }
            }),
            &["participant_id", "display_name", "role"],
        ),
        tool_def(
            "bridge_send_message",
            "Publish a bounded, taint-monotonic message across a multi-agent bridge channel.",
            json!({
                "channel_id": { "type": "string" },
                "sender_id": { "type": "string" },
                "payload": { "type": "string" }
            }),
            &["channel_id", "sender_id", "payload"],
        ),
        tool_def(
            "bridge_inspect_stream",
            "Inspect a bounded live transcript snapshot from the multi-agent collaboration bridge.",
            json!({ "since_seq": { "type": "integer", "minimum": 0 }, "limit": { "type": "integer", "minimum": 1 } }),
            &[],
        ),
        tool_def(
            "bridge_human_intervene",
            "Execute a UserDirect human intervention (approve, redact, pause, terminate) on a bridge channel.",
            json!({ "channel_id": { "type": "string" }, "intervention": { "type": "object" } }),
            &["channel_id", "intervention"],
        ),
        tool_def(
            "handoff_workspace_save",
            "Persist a structured looped-agent session handoff packet with monotonic taint watermarking.",
            json!({ "packet": { "type": "object" }, "include_markdown": { "type": "boolean" } }),
            &["packet"],
        ),
        tool_def(
            "handoff_workspace_load",
            "Load a specific or latest saved session handoff packet from the browser workspace.",
            json!({ "handoff_id": { "type": "string" }, "include_markdown": { "type": "boolean" } }),
            &[],
        ),
        tool_def(
            "handoff_workspace_list",
            "List retained looped-agent session handoff packets.",
            json!({ "limit": { "type": "integer", "minimum": 1 } }),
            &[],
        ),
        tool_def(
            "handoff_workspace_delete",
            "Delete a session handoff packet by handoff_id or clear all packets.",
            json!({ "handoff_id": { "type": "string" }, "clear_all": { "type": "boolean" } }),
            &[],
        ),
        tool_def(
            "action_log_query",
            "Query filtered entries from the segmented browser action log store.",
            json!({ "filter": { "type": "object" } }),
            &[],
        ),
        tool_def(
            "action_log_analyze",
            "Analyze filtered action log entries and produce a human-readable safety summary.",
            json!({ "filter": { "type": "object" } }),
            &[],
        ),
        tool_def(
            "action_log_export",
            "Export filtered action log entries in JSON or NDJSON format.",
            json!({ "format": { "type": "string", "enum": ["json", "ndjson"] }, "filter": { "type": "object" } }),
            &["format"],
        ),
        tool_def(
            "action_log_delete",
            "Delete action log entries by IDs, filter, or clear_all (strictly requires UserDirect).",
            json!({
                "entry_ids": { "type": "array", "items": { "type": "integer" } },
                "filter": { "type": "object" },
                "clear_all": { "type": "boolean" }
            }),
            &[],
        ),
        tool_def(
            "pre_auth_check",
            "Evaluate a candidate origin and action sensitivity against granular pre-authorization grants with optional agent_message (<= 1,000 chars).",
            json!({
                "origin": { "type": "string" },
                "action_kind": { "type": "string" },
                "sensitivity": { "type": "string" },
                "agent_message": { "type": "string", "maxLength": 1000 }
            }),
            &["origin", "action_kind", "sensitivity"],
        ),
        tool_def(
            "pre_auth_grant",
            "Mint a scoped human pre-authorization grant with optional human_message (<= 1,000 chars; strictly requires UserDirect).",
            json!({
                "origin": { "type": "string" },
                "action_kind": { "type": "string" },
                "duration": { "type": "object" },
                "max_risk_level": { "type": "string" },
                "human_rationale": { "type": "string" },
                "human_message": { "type": "string", "maxLength": 1000 }
            }),
            &[
                "origin",
                "action_kind",
                "duration",
                "max_risk_level",
                "human_rationale",
            ],
        ),
        tool_def(
            "pre_auth_respond",
            "Apply a HumanAuthorizationResponse across all 5 decision variants (allow_once, allow_times, allow_for_session, allow_permanently, deny) with optional human_message (<= 1,000 chars; strictly requires UserDirect).",
            json!({
                "scope": { "type": "object" },
                "max_risk_level": { "type": "string" },
                "human_rationale": { "type": "string" },
                "response": { "type": "object" }
            }),
            &["max_risk_level", "human_rationale", "response"],
        ),
        tool_def(
            "pre_auth_revoke",
            "Revoke a pre-authorization grant by grant_id or session_id (strictly requires UserDirect).",
            json!({ "grant_id": { "type": "string" }, "session_id": { "type": "string" } }),
            &[],
        ),
        tool_def(
            "tab_context_inspect",
            "Inspect a tab's dual/secondary context isolation mode, partition metadata, risk acknowledgment, and redacted Human->Agent copy audit log without exposing raw secrets.",
            json!({}),
            &[],
        ),
        tool_def(
            "tab_context_set_mode",
            "Switch a tab between dual_isolated and unified_shared (strictly requires UserDirect and explicit risk_acknowledgment for unified_shared; terminal sandbox and HITL gates remain unconditionally enforced).",
            json!({
                "mode": { "type": "string", "enum": ["dual_isolated", "unified_shared"] },
                "risk_acknowledgment": { "type": "string" }
            }),
            &["mode"],
        ),
        tool_def(
            "tab_context_selective_copy",
            "Selectively copy a single setting, cookie partition reference, OAuth handle reference, or storage entry from Human -> Agent context (strictly requires UserDirect).",
            json!({ "item": { "type": "object" } }),
            &["item"],
        ),
        tool_def(
            "set_agent_translation_override",
            "Set or reset a per-tab AI agent translation override (default_english, original_language, or validated RFC 5646 BCP-47 user_requested_language; strictly requires UserDirect provenance).",
            json!({
                "mode": { "type": "string", "enum": ["default_english", "original_language", "user_requested_language"] },
                "language": { "type": "string" }
            }),
            &["mode"],
        ),
        tool_def(
            "get_agent_translation_override",
            "Inspect the active per-tab AI agent translation override and provenance (defaults fail-closed to exact English `en`).",
            json!({}),
            &[],
        ),
        tool_def(
            "exact_copy_text",
            "Extract or copy text/HTML with 100% whitespace and indentation preservation, explicit non-rendering/invisible/bidi character markers, and automatic untruncated artifact export above 10,000 characters.",
            json!({
                "raw_text": { "type": "string" },
                "html": { "type": "string" },
                "scope": { "type": "string", "enum": ["selection", "code_block", "full_page_select_all"] },
                "source_uri": { "type": "string" },
                "export_dir": { "type": "string" },
                "include_marked_text": { "type": "boolean", "default": false },
                "include_marked_artifact": { "type": "boolean" },
                "max_inline_chars": { "type": "integer", "minimum": 1, "maximum": 10000 },
                "preview_chars": { "type": "integer", "minimum": 0 },
                "artifact_prefix": { "type": "string" }
            }),
            &[],
        ),
        tool_def(
            "edit_captured_media",
            "Apply post-capture zoom/crop, dimension resize, and/or video FPS retiming to a captured screenshot or video payload and export with an attached FileMetadataReport.",
            json!({
                "payload_base64": { "type": "string" },
                "source_format": { "type": "string" },
                "target_format": { "type": "string" },
                "source_width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "source_height": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "zoom_factor": { "type": "number", "minimum": 0.25, "maximum": 8.0 },
                "focal_anchor": { "type": "string" },
                "focal_x": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "focal_y": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "crop_rect": { "type": "object" },
                "target_width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "target_height": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "resize_mode": { "type": "string", "enum": ["exact", "fit_within", "cover"] },
                "filter": { "type": "string", "enum": ["nearest", "nearest_neighbor", "bilinear"] },
                "target_fps": { "type": "integer", "minimum": 1, "maximum": 60 },
                "preserve_duration": { "type": "boolean" },
                "file_name": { "type": "string" },
                "source_label": { "type": "string" }
            }),
            &["payload_base64"],
        ),
        tool_def(
            "export_captured_media",
            "Universally export an already-captured (and optionally zoom/resize/FPS-edited) screenshot or video payload into a target MediaFormat with device-aware external codec policy and FileMetadataReport.",
            json!({
                "payload_base64": { "type": "string" },
                "source_format": { "type": "string" },
                "target_format": { "type": "string" },
                "source_width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "source_height": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "zoom_factor": { "type": "number", "minimum": 0.25, "maximum": 8.0 },
                "focal_anchor": { "type": "string" },
                "focal_x": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "focal_y": { "type": "number", "minimum": 0.0, "maximum": 1.0 },
                "crop_rect": { "type": "object" },
                "target_width": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "target_height": { "type": "integer", "minimum": 1, "maximum": 4096 },
                "resize_mode": { "type": "string", "enum": ["exact", "fit_within", "cover"] },
                "filter": { "type": "string", "enum": ["nearest", "nearest_neighbor", "bilinear"] },
                "target_fps": { "type": "integer", "minimum": 1, "maximum": 60 },
                "preserve_duration": { "type": "boolean" },
                "file_name": { "type": "string" },
                "source_label": { "type": "string" }
            }),
            &["payload_base64", "target_format"],
        ),
        tool_def(
            "inspect_file_metadata",
            "Inspect any base64-encoded or UTF-8 file payload for detected format, MIME type, extension spoofing mismatch, SHA-256 digest, media/document/archive properties, and bounded/redacted embedded metadata.",
            json!({
                "payload_base64": { "type": "string" },
                "text": { "type": "string" },
                "file_name": { "type": "string" },
                "source_label": { "type": "string" },
                "declared_format": { "type": "string" },
                "width": { "type": "integer", "minimum": 1 },
                "height": { "type": "integer", "minimum": 1 },
                "max_embedded_entries": { "type": "integer", "minimum": 0 },
                "max_embedded_scan_bytes": { "type": "integer", "minimum": 0 }
            }),
            &[],
        ),
    ]
}
