//! Runtime-agnostic, sans-I/O governance core shared by [`crate::SharedStateOrchestrator`]
//! and [`crate::AsyncSharedStateOrchestrator`].
//!
//! All policy evaluation, AI disclosure resolution, lifecycle hook dispatch, `SKILL.md`
//! registry lookup, MCP `2026-07-28` handoff ticket and subscription event ledgers,
//! taint-firewall gating, rights evaluation, WASI/terminal sandbox mediation, semantic diff
//! computation, and anti-loop circuit-breaker transitions live here so sync and async
//! orchestrators share a single source of truth with zero duplicated pipelines.

mod audit;
mod capture_page;
mod cdp;
mod cdp_format;
mod core;
mod dispatch;
mod eviction;
mod handlers;
mod media_and_metadata;
mod parsing;
mod pipeline;
mod policy;
mod pre_auth_gate;
mod services;
mod tab_context;
mod translate_page;
mod translation_and_copy;

pub use cdp::CDP_PROTOCOL_VERSION;
pub(crate) use cdp::PreparedCdpCommand;
pub use services::{SubscriptionEventNotifier, TabTargetSnapshot};
pub use tab_context::TabContextInspection;

pub(crate) use audit::{audit_outcome_for_error, record_mcp_action_log};
pub(crate) use capture_page::{build_capture_page_response, map_capture_error};
pub(crate) use core::SubscriptionClearPlan;
pub(crate) use eviction::{
    evict_async_session_if_rights_blocked, evict_sync_engine_if_rights_blocked,
};
pub(crate) use handlers::{
    execute_action_log_analyze, execute_action_log_export, execute_action_log_query,
    execute_handoff_delete, execute_handoff_list, execute_handoff_load, execute_handoff_save,
    execute_pre_auth_check, try_execute_privileged_mcp_tool,
};
pub(crate) use media_and_metadata::{
    edit_captured_media_inner, execute_edit_captured_media, execute_inspect_file_metadata,
    inspect_file_metadata_inner,
};
pub(crate) use parsing::{
    ActionLogDeleteTarget, CapturePageMode, CapturePageRequest, PreAuthRevokeTarget,
    RollbackTarget, clamp_wasi_limits_to_host, parse_action_log_analyze_arguments,
    parse_action_log_delete_arguments, parse_action_log_export_arguments, parse_action_log_filter,
    parse_bridge_inspect_arguments, parse_bridge_intervene_arguments,
    parse_bridge_register_arguments, parse_bridge_send_arguments, parse_capped_wait_secs,
    parse_capture_page_arguments, parse_handoff_delete_arguments, parse_handoff_list_arguments,
    parse_handoff_load_arguments, parse_handoff_save_arguments, parse_list_checkpoints_arguments,
    parse_max_diff_nodes, parse_optional_bool, parse_pre_auth_check_arguments,
    parse_pre_auth_grant_arguments, parse_pre_auth_revoke_arguments, parse_rollback_arguments,
    parse_terminal_command_arguments, parse_wasi_tool_arguments,
};
pub(crate) use policy::{
    attach_rollback_notice, bounded_semantic_diff_json, build_page_text_for_normalization,
    classify_cdp_method, classify_grounding_request, classify_mcp_tool, extract_origin,
    handoff_reason_slug, redacted_terminal_command_summary, validate_resource_uri,
    validate_resource_uri_prefix,
};
pub(crate) use services::{
    ActiveHandoffEntry, CommittedGroundNav, CompletedHandoffRecord, GateOutcome, GovernanceCore,
    GovernanceServices, HandoffTriggerRequest, PendingTerminalHandoff, PreparedGround,
    PreparedNavigate, PreparedSemanticDiff, SansIoToolOutcome, TabGovernanceState,
};
pub(crate) use tab_context::{
    apply_human_authorization_response_inner, execute_pre_auth_respond,
    execute_tab_context_inspect, execute_tab_context_selective_copy, execute_tab_context_set_mode,
    inspect_tab_context_inner, map_tab_context_error, opt_in_unified_shared_inner,
    parse_optional_auth_message_arg, restore_dual_isolated_inner,
    selective_copy_human_to_agent_inner,
};
pub(crate) use translate_page::execute_translate_page_on_graph;
pub(crate) use translation_and_copy::{
    agent_translation_override_inner, clear_agent_translation_override_inner,
    execute_exact_copy_text, execute_get_agent_translation_override,
    execute_set_agent_translation_override, prepare_exact_copy_document_inner,
    set_agent_translation_override_inner,
};

/// Maximum number of concurrent active MCP resource subscriptions per orchestrator.
pub const MAX_SUBSCRIPTIONS: usize = 64;

/// Maximum number of tracked active or recently completed non-blocking handoff tickets.
pub const MAX_ACTIVE_HANDOFF_TICKETS: usize = 64;

/// Maximum number of queued `subscriptions/listen` events retained in memory.
pub const MAX_SUBSCRIPTION_EVENTS: usize = 256;

/// Maximum byte length allowed for an MCP resource URI.
pub const MAX_RESOURCE_URI_LEN: usize = 256;

/// Default maximum number of changed nodes emitted in an MCP `semantic_diff` payload.
pub const DEFAULT_MAX_DIFF_NODES: usize = 256;

/// Hard upper bound on changed nodes emitted in an MCP `semantic_diff` payload.
pub const HARD_MAX_DIFF_NODES: usize = 2048;

pub(super) const ALLOWED_RESOURCE_SCHEME: &str = "browser://";

pub(super) const DEFAULT_AGENT_DISCLOSURE_NAME: &str = "RustBrowserAgent";
