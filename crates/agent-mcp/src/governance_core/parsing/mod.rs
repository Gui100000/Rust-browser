//! Argument parsing helpers for sans-I/O governance core MCP tool dispatch.

mod action_log;
mod bridge;
mod capture_page;
mod common;
mod handoff;
mod pre_auth;
mod rollback;
mod sandbox;

pub(crate) use action_log::{
    ActionLogDeleteTarget, parse_action_log_analyze_arguments, parse_action_log_delete_arguments,
    parse_action_log_export_arguments, parse_action_log_filter,
};
pub(crate) use bridge::{
    parse_bridge_inspect_arguments, parse_bridge_intervene_arguments,
    parse_bridge_register_arguments, parse_bridge_send_arguments,
};
pub(crate) use capture_page::{CapturePageMode, CapturePageRequest, parse_capture_page_arguments};
pub(crate) use common::{parse_capped_wait_secs, parse_max_diff_nodes, parse_optional_bool};
pub(crate) use handoff::{
    parse_handoff_delete_arguments, parse_handoff_list_arguments, parse_handoff_load_arguments,
    parse_handoff_save_arguments,
};
pub(crate) use pre_auth::{
    PreAuthRevokeTarget, parse_pre_auth_check_arguments, parse_pre_auth_grant_arguments,
    parse_pre_auth_revoke_arguments,
};
pub(crate) use rollback::{
    RollbackTarget, parse_list_checkpoints_arguments, parse_rollback_arguments,
};
pub(crate) use sandbox::{
    clamp_wasi_limits_to_host, parse_terminal_command_arguments, parse_wasi_tool_arguments,
};
