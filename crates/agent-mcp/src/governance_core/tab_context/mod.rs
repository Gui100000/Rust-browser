//! Per-tab dual-context isolation, Human -> Agent selective copy, and
//! human authorization (`pre_auth_respond`) governance helpers.

mod inspection;
mod mcp_tools;
mod mode_and_copy;
mod pre_auth;

pub use inspection::TabContextInspection;
pub(crate) use inspection::{
    inspect_tab_context_inner, map_tab_context_error, parse_optional_auth_message_arg,
};
pub(crate) use mcp_tools::{
    execute_tab_context_inspect, execute_tab_context_selective_copy, execute_tab_context_set_mode,
};
pub(crate) use mode_and_copy::{
    opt_in_unified_shared_inner, restore_dual_isolated_inner, selective_copy_human_to_agent_inner,
};
pub(crate) use pre_auth::{apply_human_authorization_response_inner, execute_pre_auth_respond};
