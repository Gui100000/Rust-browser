//! Asynchronous MCP tool dispatch, MCP `2026-07-28` handoff-aware `call_tool_v2`,
//! attributed grounding entrypoints, and engine-backed tool execution on
//! [`super::AsyncSharedStateOrchestrator`].
//!
//! Split into focused submodules by responsibility:
//! - `v2`: MCP `2026-07-28` `call_tool_v2` dispatch, bounded `handoff_status` wait, and
//!   `resume_handoff` orchestration.
//! - `grounding`: attributed headless grounding entrypoints (`ground_with_attribution`,
//!   `ground_attributed`).
//! - `dispatch`: core `handle_tool_call_inner` session resolution, trust/taint/mode policy
//!   gates, rollback/privileged routing, and sans-I/O fallback dispatch.
//! - `engine_tools`: lock-free-across-`.await` engine/tab-backed tool implementations
//!   (`navigate`, `get_semantic_diff`, `capture_page`, `translate_page`, `noop_probe`,
//!   `list_action_checkpoints`).

mod dispatch;
mod engine_tools;
mod grounding;
mod v2;

use browser_core::{ActorIdentity, ControlMode, HandoffState, TabId};
use web_engine::WebEngineFactory;

use crate::protocol::McpToolCall;

use super::AsyncSharedStateOrchestrator;

/// Shared per-call context passed from `dispatch` to engine-backed tool executors.
struct ToolExecContext<'a> {
    target_tab: TabId,
    mode: ControlMode,
    call: &'a McpToolCall,
    actor: &'a ActorIdentity,
    correlation_id: Option<&'a str>,
}

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(super) fn mode_for_tab(&self, tab_id: Option<TabId>) -> ControlMode {
        tab_id
            .and_then(|tid| self.tab_session(tid).ok())
            .map_or(self.initial_mode, |session| match session.handoff_state() {
                HandoffState::Active { mode } => mode,
                HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
            })
    }
}
