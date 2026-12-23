//! Sensitive-action taint/hook evaluation, Pure-Rust WASI sandbox execution, and desktop-gated
//! HITL terminal approval and execution workflows for [`BrowserApp`].

mod policy;
mod prompt;
mod terminal_approval;
mod terminal_exec;

use browser_core::TabId;

#[cfg(doc)]
use crate::BrowserApp;
#[cfg(doc)]
use browser_core::HandoffState;

pub(crate) use prompt::format_terminal_approval_prompt;

/// Pending desktop terminal approval state recorded when entering
/// [`HandoffState::WaitingForHuman`] via [`BrowserApp::request_terminal_approval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingTerminalApproval {
    pub(crate) tab_id: TabId,
    pub(crate) command_digest: [u8; 32],
}
