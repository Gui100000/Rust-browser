//! Virtualized Live AI Inspector & Rollback and Segmented Action Log drawers that borrow
//! collections directly from [`crate::shell::HeadlessUiShell`], bound read-only export previews,
//! and defer mutations until after immutable borrow scopes exit.

mod action_log;
mod action_log_io;
mod ai_inspector;
mod chat_moderation;

pub(super) use action_log::render_action_log_drawer;
pub(super) use ai_inspector::render_ai_inspector_drawer;
