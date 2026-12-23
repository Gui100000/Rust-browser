//! Virtualized Bookmarks, History, and Downloads utility drawers that borrow entries directly
//! from [`crate::shell::HeadlessUiShell`] and defer mutations until after each borrow scope exits.

mod bookmarks;
mod downloads;
mod history;
mod shared;

pub(super) use bookmarks::render_bookmarks_drawer;
#[cfg(test)]
pub(super) use downloads::download_progress_fraction;
pub(super) use downloads::render_downloads_drawer;
pub(super) use history::render_history_drawer;
