//! Post-Capture Screenshot & Video Editor + Universal Export wiring for [`BrowserApp`].
//!
//! Connects [`file_normalizer::PostCaptureMediaEditor`] with
//! [`browser_ui::PostCaptureMediaEditorModel`] / [`browser_ui::PostCaptureMediaEditCommand`],
//! enforcing [`browser_core::TrustLevel::UserDirect`] human provenance, fail-closed mobile
//! external-codec denial, bounded capture retention, and redacted compliance audit/action-log
//! recording.

mod audit;
mod commands;
mod edit;
mod store;
mod types;

#[cfg(doc)]
use crate::BrowserApp;

pub(crate) use types::StoredMediaCapture;
pub use types::{MAX_STORED_MEDIA_CAPTURES, MediaEditorCommandOutcome};
