//! Redacted [`std::fmt::Debug`] implementation for [`ChromeRenderAction`] and the per-frame
//! [`ChromeRenderResult`] summary struct.

use std::collections::BTreeMap;

use crate::accessibility::ViewportBounds;

use super::ChromeRenderAction;

impl std::fmt::Debug for ChromeRenderAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SelectTab(id) => f.debug_tuple("SelectTab").field(id).finish(),
            Self::ToggleTabExpanded { tab_id, expanded } => f
                .debug_struct("ToggleTabExpanded")
                .field("tab_id", tab_id)
                .field("expanded", expanded)
                .finish(),
            Self::RequestControlMode(mode) => {
                f.debug_tuple("RequestControlMode").field(mode).finish()
            }
            Self::EmergencyStop => f.write_str("EmergencyStop"),
            Self::ResolveSafetyPrompt { action, pre_auth } => f
                .debug_struct("ResolveSafetyPrompt")
                .field("action", action)
                .field("pre_auth", pre_auth)
                .finish(),
            Self::DismissSafetyPrompt => f.write_str("DismissSafetyPrompt"),
            Self::UpdateSettings(settings) => {
                f.debug_tuple("UpdateSettings").field(settings).finish()
            }
            Self::ToggleActiveTabBookmark => f.write_str("ToggleActiveTabBookmark"),
            Self::RemoveBookmark(id) => f.debug_tuple("RemoveBookmark").field(id).finish(),
            Self::RemoveHistoryEntry(id) => f.debug_tuple("RemoveHistoryEntry").field(id).finish(),
            Self::ClearHistory => f.write_str("ClearHistory"),
            Self::PauseDownload(id) => f.debug_tuple("PauseDownload").field(id).finish(),
            Self::ResumeDownload(id) => f.debug_tuple("ResumeDownload").field(id).finish(),
            Self::RetryDownload(id) => f.debug_tuple("RetryDownload").field(id).finish(),
            Self::OpenDownload(id) => f.debug_tuple("OpenDownload").field(id).finish(),
            Self::CancelDownload(id) => f.debug_tuple("CancelDownload").field(id).finish(),
            Self::RemoveDownload(id) => f.debug_tuple("RemoveDownload").field(id).finish(),
            Self::RevokePreAuthorization(id) => {
                f.debug_tuple("RevokePreAuthorization").field(id).finish()
            }
            Self::RevokeAllPreAuthorizations => f.write_str("RevokeAllPreAuthorizations"),
            Self::ClearBrowsingData(scope) => {
                f.debug_tuple("ClearBrowsingData").field(scope).finish()
            }
            Self::DetachToBackground => f.write_str("DetachToBackground"),
            Self::SelectRecentInspectedFile(idx) => f
                .debug_tuple("SelectRecentInspectedFile")
                .field(idx)
                .finish(),
            Self::CaptureViewportToMediaEditor => f.write_str("CaptureViewportToMediaEditor"),
            Self::ExportBookmarksHtml => f.write_str("ExportBookmarksHtml"),
            Self::ImportBookmarksHtml(_) => f
                .debug_tuple("ImportBookmarksHtml")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportBookmarksCsv => f.write_str("ExportBookmarksCsv"),
            Self::ImportBookmarksCsv(_) => f
                .debug_tuple("ImportBookmarksCsv")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportHistoryCsv => f.write_str("ExportHistoryCsv"),
            Self::ImportHistoryCsv(_) => f
                .debug_tuple("ImportHistoryCsv")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportEncryptedBundle {
                include_bookmarks,
                include_history,
                include_settings,
                ..
            } => f
                .debug_struct("ExportEncryptedBundle")
                .field("passphrase", &"[REDACTED]")
                .field("include_bookmarks", include_bookmarks)
                .field("include_history", include_history)
                .field("include_settings", include_settings)
                .finish(),
            Self::ImportEncryptedBundle {
                include_bookmarks,
                include_history,
                include_settings,
                ..
            } => f
                .debug_struct("ImportEncryptedBundle")
                .field("payload", &"[REDACTED]")
                .field("passphrase", &"[REDACTED]")
                .field("include_bookmarks", include_bookmarks)
                .field("include_history", include_history)
                .field("include_settings", include_settings)
                .finish(),
            Self::ScrollViewport { delta_x, delta_y } => f
                .debug_struct("ScrollViewport")
                .field("delta_x", delta_x)
                .field("delta_y", delta_y)
                .finish(),
            Self::ZoomViewport { delta } => f
                .debug_struct("ZoomViewport")
                .field("delta", delta)
                .finish(),
            Self::ResetViewportZoom => f.write_str("ResetViewportZoom"),
            Self::ClickViewport { local_x, local_y } => f
                .debug_struct("ClickViewport")
                .field("local_x", local_x)
                .field("local_y", local_y)
                .finish(),
            Self::ViewportTextInput {
                backspace_count, ..
            } => f
                .debug_struct("ViewportTextInput")
                .field("text", &"[REDACTED]")
                .field("backspace_count", backspace_count)
                .finish(),
            Self::ClearActionLogExport => f.write_str("ClearActionLogExport"),
            Self::SaveActionLogExport => f.write_str("SaveActionLogExport"),
        }
    }
}

/// Summary returned after rendering one desktop chrome frame in `egui 0.38`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChromeRenderResult {
    /// High-level chrome actions triggered by pointer/keyboard interaction during this frame.
    pub actions: Vec<ChromeRenderAction>,
    /// Computed logical rectangle of the central web content viewport in `egui` points.
    pub viewport_rect_points: Option<[f32; 4]>,
    /// Whether a blocking [`crate::SafetyPromptModel`] modal was rendered in this frame.
    pub safety_prompt_visible: bool,
    /// Whether any non-blocking [`crate::CompatibilityNotice`] banners were rendered.
    pub compatibility_notice_count: usize,
    /// Whether a right-hand drawer (Settings or utility drawer) was rendered.
    pub right_drawer_visible: bool,
    /// Whether a dedicated AI Agent, Headless Grounding, or Waiting-for-Human mode banner was rendered.
    pub active_mode_banner_visible: bool,
    /// Live physical-pixel chrome widget bounds captured for
    /// [`crate::accessibility::AccessKitBridge`] when accessibility is attached (empty when
    /// detached to avoid per-frame allocations).
    pub chrome_bounds: BTreeMap<accesskit::NodeId, ViewportBounds>,
}
