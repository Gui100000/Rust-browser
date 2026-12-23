//! Desktop multi-pane `egui 0.38` chrome renderer driven directly from
//! [`crate::shell::HeadlessUiShell`].
//!
//! Layout and visual hierarchy follow the approved Stitch desktop mockup
//! (`1cbda7d404984d098b36f89545d06853`) and WCAG 2.2 Level AA guardrails (minimum 24 logical
//! pixel interactive targets, high-contrast option, font scaling, and safe Escape dismissal
//! of blocking safety prompts).

use browser_core::{ClearBrowsingDataScope, ControlMode, TabId};

use crate::safety_prompt::{PreAuthDecisionCommand, SafetyPromptActionKind};
use crate::settings::GranularSettingsModel;

mod actions_debug;
#[path = "find_bar.rs"]
mod find_bar;
#[path = "nav_bar.rs"]
mod nav_bar;
mod render;
mod styling;
#[path = "top_nav.rs"]
mod top_nav;
#[path = "viewport_chrome.rs"]
mod viewport_chrome;

pub use self::actions_debug::ChromeRenderResult;
pub(crate) use self::nav_bar::responsive_min_target_px;
pub use self::render::render_desktop_chrome;
use self::styling::muted_selectable_text;
pub use self::styling::{apply_desktop_theme, fit_viewport_texture_size};
pub(crate) use self::styling::{
    paint_focus_ring, paint_focus_ring_if_focused, selectable_button_text,
};

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// User-triggered desktop chrome action emitted during an `egui` frame for consumption by the
/// application coordinator.
///
/// Implements a redacted [`std::fmt::Debug`] representation so passphrases and migration
/// payloads are never emitted into logs or diagnostic output.
#[derive(Clone, PartialEq)]
pub enum ChromeRenderAction {
    /// Operator selected a different tab in the vertical Tab Tree sidebar.
    SelectTab(TabId),
    /// Operator toggled a parent tab's expanded/collapsed branch state in the Tab Tree.
    ToggleTabExpanded {
        /// Identifier of the parent tab whose child visibility is being toggled.
        tab_id: TabId,
        /// Desired expanded state (`true` to show children, `false` to collapse).
        expanded: bool,
    },
    /// Operator requested toggling between Human GUI mode and Autonomous AI Agent mode.
    RequestControlMode(ControlMode),
    /// Operator activated the crimson Emergency Stop control.
    EmergencyStop,
    /// Operator resolved an active [`crate::SafetyPromptModel`] modal action.
    ResolveSafetyPrompt {
        /// Semantic action kind chosen by the operator.
        action: SafetyPromptActionKind,
        /// Optional granular pre-authorization decision.
        pre_auth: Option<PreAuthDecisionCommand>,
    },
    /// Operator dismissed an active [`crate::SafetyPromptModel`] via Escape.
    DismissSafetyPrompt,
    /// Operator updated one or more controls in the Settings drawer.
    UpdateSettings(Box<GranularSettingsModel>),
    /// Operator toggled the bookmark state for the currently active tab.
    ToggleActiveTabBookmark,
    /// Operator removed a bookmark entry by ID in the Bookmarks drawer.
    RemoveBookmark(u64),
    /// Operator removed a browsing history entry by ID in the History drawer.
    RemoveHistoryEntry(u64),
    /// Operator cleared browsing history in the History drawer.
    ClearHistory,
    /// Operator paused an active download item by ID in the Downloads drawer.
    PauseDownload(u64),
    /// Operator resumed a paused download item by ID in the Downloads drawer.
    ResumeDownload(u64),
    /// Operator retried a failed or canceled download item by ID in the Downloads drawer.
    RetryDownload(u64),
    /// Operator requested opening a completed download item by ID in the Downloads drawer.
    OpenDownload(u64),
    /// Operator cancelled an in-progress or paused download item by ID in the Downloads drawer.
    CancelDownload(u64),
    /// Operator removed a download item by ID in the Downloads drawer.
    RemoveDownload(u64),
    /// Operator revoked an active pre-authorization grant by ID in the Settings drawer.
    RevokePreAuthorization(String),
    /// Operator confirmed revoking all active pre-authorization grants and bound cookies in Settings.
    RevokeAllPreAuthorizations,
    /// Operator requested clearing selected browsing data categories in the Settings drawer.
    ClearBrowsingData(ClearBrowsingDataScope),
    /// Operator explicitly requested detaching the desktop window into background mode.
    DetachToBackground,
    /// Operator selected a recently inspected file in the File Metadata Inspector drawer.
    SelectRecentInspectedFile(usize),
    /// Operator requested capturing the active viewport into the Post-Capture Media Editor.
    CaptureViewportToMediaEditor,
    /// Operator requested exporting bookmarks in Netscape HTML format from the Bookmarks drawer.
    ExportBookmarksHtml,
    /// Operator requested importing Netscape HTML bookmarks from the Bookmarks drawer.
    ImportBookmarksHtml(String),
    /// Operator requested exporting bookmarks in RFC 4180 CSV format from the Bookmarks drawer.
    ExportBookmarksCsv,
    /// Operator requested importing RFC 4180 CSV bookmarks from the Bookmarks drawer.
    ImportBookmarksCsv(String),
    /// Operator requested exporting browsing history in RFC 4180 CSV format from the History drawer.
    ExportHistoryCsv,
    /// Operator requested importing browsing history in RFC 4180 CSV format from the History drawer.
    ImportHistoryCsv(String),
    /// Operator requested exporting an Argon2id + XChaCha20Poly1305 encrypted profile bundle.
    ExportEncryptedBundle {
        /// User-supplied encryption passphrase (never logged).
        passphrase: String,
        /// Whether to include bookmarks in the encrypted bundle.
        include_bookmarks: bool,
        /// Whether to include browsing history in the encrypted bundle.
        include_history: bool,
        /// Whether to include browser settings in the encrypted bundle.
        include_settings: bool,
    },
    /// Operator requested decrypting and applying an encrypted profile bundle.
    ImportEncryptedBundle {
        /// Encoded encrypted bundle JSON envelope (never logged).
        payload: String,
        /// User-supplied decryption passphrase (never logged).
        passphrase: String,
        /// Whether to restore bookmarks from the decrypted bundle.
        include_bookmarks: bool,
        /// Whether to restore browsing history from the decrypted bundle.
        include_history: bool,
        /// Whether to restore browser settings from the decrypted bundle.
        include_settings: bool,
    },
    /// Operator scrolled the central web content viewport (in logical points; negative `delta_y` scrolls down).
    ScrollViewport {
        /// Horizontal scroll delta in logical points.
        delta_x: f32,
        /// Vertical scroll delta in logical points.
        delta_y: f32,
    },
    /// Operator zoomed the central web content viewport via keyboard shortcut, `Ctrl/Cmd+Wheel`,
    /// or trackpad pinch gesture (multiplicative factor; `> 1.0` zooms in, `< 1.0` zooms out).
    ZoomViewport {
        /// Multiplicative zoom factor to apply to the active web viewport.
        delta: f32,
    },
    /// Operator requested resetting the central web content viewport zoom level to 100% (`1.0`).
    ResetViewportZoom,
    /// Operator primary-clicked inside the central web content viewport in viewport-local logical coordinates.
    ClickViewport {
        /// Horizontal click coordinate relative to the viewport top-left in logical points.
        local_x: f32,
        /// Vertical click coordinate relative to the viewport top-left in logical points.
        local_y: f32,
    },
    /// Operator typed text or pressed Backspace while a webpage `ViewportNode` owns focus.
    ViewportTextInput {
        /// UTF-8 text to insert into the focused webpage input (empty for pure Backspace).
        text: String,
        /// Number of Unicode scalar values to delete before inserting `text`.
        backspace_count: u32,
    },
    /// Operator cleared the retained Action Log export preview and status in the Action Log drawer.
    ClearActionLogExport,
    /// Operator requested saving the retained redacted Action Log export payload to disk.
    SaveActionLogExport,
}
