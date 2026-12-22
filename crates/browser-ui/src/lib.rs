//! Responsive, touch-and-desktop-ready UI architecture boundaries for PC, Tablet, and Phone.
//!
//! `browser-ui` keeps its default build (`default = []`) toolkit-free so responsive layout
//! breakpoints, input abstractions, handoff controls, accessibility models, and settings models
//! remain testable and portable across desktop and mobile targets, while opt-in `gui-wgpu`
//! provides the `wgpu_host` (`egui` + `wgpu` + `winit` + `AccessKit`) desktop GUI host.
//!
//! # Example
//!
//! ```rust
//! use browser_core::{ControlMode, HandoffState, InMemoryTabManager, TabManager, ViewportSize};
//! use browser_ui::{
//!     ChromeFocusTarget, HeadlessUiShell, InputEvent, InputOutcome, LayoutMode, SafeAreaInsets,
//!     UiCommand, UiShell,
//! };
//!
//! let mut tabs = InMemoryTabManager::new("doc-session");
//! tabs.create_tab("https://www.rust-lang.org").unwrap();
//!
//! let mut shell = HeadlessUiShell::new(
//!     ViewportSize::new(1440, 900, 1.0),
//!     HandoffState::Active {
//!         mode: ControlMode::HumanGui,
//!     },
//! );
//! shell.sync_tabs(&tabs.list_tabs());
//! assert_eq!(shell.layout().mode, LayoutMode::DesktopMultiPane);
//! assert_eq!(shell.url_bar().value, "https://www.rust-lang.org");
//! assert!(shell.url_bar().is_secure);
//!
//! // Keyboard focus navigation follows deterministic WCAG 2.2 landmark order.
//! assert_eq!(
//!     shell.handle_input_command(InputEvent::FocusNext),
//!     InputOutcome::FocusChanged {
//!         target: ChromeFocusTarget::TabTree,
//!     }
//! );
//!
//! // Emergency stop hotkey produces a typed command and latches the stop state.
//! assert_eq!(
//!     shell.handle_input_command(InputEvent::EmergencyStopHotkey),
//!     InputOutcome::Command(UiCommand::EmergencyStop)
//! );
//! assert!(shell.emergency_stop_triggered());
//!
//! // Adapting to a compact phone viewport switches to bottom-reachable chrome.
//! shell.update_viewport(
//!     ViewportSize::new(390, 844, 3.0),
//!     SafeAreaInsets {
//!         top: 47,
//!         bottom: 34,
//!         left: 0,
//!         right: 0,
//!     },
//! );
//! assert_eq!(shell.layout().mode, LayoutMode::PhoneCompactSinglePane);
//! assert!(!shell.layout().show_tab_sidebar);
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Toolkit-agnostic WCAG 2.2 accessibility roles, focus state, live announcements, and tab/URL models.
pub mod accessibility;
/// Segmented human/AI/LLM action-log viewer, error-analysis badges, and export/import models.
pub mod action_log_ui;
/// Live AI inspector, multi-agent bridge stream, and step-by-step rollback UI models.
pub mod ai_inspector;
/// Core browsing controls (Back/Forward/Reload/Stop/NewTab) and Bookmarks/History/Downloads drawers.
pub mod browsing;
/// UI view model for the Human <-> AI Handoff switch and Emergency Stop status badge.
pub mod handoff_ui;
/// Main-thread [`UiHost`] boundary and thread-safe [`HostBridgeState`] for `Headless <-> Gui` hot-swap.
pub mod host;
/// Unified pointer, touch, keyboard, and remappable shortcut input abstractions.
pub mod input;
/// Responsive PC, Tablet, and Phone layout breakpoints, safe-area clamping, and focus landmarks.
pub mod layout;
/// Post-Capture Screenshot & Video Editor + Universal Export UI models, commands, and layout.
pub mod media_editor_ui;
/// Universal File Metadata & Properties Inspector UI models, commands, and layout.
pub mod metadata_inspector_ui;
/// Accessible Human-in-the-Loop safety confirmation prompt models for taint and handoff gates.
pub mod safety_prompt;
/// Granular user-facing settings model bridging `browser-ui` and [`browser_core::BrowserConfig`].
pub mod settings;
/// Toolkit-agnostic [`UiShell`] trait and state-only [`HeadlessUiShell`] implementation.
pub mod shell;
/// Per-tab Dual/Secondary Browser Context controls, selective copy UI, and sandbox invariant badges.
pub mod tab_context_ui;
/// Human-facing AI agent translation override controls (`DefaultEnglish`, `OriginalLanguage`,
/// and validated BCP-47 `UserRequestedLanguage`).
pub mod translation_ui;
/// Main-thread `wgpu 30` + `egui 0.38` + `winit 0.30` + `AccessKit 0.25` desktop [`UiHost`].
#[cfg(feature = "gui-wgpu")]
pub mod wgpu_host;

#[cfg(feature = "accesskit")]
pub use accessibility::AccessKitBridge;
pub use accessibility::{
    AccessibilityBridge, AccessibilitySnapshot, AccessibleRole, AnnouncementSeverity,
    ChromeFocusTarget, FocusState, FocusVisibleMode, LivePoliteness, NoopAccessibilityBridge,
    RecordingAccessibilityBridge, StatusAnnouncement, TabTreeModel, TabTreeNode, UrlBarModel,
    VIEWPORT_NODE_ID_BASE, ViewportAccessibilityNode, ViewportAccessibilitySubtree, ViewportBounds,
    ViewportNodeRole,
};
pub use action_log_ui::{ActionLogCommand, ActionLogViewerModel};
pub use ai_inspector::{
    AgentActivityEntry, AgentActivityKind, AgentCheckpointSummary, AiInspectorCommand,
    AiInspectorModel, BannedParticipantRecord, ChatModerationAction, ChatModerationCommand,
    CircuitBreakerTelemetry, InspectedParticipantSummary, MAX_CHAT_PARTICIPANT_ID_LEN,
    MULTI_AGENT_CHAT_MAX_MESSAGE_CHARS, MULTI_AGENT_CHAT_MIN_INTERVAL_MS,
    MULTI_AGENT_CHAT_POLICY_SUMMARY, MultiAgentChatAccessibilitySummary,
    MultiAgentChatPolicySummary,
};
pub use browsing::{
    BookmarkEntry, BookmarksDrawerModel, BrowserControlCommand, BrowserDrawerKind, DownloadItem,
    DownloadStatus, DownloadsDrawerModel, FindInPageModel, HistoryDrawerModel, HistoryEntry,
    MAX_FIND_QUERY_CHARS, PreAuthGrantSummary, TabNavigationState,
};
pub use handoff_ui::{
    HandoffPacketSummaryItem, HandoffSwitchState, HandoffWorkspaceSummaryModel,
    MAX_HANDOFF_SUMMARY_TITLE_CHARS,
};
pub use host::{
    DEFAULT_MAX_PENDING_COMMANDS, DirtyRect, FramePayloadRef, FrameSurfaceUpdate,
    GraphicsStackProfile, HeadlessStubUiHost, HostBridgeState, MAX_CPU_RGBA_DIMENSION,
    SurfaceAttachmentState, TextureHandleId, UiHost, UiHostCommand, UiHostError, UiHostEvent,
};
pub use input::{
    AccessibilityActionKind, ArrowDirection, FocusExitDirection, InputEvent, InputOutcome,
    PointerButton, ShellActionCommand, ShortcutAction, ShortcutBinding, ShortcutMap,
    SwipeDirection, UiCommand, VIEWPORT_ZOOM_STEP_FACTOR,
};
pub use layout::{
    ChromePlacement, LayoutMode, LayoutScaleMetrics, Rect, ResponsiveLayout, SafeAreaInsets,
    ViewportOrientation,
};
pub use media_editor_ui::{
    LoadedMediaCaptureSummary, MAX_MEDIA_CAPTURE_ID_LEN, MAX_MEDIA_DIMENSION, MAX_MEDIA_FPS,
    MAX_MEDIA_ZOOM_FACTOR, MIN_MEDIA_DIMENSION, MIN_MEDIA_FPS, MIN_MEDIA_ZOOM_FACTOR,
    MediaCaptureKind, MediaExportFormatOption, MediaFocalAnchorPreset, MediaResizeModeOption,
    MediaZoomPreset, PostCaptureMediaEditCommand, PostCaptureMediaEditorAccessibilitySummary,
    PostCaptureMediaEditorLayout, PostCaptureMediaEditorModel,
};
pub use metadata_inspector_ui::{
    EXTENSION_MISMATCH_WARNING_BADGE, FileMetadataInspectorAccessibilitySummary,
    FileMetadataInspectorCommand, FileMetadataInspectorLayout, FileMetadataInspectorModel,
    InspectedFileSummary, MAX_INSPECT_FILE_REF_CHARS, MAX_RECENT_INSPECTED_FILES,
    MAX_UI_EMBEDDED_METADATA_ENTRIES, MAX_UI_METADATA_FIELD_CHARS, MAX_UI_METADATA_PROPERTIES,
    MetadataPropertyEntry, SanitizedEmbeddedMetadataEntry,
};
pub use safety_prompt::{
    MAX_ALLOW_TIMES_COUNT, MIN_ALLOW_TIMES_COUNT, PreAuthDecisionCommand,
    PreAuthDecisionWithMessage, PreAuthRiskDetails, SafetyPromptAction, SafetyPromptActionKind,
    SafetyPromptLayout, SafetyPromptModel, SafetyPromptSource, format_allow_times_label,
};
pub use settings::{AgentAutonomyLevel, GranularSettingsModel, ThemePreference};
pub use shell::{CompatibilityNotice, HeadlessUiShell, UiShell};
pub use tab_context_ui::{
    DUAL_ISOLATED_BADGE_LABEL, HITL_TERMINAL_GATE_INVARIANT_LABEL,
    SANDBOX_AND_HITL_INVARIANT_BADGE, TERMINAL_SANDBOX_INVARIANT_LABEL,
    TabContextAccessibilitySummary, TabContextCommand, TabContextPanelLayout, TabContextPanelModel,
    UNIFIED_SHARED_BADGE_LABEL,
};
pub use translation_ui::{
    AgentTranslationOverrideMode, DEFAULT_ENGLISH_BADGE_LABEL, MAX_BCP47_TAG_LEN,
    ORIGINAL_LANGUAGE_BADGE_LABEL, TranslationOverrideAccessibilitySummary,
    TranslationOverrideCommand, TranslationOverrideLayout, TranslationOverrideModel,
    validate_and_canonicalize_bcp47_tag,
};
#[cfg(feature = "gui-wgpu")]
pub use wgpu_host::{
    AccessKitForwardingSink, ChromeDrawerInputState, ChromeRenderAction, ChromeRenderResult,
    DesktopAccessKitAdapter, DesktopLoopCallbackEvent, LoopbackControlBridge,
    PRIMARY_GPU_VIEWPORT_HANDLE, RecordingAccessKitSink, ViewportSurfaceBinding,
    ViewportTextureStore, WgpuEguiUiHost, WgpuHostConfig, WgpuHostError, WgpuHostProxy,
    format_desktop_window_title, render_desktop_chrome,
};
#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
pub use wgpu_host::{
    CpuRgbaFallbackFn, GpuViewportFramePayload, GpuViewportRenderFn, OffscreenGpuViewportTexture,
    WgpuHostEvent, WinitAccessKitSink,
};
