use browser_core::{TabId, default_ui_language};
use serde::{Deserialize, Serialize};

/// Toolkit-agnostic semantic role aligned with WCAG 2.2 SC 4.1.2 and AccessKit/ARIA roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessibleRole {
    /// Hierarchical tree container (e.g., vertical tree-tab list).
    Tree,
    /// Individual item within a [`Self::Tree`].
    TreeItem,
    /// Single-line text entry control (e.g., URL/address bar).
    TextInput,
    /// Polite live-region status message (WCAG 2.2 SC 4.1.3 / ARIA22).
    Status,
    /// Assertive alert live region for urgent interruptions (WCAG 2.2 SC 4.1.3 / ARIA19).
    Alert,
    /// Blocking safety or confirmation dialog requiring human decision.
    AlertDialog,
    /// Keyboard- and pointer-activatable action button.
    Button,
}

/// Live-region announcement politeness for screen readers (WCAG 2.2 SC 4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LivePoliteness {
    /// Announced when assistive technology is idle (routine mode transitions).
    Polite,
    /// Announced immediately, interrupting current speech (emergency stops, circuit breaker).
    Assertive,
}

/// Visual and semantic severity of a live-region status announcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnnouncementSeverity {
    /// Routine informational status update.
    #[default]
    Info,
    /// Non-fatal cautionary notice.
    Warning,
    /// Actionable error rendered as a high-contrast dismissible status pill.
    Error,
}

/// Live-region status announcement payload emitted without moving keyboard focus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusAnnouncement {
    /// Semantic live-region role ([`AccessibleRole::Status`] or [`AccessibleRole::Alert`]).
    pub role: AccessibleRole,
    /// Screen-reader announcement urgency (polite vs. assertive).
    pub politeness: LivePoliteness,
    /// Visual and semantic severity of this announcement.
    #[serde(default)]
    pub severity: AnnouncementSeverity,
    /// Human-readable message spoken or displayed by assistive technologies.
    pub message: String,
    /// Monotonically increasing sequence identifier used to detect new announcements.
    pub sequence: u64,
    /// BCP 47 language tag for this announcement (WCAG 2.2 SC 3.1.1 / 3.1.2).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for StatusAnnouncement {
    fn default() -> Self {
        Self::polite("Ready", 0)
    }
}

impl StatusAnnouncement {
    /// Creates a polite `Status` announcement (WCAG 2.2 SC 4.1.3 / ARIA22).
    #[must_use]
    pub fn polite(message: impl Into<String>, sequence: u64) -> Self {
        Self {
            role: AccessibleRole::Status,
            politeness: LivePoliteness::Polite,
            severity: AnnouncementSeverity::Info,
            message: message.into(),
            sequence,
            lang: default_ui_language(),
        }
    }

    /// Creates an assertive `Alert` announcement (WCAG 2.2 SC 4.1.3 / ARIA19).
    #[must_use]
    pub fn assertive(message: impl Into<String>, sequence: u64) -> Self {
        Self {
            role: AccessibleRole::Alert,
            politeness: LivePoliteness::Assertive,
            severity: AnnouncementSeverity::Info,
            message: message.into(),
            sequence,
            lang: default_ui_language(),
        }
    }

    /// Creates an assertive `Alert` error announcement with [`AnnouncementSeverity::Error`].
    #[must_use]
    pub fn error(message: impl Into<String>, sequence: u64) -> Self {
        Self {
            role: AccessibleRole::Alert,
            politeness: LivePoliteness::Assertive,
            severity: AnnouncementSeverity::Error,
            message: message.into(),
            sequence,
            lang: default_ui_language(),
        }
    }

    /// Returns this announcement with its [`AnnouncementSeverity`] set to `severity`.
    #[must_use]
    pub const fn with_severity(mut self, severity: AnnouncementSeverity) -> Self {
        self.severity = severity;
        self
    }

    /// Returns this announcement with its BCP 47 `lang` tag set to `lang`.
    #[must_use]
    pub fn with_lang(mut self, lang: impl Into<String>) -> Self {
        self.lang = lang.into();
        self
    }
}

/// Deterministic focusable landmark or interactive item within browser chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "target", content = "id", rename_all = "snake_case")]
pub enum ChromeFocusTarget {
    /// Address and search input bar.
    UrlBar,
    /// Tree-tab container landmark.
    TabTree,
    /// Specific visible tab node inside [`Self::TabTree`].
    TabItem(TabId),
    /// Human <-> AI handoff mode control.
    HandoffSwitch,
    /// Emergency stop action button.
    EmergencyStopButton,
    /// Granular settings panel landmark.
    SettingsPanel,
    /// Primary web content viewport.
    WebViewport,
    /// Specific focusable node inside the mounted web viewport accessibility subtree.
    ViewportNode(u64),
    /// Action button (by index) inside an active modal safety prompt.
    SafetyPromptAction(usize),
    /// Navigate Back chrome button.
    BackButton,
    /// Navigate Forward chrome button.
    ForwardButton,
    /// Reload / Stop chrome button.
    ReloadStopButton,
    /// New Tab chrome button.
    NewTabButton,
    /// Bookmarks drawer landmark.
    BookmarksDrawer,
    /// History drawer landmark.
    HistoryDrawer,
    /// Downloads drawer landmark.
    DownloadsDrawer,
    /// Live AI Inspector panel landmark.
    AiInspectorPanel,
    /// Segmented Action Log panel landmark.
    ActionLogPanel,
    /// Per-tab Dual/Secondary Context control panel landmark.
    TabContextPanel,
    /// Optional **Human -> Agent** text input inside an active modal safety prompt.
    SafetyPromptMessageInput,
    /// Agent Translation Override controls region landmark.
    TranslationOverrideSection,
    /// Custom BCP-47 language input field inside the Agent Translation Override section.
    TranslationOverrideLanguageInput,
    /// Post-Capture Screenshot & Video Editor panel landmark.
    MediaEditorPanel,
    /// Universal File Metadata & Properties Inspector panel landmark.
    MetadataInspectorPanel,
    /// Single-line text search input inside the floating Find-in-Page bar.
    FindInPageInput,
}

/// Visibility mode for the keyboard focus indicator (WCAG 2.2 SC 2.4.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusVisibleMode {
    /// High-visibility focus ring triggered by keyboard navigation.
    #[default]
    Keyboard,
    /// Pointer/touch interaction active.
    Pointer,
    /// Focus indicator hidden.
    Hidden,
}

/// Current keyboard focus state across browser chrome and modal overlays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FocusState {
    /// Landmark or control that currently holds keyboard focus.
    pub active_target: ChromeFocusTarget,
    /// Prior landmark saved when entering a modal overlay so focus can be restored on dismiss.
    pub previous_target: Option<ChromeFocusTarget>,
    /// Visibility policy for the focus indicator ring.
    pub focus_visible: FocusVisibleMode,
    /// Whether keyboard focus is currently scoped inside an active modal overlay.
    pub overlay_active: bool,
}

impl FocusState {
    /// Creates a new [`FocusState`] positioned on `initial_target`.
    #[must_use]
    pub const fn new(initial_target: ChromeFocusTarget) -> Self {
        Self {
            active_target: initial_target,
            previous_target: None,
            focus_visible: FocusVisibleMode::Keyboard,
            overlay_active: false,
        }
    }

    /// Moves focus directly to `target` with the specified focus-indicator visibility mode.
    pub fn move_to(&mut self, target: ChromeFocusTarget, visible: FocusVisibleMode) {
        self.active_target = target;
        self.focus_visible = visible;
    }

    /// Moves focus into a modal overlay while saving the prior landmark for safe restoration.
    pub fn enter_overlay(&mut self, overlay_target: ChromeFocusTarget) {
        if !self.overlay_active {
            self.previous_target = Some(self.active_target);
        }
        self.overlay_active = true;
        self.active_target = overlay_target;
        self.focus_visible = FocusVisibleMode::Keyboard;
    }

    /// Exits an active modal overlay and restores focus to the prior landmark (WCAG 2.2 SC 2.1.2).
    pub fn dismiss_overlay(&mut self) {
        if let Some(previous) = self.previous_target.take() {
            self.active_target = previous;
        }
        self.overlay_active = false;
        self.focus_visible = FocusVisibleMode::Keyboard;
    }
}
