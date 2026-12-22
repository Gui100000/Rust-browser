use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::ai_inspector::MultiAgentChatAccessibilitySummary;
use crate::browsing::{BrowserDrawerKind, FindInPageModel, TabNavigationState};
use crate::handoff_ui::HandoffSwitchState;
use crate::layout::ResponsiveLayout;
use crate::media_editor_ui::PostCaptureMediaEditorAccessibilitySummary;
use crate::metadata_inspector_ui::FileMetadataInspectorAccessibilitySummary;
use crate::safety_prompt::SafetyPromptModel;
use crate::tab_context_ui::TabContextAccessibilitySummary;
use crate::translation_ui::TranslationOverrideAccessibilitySummary;

use super::{
    FocusState, StatusAnnouncement, TabTreeModel, UrlBarModel, ViewportAccessibilitySubtree,
};

/// Complete, toolkit-agnostic accessibility snapshot emitted by [`crate::HeadlessUiShell`]
/// for OS screen-reader adapters (such as future `AccessKit` bridges) and headless test observers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibilitySnapshot {
    /// Active BCP 47 UI language tag propagated across browser chrome (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
    /// Whether reduced motion is active for chrome transitions (WCAG 2.2 SC 2.3.3).
    #[serde(default)]
    pub prefers_reduced_motion: bool,
    /// Current keyboard focus state and overlay restoration target (WCAG 2.2 SC 2.4.3 & SC 2.4.7).
    pub focus: FocusState,
    /// Current accessible tree-tab hierarchy (WCAG 2.2 SC 1.3.1 & SC 4.1.2).
    pub tab_tree: TabTreeModel,
    /// Current accessible address bar state (WCAG 2.2 SC 4.1.2).
    pub url_bar: UrlBarModel,
    /// Current Human <-> AI handoff switch state and live announcement.
    pub handoff_switch: HandoffSwitchState,
    /// Active blocking confirmation prompt, if one is currently open.
    pub safety_prompt: Option<SafetyPromptModel>,
    /// Most recent live-region status or alert announcement emitted by the shell.
    pub latest_announcement: StatusAnnouncement,
    /// Mounted web viewport accessibility subtree with window-translated bounds, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport_subtree: Option<ViewportAccessibilitySubtree>,
    /// Current tab navigation availability flags (Back/Forward/Loading).
    #[serde(default)]
    pub navigation_state: TabNavigationState,
    /// Currently open browsing drawer or inspector panel, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_drawer: Option<BrowserDrawerKind>,
    /// Active per-tab Dual/Secondary Browser Context accessibility summary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tab_context: Option<TabContextAccessibilitySummary>,
    /// Active Agent Translation Override accessibility summary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub translation_override: Option<TranslationOverrideAccessibilitySummary>,
    /// Active Multi-Agent Text Chat Controls accessibility summary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multi_agent_chat: Option<MultiAgentChatAccessibilitySummary>,
    /// Active Post-Capture Screenshot & Video Editor accessibility summary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_editor: Option<PostCaptureMediaEditorAccessibilitySummary>,
    /// Active Universal File Metadata & Properties Inspector accessibility summary, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_inspector: Option<FileMetadataInspectorAccessibilitySummary>,
    /// Active floating Find-in-Page search bar state, if open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub find_in_page: Option<FindInPageModel>,
    /// Active responsive layout geometry used as deterministic headless fallback chrome bounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<ResponsiveLayout>,
}

/// Toolkit-agnostic observer interface receiving [`AccessibilitySnapshot`] updates on every
/// accessibility-relevant UI state transition.
pub trait AccessibilityBridge: Send + Sync {
    /// Publishes the latest [`AccessibilitySnapshot`] to the underlying assistive-technology bridge.
    fn publish(&mut self, snapshot: AccessibilitySnapshot);
}

/// Default zero-cost [`AccessibilityBridge`] implementation that discards snapshots.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NoopAccessibilityBridge;

impl AccessibilityBridge for NoopAccessibilityBridge {
    fn publish(&mut self, _snapshot: AccessibilitySnapshot) {}
}

/// Thread-safe, cloneable [`AccessibilityBridge`] that records every published
/// [`AccessibilitySnapshot`] in order for inspection in tests and headless diagnostics.
///
/// Cloning a [`RecordingAccessibilityBridge`] shares the same underlying recording buffer so
/// callers can retain a handle after transferring a boxed clone to [`crate::HeadlessUiShell`].
#[derive(Debug, Default, Clone)]
pub struct RecordingAccessibilityBridge {
    snapshots: Arc<Mutex<Vec<AccessibilitySnapshot>>>,
}

impl RecordingAccessibilityBridge {
    /// Creates an empty [`RecordingAccessibilityBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned copy of all snapshots recorded so far in emission order.
    #[must_use]
    pub fn snapshots(&self) -> Vec<AccessibilitySnapshot> {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the most recently published [`AccessibilitySnapshot`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<AccessibilitySnapshot> {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// Returns the number of snapshots recorded so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no snapshots have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all recorded snapshots.
    pub fn clear(&self) {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl AccessibilityBridge for RecordingAccessibilityBridge {
    fn publish(&mut self, snapshot: AccessibilitySnapshot) {
        self.snapshots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(snapshot);
    }
}
