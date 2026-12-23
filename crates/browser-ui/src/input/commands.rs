use browser_core::{ControlMode, TabId};
use serde::{Deserialize, Serialize};

use crate::accessibility::ChromeFocusTarget;
use crate::action_log_ui::ActionLogCommand;
use crate::ai_inspector::{AiInspectorCommand, ChatModerationCommand};
use crate::browsing::BrowserControlCommand;
use crate::media_editor_ui::PostCaptureMediaEditCommand;
use crate::metadata_inspector_ui::FileMetadataInspectorCommand;
use crate::safety_prompt::{
    PreAuthDecisionCommand, PreAuthDecisionWithMessage, SafetyPromptActionKind,
};
use crate::tab_context_ui::TabContextCommand;
use crate::translation_ui::TranslationOverrideCommand;

use super::events::AccessibilityActionKind;

/// Typed high-level UI command produced by [`crate::HeadlessUiShell::handle_input_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum UiCommand {
    /// Halts autonomous agent execution and enters Zero-Token Sleep.
    EmergencyStop,
    /// Requests switching the active human <-> AI control mode (e.g., from the Handoff Switch).
    RequestControlMode {
        /// Target control mode requested by the user.
        mode: ControlMode,
    },
    /// Focuses the URL / address bar for keyboard entry.
    FocusUrlBar,
    /// Activates the specified tab.
    SelectTab {
        /// Identifier of the tab to activate.
        tab_id: TabId,
    },
    /// Expands or collapses a parent tab's child subtree.
    ToggleTabExpanded {
        /// Identifier of the parent tab whose branch is toggled.
        tab_id: TabId,
        /// Target expanded state (`true` to expand, `false` to collapse).
        expanded: bool,
    },
    /// Resolves an active [`crate::SafetyPromptModel`] with the user's selected action.
    ResolveSafetyPrompt {
        /// Semantic action chosen in the safety prompt dialog.
        action: SafetyPromptActionKind,
    },
    /// Dismisses an active [`crate::SafetyPromptModel`] without approving the gated action.
    DismissSafetyPrompt,
    /// Activates an interactive node inside the mounted web viewport accessibility subtree.
    ActivateViewportNode {
        /// Engine-local viewport node identifier to activate.
        node_id: u64,
    },
    /// Dispatches an assistive-technology action to a node inside the mounted web viewport.
    PerformViewportAccessibilityAction {
        /// Engine-local viewport node identifier.
        node_id: u64,
        /// Assistive-technology action to execute.
        action: AccessibilityActionKind,
    },
    /// Increases the active web viewport zoom level by one standard step.
    ZoomIn,
    /// Decreases the active web viewport zoom level by one standard step.
    ZoomOut,
    /// Resets the active web viewport zoom level to 100% (`1.0`).
    ResetZoom,
}

/// Unified additive shell command stream emitted by [`crate::HeadlessUiShell`] for
/// core browsing controls, granular pre-authorization decisions, live AI Inspector controls,
/// segmented Action Log operations, post-capture media editing, and file metadata inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "domain", content = "payload", rename_all = "snake_case")]
pub enum ShellActionCommand {
    /// Existing core [`UiCommand`].
    Core(UiCommand),
    /// Core browsing control or drawer command.
    BrowserControl(BrowserControlCommand),
    /// Granular human pre-authorization decision.
    PreAuthDecision(PreAuthDecisionCommand),
    /// Granular human pre-authorization decision paired with an optional sanitized
    /// **Human -> Agent** message (up to 1,000 chars).
    PreAuthDecisionWithMessage(PreAuthDecisionWithMessage),
    /// Per-tab Dual/Secondary Browser Context command (settings, selective copy, or mode toggle).
    TabContext(TabContextCommand),
    /// Live AI Inspector or step-by-step rollback command.
    AiInspector(AiInspectorCommand),
    /// Human-direct AI agent translation override command (`DefaultEnglish`, `OriginalLanguage`,
    /// or validated BCP-47 `UserRequestedLanguage`).
    TranslationOverride(TranslationOverrideCommand),
    /// Human-direct Multi-Agent Text Chat Controls moderation command
    /// (inspect, ban, unban, or silence participant).
    MultiAgentChatModeration(ChatModerationCommand),
    /// Segmented Action Log deletion, export, or import command.
    ActionLog(Box<ActionLogCommand>),
    /// Human-direct Post-Capture Screenshot & Video Editor + Universal Export command.
    PostCaptureMediaEdit(PostCaptureMediaEditCommand),
    /// Human-direct Universal File Metadata & Properties Inspector command.
    FileMetadataInspect(FileMetadataInspectorCommand),
}

/// Typed result of processing an [`super::InputEvent`] through a UI shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InputOutcome {
    /// Event was not consumed by chrome navigation or shortcut handling.
    Unhandled,
    /// Event moved keyboard focus to a new chrome or overlay target.
    FocusChanged {
        /// Newly focused landmark or interactive control.
        target: ChromeFocusTarget,
    },
    /// Event triggered a high-level [`UiCommand`] for the host application to execute.
    Command(UiCommand),
    /// Event updated the optional **Human -> Agent** message draft on an active safety prompt.
    SafetyPromptMessageUpdated {
        /// Sanitized character count of the current draft.
        char_count: usize,
        /// Remaining character budget out of [`browser_core::MAX_AUTH_MESSAGE_CHARS`].
        remaining_chars: usize,
        /// Whether the draft is within the 1,000-character limit and valid for submission.
        valid: bool,
    },
}
