//! Deterministic [`accesskit::NodeId`] constants and role/politeness mapping helpers for
//! [`AccessKitBridge`].

use browser_core::TabId;

use crate::browsing::BrowserDrawerKind;

use super::super::node_ids;
use super::super::{AccessibleRole, LivePoliteness, VIEWPORT_NODE_ID_BASE};
use super::AccessKitBridge;

impl AccessKitBridge {
    /// Deterministic [`accesskit::NodeId`] for the root browser window node.
    pub const ROOT_NODE_ID: accesskit::NodeId = accesskit::NodeId(1);
    /// Deterministic [`accesskit::NodeId`] for the address / URL bar node.
    pub const URL_BAR_NODE_ID: accesskit::NodeId = accesskit::NodeId(2);
    /// Deterministic [`accesskit::NodeId`] for the open-tabs tree container node.
    pub const TAB_TREE_NODE_ID: accesskit::NodeId = accesskit::NodeId(3);
    /// Deterministic [`accesskit::NodeId`] for the Human <-> AI handoff switch control.
    pub const HANDOFF_SWITCH_NODE_ID: accesskit::NodeId = accesskit::NodeId(4);
    /// Deterministic [`accesskit::NodeId`] for the Emergency Stop action button.
    pub const EMERGENCY_STOP_NODE_ID: accesskit::NodeId = accesskit::NodeId(5);
    /// Deterministic [`accesskit::NodeId`] for the granular settings panel landmark.
    pub const SETTINGS_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(6);
    /// Deterministic [`accesskit::NodeId`] for the primary web content viewport landmark.
    pub const WEB_VIEWPORT_NODE_ID: accesskit::NodeId = accesskit::NodeId(7);
    /// Deterministic [`accesskit::NodeId`] for the live-region status/alert announcement node.
    pub const LIVE_ANNOUNCEMENT_NODE_ID: accesskit::NodeId = accesskit::NodeId(8);
    /// Deterministic [`accesskit::NodeId`] for an active modal safety prompt dialog.
    pub const SAFETY_PROMPT_NODE_ID: accesskit::NodeId = accesskit::NodeId(9);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Back button.
    pub const BACK_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(10);
    /// Deterministic [`accesskit::NodeId`] for the Navigate Forward button.
    pub const FORWARD_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(11);
    /// Deterministic [`accesskit::NodeId`] for the Reload / Stop button.
    pub const RELOAD_STOP_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(12);
    /// Deterministic [`accesskit::NodeId`] for the New Tab button.
    pub const NEW_TAB_BUTTON_NODE_ID: accesskit::NodeId = accesskit::NodeId(13);
    /// Deterministic [`accesskit::NodeId`] for the Bookmarks drawer landmark.
    pub const BOOKMARKS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(14);
    /// Deterministic [`accesskit::NodeId`] for the History drawer landmark.
    pub const HISTORY_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(15);
    /// Deterministic [`accesskit::NodeId`] for the Downloads drawer landmark.
    pub const DOWNLOADS_DRAWER_NODE_ID: accesskit::NodeId = accesskit::NodeId(16);
    /// Deterministic [`accesskit::NodeId`] for the Live AI Inspector panel landmark.
    pub const AI_INSPECTOR_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(17);
    /// Deterministic [`accesskit::NodeId`] for the Segmented Action Log panel landmark.
    pub const ACTION_LOG_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(18);
    /// Deterministic [`accesskit::NodeId`] for the Dual/Secondary Tab Context panel landmark.
    pub const TAB_CONTEXT_PANEL_NODE_ID: accesskit::NodeId = accesskit::NodeId(19);
    /// Deterministic [`accesskit::NodeId`] for the optional Agent -> Human message inside a safety prompt.
    pub const SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(20);
    /// Deterministic [`accesskit::NodeId`] for the editable Human -> Agent message input inside a safety prompt.
    pub const SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(21);
    /// Deterministic [`accesskit::NodeId`] for the active tab's context mode badge inside the Tab Context panel.
    pub const TAB_CONTEXT_MODE_BADGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(22);
    /// Deterministic [`accesskit::NodeId`] for the un-bypassable Terminal Sandbox & HITL Gate status badge.
    pub const TAB_CONTEXT_SANDBOX_BADGE_NODE_ID: accesskit::NodeId = accesskit::NodeId(23);
    /// Deterministic [`accesskit::NodeId`] for the Agent Translation Override controls region.
    pub const TRANSLATION_OVERRIDE_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(24);
    /// Deterministic [`accesskit::NodeId`] for the active Agent Translation Override mode status badge.
    pub const TRANSLATION_OVERRIDE_MODE_NODE_ID: accesskit::NodeId = accesskit::NodeId(25);
    /// Deterministic [`accesskit::NodeId`] for the custom BCP-47 language input field.
    pub const TRANSLATION_OVERRIDE_LANGUAGE_INPUT_NODE_ID: accesskit::NodeId =
        accesskit::NodeId(26);
    /// Deterministic [`accesskit::NodeId`] for the Multi-Agent Text Chat Controls policy summary badge.
    pub const MULTI_AGENT_CHAT_POLICY_NODE_ID: accesskit::NodeId = accesskit::NodeId(27);
    /// Deterministic [`accesskit::NodeId`] for the permanently banned chat participants status node.
    pub const MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID: accesskit::NodeId = accesskit::NodeId(28);
    /// Deterministic [`accesskit::NodeId`] for the Post-Capture Media Editor controls region.
    pub const MEDIA_EDITOR_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(29);
    /// Deterministic [`accesskit::NodeId`] for the Post-Capture Media Editor status/validation node.
    pub const MEDIA_EDITOR_STATUS_NODE_ID: accesskit::NodeId = accesskit::NodeId(30);
    /// Deterministic [`accesskit::NodeId`] for the Universal File Metadata Inspector region.
    pub const METADATA_INSPECTOR_SECTION_NODE_ID: accesskit::NodeId = accesskit::NodeId(31);
    /// Deterministic [`accesskit::NodeId`] for the File Metadata Inspector status/spoofing alert node.
    pub const METADATA_INSPECTOR_STATUS_NODE_ID: accesskit::NodeId = accesskit::NodeId(32);
    /// Deterministic [`accesskit::NodeId`] for the floating Find-in-Page search input.
    pub const FIND_IN_PAGE_INPUT_NODE_ID: accesskit::NodeId = accesskit::NodeId(33);
    /// Deterministic [`accesskit::NodeId`] for the `Allow N Times` repeat-count stepper.
    pub const SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID: accesskit::NodeId =
        accesskit::NodeId(node_ids::SAFETY_PROMPT_ALLOW_TIMES_STEPPER);

    /// Base offset for modal safety prompt action button node IDs.
    const SAFETY_PROMPT_ACTION_BASE: u64 = node_ids::SAFETY_PROMPT_ACTION_BASE;
    /// Base offset for per-tab [`accesskit::Role::TreeItem`] node IDs.
    const TAB_NODE_BASE: u64 = node_ids::TAB_NODE_BASE;
    /// Base offset partitioning mounted web viewport nodes into a namespace completely disjoint
    /// from chrome landmarks, modal actions, and tree-tab nodes.
    pub const VIEWPORT_NODE_ID_BASE: u64 = VIEWPORT_NODE_ID_BASE;

    /// Returns the deterministic [`accesskit::NodeId`] assigned to a tab with `tab_id`.
    #[must_use]
    pub const fn tab_node_id(tab_id: TabId) -> accesskit::NodeId {
        accesskit::NodeId(Self::TAB_NODE_BASE.saturating_add(tab_id.0))
    }

    /// Returns the deterministic [`accesskit::NodeId`] assigned to the `index`-th action button
    /// inside an active [`crate::SafetyPromptModel`].
    #[must_use]
    pub const fn safety_prompt_action_node_id(index: usize) -> accesskit::NodeId {
        accesskit::NodeId(Self::SAFETY_PROMPT_ACTION_BASE.saturating_add(index as u64))
    }

    /// Maps an engine-local viewport node identifier into the disjoint viewport [`accesskit::NodeId`]
    /// namespace so viewport nodes can never collide with chrome or tab node IDs.
    #[must_use]
    pub const fn viewport_node_id(node_id: u64) -> accesskit::NodeId {
        accesskit::NodeId(Self::VIEWPORT_NODE_ID_BASE.saturating_add(node_id))
    }

    /// Returns `true` if `id` belongs to the disjoint viewport [`accesskit::NodeId`] namespace.
    #[must_use]
    pub const fn is_viewport_node_id(id: accesskit::NodeId) -> bool {
        id.0 >= Self::VIEWPORT_NODE_ID_BASE
    }

    /// Extracts the engine-local viewport `u64` identifier from a namespaced [`accesskit::NodeId`],
    /// returning `None` for chrome, safety-prompt, and tab node IDs.
    #[must_use]
    pub const fn extract_viewport_node_id(id: accesskit::NodeId) -> Option<u64> {
        if id.0 >= Self::VIEWPORT_NODE_ID_BASE {
            Some(id.0 - Self::VIEWPORT_NODE_ID_BASE)
        } else {
            None
        }
    }

    /// Maps a toolkit-agnostic [`AccessibleRole`] to its corresponding [`accesskit::Role`].
    #[must_use]
    pub const fn map_role(role: AccessibleRole) -> accesskit::Role {
        match role {
            AccessibleRole::Tree => accesskit::Role::Tree,
            AccessibleRole::TreeItem => accesskit::Role::TreeItem,
            AccessibleRole::TextInput => accesskit::Role::TextInput,
            AccessibleRole::Status => accesskit::Role::Status,
            AccessibleRole::Alert => accesskit::Role::Alert,
            AccessibleRole::AlertDialog => accesskit::Role::AlertDialog,
            AccessibleRole::Button => accesskit::Role::Button,
        }
    }

    /// Maps a toolkit-agnostic [`LivePoliteness`] to its corresponding [`accesskit::Live`].
    #[must_use]
    pub const fn map_live(politeness: LivePoliteness) -> accesskit::Live {
        match politeness {
            LivePoliteness::Polite => accesskit::Live::Polite,
            LivePoliteness::Assertive => accesskit::Live::Assertive,
        }
    }

    pub(super) const fn drawer_node_id(drawer: BrowserDrawerKind) -> accesskit::NodeId {
        match drawer {
            BrowserDrawerKind::Bookmarks => Self::BOOKMARKS_DRAWER_NODE_ID,
            BrowserDrawerKind::History => Self::HISTORY_DRAWER_NODE_ID,
            BrowserDrawerKind::Downloads => Self::DOWNLOADS_DRAWER_NODE_ID,
            BrowserDrawerKind::AiInspector => Self::AI_INSPECTOR_PANEL_NODE_ID,
            BrowserDrawerKind::ActionLog => Self::ACTION_LOG_PANEL_NODE_ID,
        }
    }
}
