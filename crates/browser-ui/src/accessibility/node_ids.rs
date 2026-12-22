//! Deterministic raw `u64` accessibility node identifiers shared between
//! [`crate::HeadlessUiShell`] assistive action routing and [`crate::AccessKitBridge`].
//!
//! Compiled unconditionally (even with `--no-default-features`) so `HeadlessUiShell`
//! can resolve chrome, tab, safety-prompt, and viewport node IDs across desktop,
//! headless, and mobile FFI builds without pulling in the `accesskit` crate.

#![allow(dead_code)]

use browser_core::TabId;

/// Root browser window node ID (`1`).
pub const ROOT: u64 = 1;
/// Address / URL bar node ID (`2`).
pub const URL_BAR: u64 = 2;
/// Open-tabs tree container node ID (`3`).
pub const TAB_TREE: u64 = 3;
/// Human <-> AI handoff switch control node ID (`4`).
pub const HANDOFF_SWITCH: u64 = 4;
/// Emergency Stop action button node ID (`5`).
pub const EMERGENCY_STOP: u64 = 5;
/// Granular settings panel landmark node ID (`6`).
pub const SETTINGS_PANEL: u64 = 6;
/// Primary web content viewport landmark node ID (`7`).
pub const WEB_VIEWPORT: u64 = 7;
/// Live-region status/alert announcement node ID (`8`).
pub const LIVE_ANNOUNCEMENT: u64 = 8;
/// Active modal safety prompt dialog node ID (`9`).
pub const SAFETY_PROMPT: u64 = 9;
/// Navigate Back button node ID (`10`).
pub const BACK_BUTTON: u64 = 10;
/// Navigate Forward button node ID (`11`).
pub const FORWARD_BUTTON: u64 = 11;
/// Reload / Stop button node ID (`12`).
pub const RELOAD_STOP_BUTTON: u64 = 12;
/// New Tab button node ID (`13`).
pub const NEW_TAB_BUTTON: u64 = 13;
/// Bookmarks drawer landmark node ID (`14`).
pub const BOOKMARKS_DRAWER: u64 = 14;
/// History drawer landmark node ID (`15`).
pub const HISTORY_DRAWER: u64 = 15;
/// Downloads drawer landmark node ID (`16`).
pub const DOWNLOADS_DRAWER: u64 = 16;
/// Live AI Inspector panel landmark node ID (`17`).
pub const AI_INSPECTOR_PANEL: u64 = 17;
/// Segmented Action Log panel landmark node ID (`18`).
pub const ACTION_LOG_PANEL: u64 = 18;
/// Dual/Secondary Tab Context panel landmark node ID (`19`).
pub const TAB_CONTEXT_PANEL: u64 = 19;
/// Optional Agent -> Human message inside a safety prompt (`20`).
pub const SAFETY_PROMPT_AGENT_MESSAGE: u64 = 20;
/// Editable Human -> Agent message input inside a safety prompt (`21`).
pub const SAFETY_PROMPT_HUMAN_MESSAGE: u64 = 21;
/// Active tab's context mode badge inside the Tab Context panel (`22`).
pub const TAB_CONTEXT_MODE_BADGE: u64 = 22;
/// Un-bypassable Terminal Sandbox & HITL Gate status badge (`23`).
pub const TAB_CONTEXT_SANDBOX_BADGE: u64 = 23;
/// Agent Translation Override controls region (`24`).
pub const TRANSLATION_OVERRIDE_SECTION: u64 = 24;
/// Active Agent Translation Override mode status badge (`25`).
pub const TRANSLATION_OVERRIDE_MODE: u64 = 25;
/// Custom BCP-47 language input field (`26`).
pub const TRANSLATION_OVERRIDE_LANGUAGE_INPUT: u64 = 26;
/// Multi-Agent Text Chat Controls policy summary badge (`27`).
pub const MULTI_AGENT_CHAT_POLICY: u64 = 27;
/// Permanently banned chat participants status node (`28`).
pub const MULTI_AGENT_CHAT_BANNED_LIST: u64 = 28;
/// Post-Capture Media Editor controls region (`29`).
pub const MEDIA_EDITOR_SECTION: u64 = 29;
/// Post-Capture Media Editor status/validation node (`30`).
pub const MEDIA_EDITOR_STATUS: u64 = 30;
/// Universal File Metadata Inspector region (`31`).
pub const METADATA_INSPECTOR_SECTION: u64 = 31;
/// File Metadata Inspector status/spoofing alert node (`32`).
pub const METADATA_INSPECTOR_STATUS: u64 = 32;
/// Floating Find-in-Page search input node (`33`).
pub const FIND_IN_PAGE_INPUT: u64 = 33;
/// Numeric repeat-count stepper for `Allow N Times` inside a pre-authorization safety prompt (`34`).
pub const SAFETY_PROMPT_ALLOW_TIMES_STEPPER: u64 = 34;

/// Base offset for modal safety prompt action button node IDs (`1_000..1_000_000`).
pub const SAFETY_PROMPT_ACTION_BASE: u64 = 1_000;
/// Base offset for per-tab `TreeItem` node IDs (`1_000_000..VIEWPORT_NODE_ID_BASE`).
pub const TAB_NODE_BASE: u64 = 1_000_000;
/// Base offset partitioning mounted web viewport nodes into a namespace disjoint from chrome,
/// safety-prompt actions, and tree-tab nodes.
pub const VIEWPORT_NODE_ID_BASE: u64 = super::VIEWPORT_NODE_ID_BASE;

/// Extracts a 0-based safety prompt action index from `id` if it falls in the safety-prompt
/// action namespace (`SAFETY_PROMPT_ACTION_BASE..TAB_NODE_BASE`).
#[must_use]
pub const fn extract_safety_prompt_action_index(id: u64) -> Option<usize> {
    if id >= SAFETY_PROMPT_ACTION_BASE && id < TAB_NODE_BASE {
        Some((id - SAFETY_PROMPT_ACTION_BASE) as usize)
    } else {
        None
    }
}

/// Extracts a [`TabId`] from `id` if it falls in the tab-tree item namespace
/// (`TAB_NODE_BASE..VIEWPORT_NODE_ID_BASE`).
#[must_use]
pub const fn extract_tab_id(id: u64) -> Option<TabId> {
    if id >= TAB_NODE_BASE && id < VIEWPORT_NODE_ID_BASE {
        Some(TabId(id - TAB_NODE_BASE))
    } else {
        None
    }
}
