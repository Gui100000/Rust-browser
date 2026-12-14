//! Toolkit-agnostic UI state, commands, and responsive layout geometry for per-tab
//! Dual/Secondary Browser Context controls (`browser_core::TabContextMode`,
//! `SecondaryTabContext`, and `SelectiveCopyItem`).
//!
//! # Un-bypassable Security Boundary Invariant
//!
//! Every mode—both [`browser_core::TabContextMode::DualIsolated`] (default) and
//! [`browser_core::TabContextMode::UnifiedShared`] (explicit human opt-in with risk acknowledgment)—always
//! displays and enforces that **Agent Terminal Sandboxing & HITL Gate remain strictly enforced**.

use std::collections::BTreeMap;

use browser_core::{
    CoreError, DeviceFormFactor, SecondaryTabContext, SelectiveCopyItem, SelectiveCopyRecord,
    TabContextMode, TabId, TrustLevel, UnifiedSharedRiskAck, default_ui_language,
};
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

/// Human-readable mode badge for [`TabContextMode::DualIsolated`].
pub const DUAL_ISOLATED_BADGE_LABEL: &str = "Dual Isolated (Default)";

/// Human-readable mode badge for [`TabContextMode::UnifiedShared`].
pub const UNIFIED_SHARED_BADGE_LABEL: &str = "Unified Shared (Opt-in Risk)";

/// Un-bypassable status label indicating that Agent Terminal Sandboxing is always enforced.
pub const TERMINAL_SANDBOX_INVARIANT_LABEL: &str =
    "Agent Terminal Sandboxing: Strictly Enforced (All Modes)";

/// Un-bypassable status label indicating that the HITL real-terminal promotion gate is always enforced.
pub const HITL_TERMINAL_GATE_INVARIANT_LABEL: &str =
    "HITL Real-Terminal Promotion Gate: Strictly Enforced (All Modes)";

/// Combined un-bypassable status badge surfaced in both Dual Isolated and Unified Shared modes.
pub const SANDBOX_AND_HITL_INVARIANT_BADGE: &str =
    "Agent Terminal Sandboxing & HITL Gate: Strictly Enforced in All Modes";

/// Additive UI command emitted when the human operator inspects, edits, selectively copies into,
/// or toggles a tab's [`SecondaryTabContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum TabContextCommand {
    /// Inserts or updates a per-tab isolated agent setting (`key`/`value`).
    SetAgentSetting {
        /// Target tab identifier.
        tab_id: TabId,
        /// Validated setting key.
        key: String,
        /// Validated setting value.
        value: String,
    },
    /// Removes a per-tab isolated agent setting by key.
    RemoveAgentSetting {
        /// Target tab identifier.
        tab_id: TabId,
        /// Setting key to remove.
        key: String,
    },
    /// Selectively copies a single item from Human -> Agent for `tab_id`.
    SelectiveCopyFromHuman {
        /// Target tab identifier.
        tab_id: TabId,
        /// Individual item being copied from Human -> Agent.
        item: SelectiveCopyItem,
    },
    /// Opts `tab_id` into [`TabContextMode::UnifiedShared`] with explicit human risk acknowledgment.
    OptInUnifiedShared {
        /// Target tab identifier.
        tab_id: TabId,
        /// Non-empty human risk acknowledgment confirmation string.
        risk_acknowledgment: String,
    },
    /// Restores `tab_id` to the default [`TabContextMode::DualIsolated`] mode.
    RestoreDualIsolated {
        /// Target tab identifier.
        tab_id: TabId,
    },
}

/// Accessible summary of the active tab's dual/secondary context state included in
/// [`crate::AccessibilitySnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabContextAccessibilitySummary {
    /// Active tab identifier, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tab_id: Option<TabId>,
    /// Active [`TabContextMode`] for the current tab (`DualIsolated` by default).
    pub mode: TabContextMode,
    /// Human-readable mode badge (`"Dual Isolated (Default)"` or `"Unified Shared (Opt-in Risk)"`).
    pub mode_badge: String,
    /// Always `true`: Agent Terminal Sandboxing remains strictly enforced in all modes.
    pub terminal_sandbox_enforced: bool,
    /// Always `true`: HITL real-terminal promotion gate remains strictly enforced in all modes.
    pub hitl_terminal_gate_enforced: bool,
    /// Un-bypassable invariant text exposed to screen readers.
    pub sandbox_invariant_badge: String,
    /// Whether the Dual/Secondary Tab Context panel is currently open.
    pub panel_open: bool,
    /// Number of per-tab agent settings configured on the active tab.
    pub agent_settings_count: usize,
    /// Number of selective-copy audit entries recorded on the active tab.
    pub copy_audit_count: usize,
}

/// Deterministic screen-space bounds for the Dual/Secondary Tab Context panel and its primary
/// interactive controls across Desktop, Tablet, and Phone (Landscape + Portrait).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TabContextPanelLayout {
    /// Outer panel rectangle (right-hand drawer on Desktop/Tablet, bottom sheet on Phone).
    pub panel_rect: Rect,
    /// Un-bypassable Agent Terminal Sandboxing & HITL Gate status banner rectangle.
    pub sandbox_badge_rect: Rect,
    /// Mode toggle button rectangle (`>= min_touch_target_px` and `>= 24px`).
    pub mode_toggle_rect: Rect,
    /// Save/Add Agent Setting button rectangle (`>= min_touch_target_px` and `>= 24px`).
    pub setting_submit_rect: Rect,
    /// Selective Copy Human -> Agent button rectangle (`>= min_touch_target_px` and `>= 24px`).
    pub copy_submit_rect: Rect,
}

/// Toolkit-agnostic view model for inspecting, editing, selectively copying into, and toggling
/// per-tab [`SecondaryTabContext`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabContextPanelModel {
    /// Per-tab [`SecondaryTabContext`] snapshots keyed by [`TabId`].
    #[serde(default)]
    pub contexts: BTreeMap<TabId, SecondaryTabContext>,
    /// Currently active tab being inspected/edited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_tab_id: Option<TabId>,
    /// Draft key for adding or updating a per-tab agent setting.
    #[serde(default)]
    pub setting_key_draft: String,
    /// Draft value for adding or updating a per-tab agent setting.
    #[serde(default)]
    pub setting_value_draft: String,
    /// Explicit risk acknowledgment confirmation string draft for opting into `UnifiedShared`.
    #[serde(default)]
    pub risk_ack_draft: String,
    /// Draft domain for selectively copying a `CookiePartitionEntry`.
    #[serde(default)]
    pub copy_cookie_domain_draft: String,
    /// Draft cookie name for selectively copying a `CookiePartitionEntry`.
    #[serde(default)]
    pub copy_cookie_name_draft: String,
    /// Draft partition ID for selectively copying a `CookiePartitionEntry`.
    #[serde(default)]
    pub copy_cookie_partition_draft: String,
    /// Draft OAuth provider ID for selectively copying an `OAuthHandleRef`.
    #[serde(default)]
    pub copy_oauth_provider_draft: String,
    /// Draft OAuth handle ID for selectively copying an `OAuthHandleRef`.
    #[serde(default)]
    pub copy_oauth_handle_draft: String,
    /// Comma-separated draft OAuth scopes for selectively copying an `OAuthHandleRef`.
    #[serde(default)]
    pub copy_oauth_scopes_draft: String,
    /// Draft origin for selectively copying a `StorageEntry`.
    #[serde(default)]
    pub copy_storage_origin_draft: String,
    /// Draft key for selectively copying a `StorageEntry`.
    #[serde(default)]
    pub copy_storage_key_draft: String,
    /// Draft value for selectively copying a `StorageEntry`.
    #[serde(default)]
    pub copy_storage_value_draft: String,
    /// Most recent validation or policy error message surfaced inline in the panel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// BCP 47 language tag for assistive technologies (WCAG 2.2 SC 3.1.1).
    #[serde(default = "browser_core::default_ui_language")]
    pub lang: String,
}

impl Default for TabContextPanelModel {
    fn default() -> Self {
        Self {
            contexts: BTreeMap::new(),
            active_tab_id: None,
            setting_key_draft: String::new(),
            setting_value_draft: String::new(),
            risk_ack_draft: String::new(),
            copy_cookie_domain_draft: String::new(),
            copy_cookie_name_draft: String::new(),
            copy_cookie_partition_draft: String::new(),
            copy_oauth_provider_draft: String::new(),
            copy_oauth_handle_draft: String::new(),
            copy_oauth_scopes_draft: String::new(),
            copy_storage_origin_draft: String::new(),
            copy_storage_key_draft: String::new(),
            copy_storage_value_draft: String::new(),
            last_error: None,
            lang: default_ui_language(),
        }
    }
}

impl TabContextPanelModel {
    /// Returns the human-readable badge label for `mode`.
    #[must_use]
    pub const fn badge_for_mode(mode: TabContextMode) -> &'static str {
        match mode {
            TabContextMode::DualIsolated => DUAL_ISOLATED_BADGE_LABEL,
            TabContextMode::UnifiedShared => UNIFIED_SHARED_BADGE_LABEL,
        }
    }

    /// Synchronizes a [`SecondaryTabContext`] snapshot into this panel model.
    pub fn sync_context(&mut self, context: SecondaryTabContext) {
        let tab_id = context.tab_id;
        self.contexts.insert(tab_id, context);
        if self.active_tab_id.is_none() {
            self.active_tab_id = Some(tab_id);
        }
    }

    /// Sets the active tab being inspected, ensuring a default [`TabContextMode::DualIsolated`]
    /// [`SecondaryTabContext`] exists when `tab_id` is `Some`.
    pub fn set_active_tab(&mut self, tab_id: Option<TabId>) {
        self.active_tab_id = tab_id;
        if let Some(id) = tab_id {
            self.contexts
                .entry(id)
                .or_insert_with(|| SecondaryTabContext::new(id));
        }
    }

    /// Returns a shared reference to the active tab's [`SecondaryTabContext`], if any.
    #[must_use]
    pub fn active_context(&self) -> Option<&SecondaryTabContext> {
        let tab_id = self.active_tab_id?;
        self.contexts.get(&tab_id)
    }

    /// Returns the active [`TabContextMode`], defaulting to [`TabContextMode::DualIsolated`].
    #[must_use]
    pub fn active_mode(&self) -> TabContextMode {
        self.active_context()
            .map_or(TabContextMode::DualIsolated, SecondaryTabContext::mode)
    }

    /// Returns the human-readable mode badge for the active tab.
    #[must_use]
    pub fn active_mode_badge(&self) -> &'static str {
        Self::badge_for_mode(self.active_mode())
    }

    /// Unconditionally returns `true`: Agent Terminal Sandboxing is strictly enforced in all modes.
    #[must_use]
    pub fn is_terminal_sandbox_enforced(&self) -> bool {
        self.active_context()
            .is_none_or(SecondaryTabContext::is_terminal_sandbox_required)
    }

    /// Unconditionally returns `true`: the HITL real-terminal promotion gate is strictly enforced
    /// in all modes.
    #[must_use]
    pub fn is_hitl_terminal_gate_enforced(&self) -> bool {
        self.active_context()
            .is_none_or(SecondaryTabContext::is_hitl_terminal_promotion_required)
    }

    /// Returns the always-visible invariant banner text indicating that Agent Terminal Sandboxing
    /// and the HITL gate remain strictly enforced regardless of mode.
    #[must_use]
    pub const fn sandbox_invariant_badge(&self) -> &'static str {
        SANDBOX_AND_HITL_INVARIANT_BADGE
    }

    /// Returns a snapshot of the active tab's per-tab agent settings for human inspection.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if no active tab is selected.
    pub fn inspect_agent_settings(&self) -> Result<BTreeMap<String, String>, CoreError> {
        let ctx = self
            .active_context()
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        ctx.view_agent_settings(TrustLevel::UserDirect)
    }

    /// Inserts or updates a per-tab agent setting on the active tab and emits the corresponding
    /// [`TabContextCommand::SetAgentSetting`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if no active tab is selected or if `key`/`value` fails core validation.
    pub fn apply_set_agent_setting(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<TabContextCommand, CoreError> {
        let tab_id = self
            .active_tab_id
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        let key_str = key.into();
        let value_str = value.into();
        let ctx = self
            .contexts
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        match ctx.set_agent_setting(TrustLevel::UserDirect, key_str.clone(), value_str.clone()) {
            Ok(()) => {
                self.last_error = None;
                Ok(TabContextCommand::SetAgentSetting {
                    tab_id,
                    key: key_str.trim().to_owned(),
                    value: value_str,
                })
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Removes a per-tab agent setting from the active tab and emits
    /// [`TabContextCommand::RemoveAgentSetting`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if no active tab is selected or `key` fails core validation.
    pub fn apply_remove_agent_setting(
        &mut self,
        key: &str,
    ) -> Result<TabContextCommand, CoreError> {
        let tab_id = self
            .active_tab_id
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        let ctx = self
            .contexts
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        match ctx.remove_agent_setting(TrustLevel::UserDirect, key) {
            Ok(_) => {
                self.last_error = None;
                Ok(TabContextCommand::RemoveAgentSetting {
                    tab_id,
                    key: key.trim().to_owned(),
                })
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Selectively copies an individual [`SelectiveCopyItem`] (`Setting`, `CookiePartitionEntry`,
    /// `OAuthHandleRef`, or `StorageEntry`) from Human -> Agent on the active tab, returning the
    /// redacted [`SelectiveCopyRecord`] and [`TabContextCommand::SelectiveCopyFromHuman`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if no active tab is selected or if item validation fails.
    pub fn apply_selective_copy(
        &mut self,
        item: SelectiveCopyItem,
    ) -> Result<(SelectiveCopyRecord, TabContextCommand), CoreError> {
        let tab_id = self
            .active_tab_id
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        let ctx = self
            .contexts
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        match ctx.selective_copy_from_human(TrustLevel::UserDirect, item.clone()) {
            Ok(record) => {
                self.last_error = None;
                Ok((
                    record,
                    TabContextCommand::SelectiveCopyFromHuman { tab_id, item },
                ))
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Opts the active tab into [`TabContextMode::UnifiedShared`] with an explicit non-empty
    /// human risk acknowledgment confirmation string.
    ///
    /// # Errors
    /// Returns [`CoreError`] if no active tab is selected or if `risk_acknowledgment` is empty /
    /// fails validation.
    pub fn apply_opt_in_unified_shared(
        &mut self,
        risk_acknowledgment: impl Into<String>,
    ) -> Result<(UnifiedSharedRiskAck, TabContextCommand), CoreError> {
        let tab_id = self
            .active_tab_id
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        let raw_ack = risk_acknowledgment.into();
        let ctx = self
            .contexts
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        match ctx.opt_in_unified_shared(TrustLevel::UserDirect, raw_ack.clone()) {
            Ok(ack) => {
                self.last_error = None;
                Ok((
                    ack.clone(),
                    TabContextCommand::OptInUnifiedShared {
                        tab_id,
                        risk_acknowledgment: ack.acknowledgment_note,
                    },
                ))
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Restores the active tab to the default [`TabContextMode::DualIsolated`] mode and clears
    /// any prior risk acknowledgment.
    ///
    /// # Errors
    /// Returns [`CoreError`] if no active tab is selected.
    pub fn apply_restore_dual_isolated(&mut self) -> Result<TabContextCommand, CoreError> {
        let tab_id = self
            .active_tab_id
            .ok_or_else(|| CoreError::ConfigError("no active tab selected".to_owned()))?;
        let ctx = self
            .contexts
            .entry(tab_id)
            .or_insert_with(|| SecondaryTabContext::new(tab_id));
        match ctx.restore_dual_isolated(TrustLevel::UserDirect) {
            Ok(()) => {
                self.last_error = None;
                self.risk_ack_draft.clear();
                Ok(TabContextCommand::RestoreDualIsolated { tab_id })
            }
            Err(err) => {
                self.last_error = Some(err.to_string());
                Err(err)
            }
        }
    }

    /// Builds an [`TabContextAccessibilitySummary`] describing the active tab's mode and
    /// un-bypassable terminal sandboxing & HITL gate invariants.
    #[must_use]
    pub fn accessibility_summary(&self, panel_open: bool) -> TabContextAccessibilitySummary {
        let (agent_settings_count, copy_audit_count) =
            self.active_context().map_or((0, 0), |ctx| {
                (
                    ctx.agent_profile().settings.len(),
                    ctx.copy_audit_log().len(),
                )
            });
        TabContextAccessibilitySummary {
            active_tab_id: self.active_tab_id,
            mode: self.active_mode(),
            mode_badge: self.active_mode_badge().to_owned(),
            terminal_sandbox_enforced: self.is_terminal_sandbox_enforced(),
            hitl_terminal_gate_enforced: self.is_hitl_terminal_gate_enforced(),
            sandbox_invariant_badge: self.sandbox_invariant_badge().to_owned(),
            panel_open,
            agent_settings_count,
            copy_audit_count,
        }
    }

    /// Computes responsive [`TabContextPanelLayout`] geometry across Desktop, Tablet, and Phone
    /// (both Landscape and Portrait), enforcing `>= 24px` (and `>= layout.min_touch_target_px`
    /// where viewport space allows) for every primary interactive control.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> TabContextPanelLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return TabContextPanelLayout::default();
        }

        let min_target = layout.min_touch_target_px.max(24);
        let panel_rect = match layout.form_factor {
            DeviceFormFactor::Phone => {
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };
                let preferred_h = (host.height * 3) / 4;
                let panel_h = preferred_h
                    .max(min_target.saturating_mul(4))
                    .min(host.height);
                let panel_y = host.bottom().saturating_sub(panel_h);
                Rect::new(host.x, panel_y, host.width, panel_h)
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = match layout.form_factor {
                    DeviceFormFactor::Desktop => 360_u32,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => 320_u32,
                };
                let panel_w = preferred_w.min(safe.width);
                let panel_x = safe.right().saturating_sub(panel_w);
                Rect::new(panel_x, safe.y, panel_w, safe.height)
            }
        };

        let pad = 12_u32.min(panel_rect.width / 8).min(panel_rect.height / 8);
        let inner_x = panel_rect.x.saturating_add(pad);
        let inner_w = panel_rect
            .width
            .saturating_sub(pad.saturating_mul(2))
            .max(min_target.min(panel_rect.width));
        let gap = 8_u32;

        let slot_h = min_target.min(panel_rect.height / 4).max(1);
        let mut cursor_y = panel_rect.y.saturating_add(pad);

        let sandbox_badge_rect = Rect::new(inner_x, cursor_y, inner_w, slot_h);
        cursor_y = cursor_y.saturating_add(slot_h).saturating_add(gap);

        let mode_toggle_rect = Rect::new(
            inner_x,
            cursor_y.min(panel_rect.bottom().saturating_sub(slot_h)),
            inner_w,
            slot_h,
        );
        cursor_y = cursor_y.saturating_add(slot_h).saturating_add(gap);

        let setting_submit_rect = Rect::new(
            inner_x,
            cursor_y.min(panel_rect.bottom().saturating_sub(slot_h)),
            inner_w,
            slot_h,
        );
        cursor_y = cursor_y.saturating_add(slot_h).saturating_add(gap);

        let copy_submit_rect = Rect::new(
            inner_x,
            cursor_y.min(panel_rect.bottom().saturating_sub(slot_h)),
            inner_w,
            slot_h,
        );

        TabContextPanelLayout {
            panel_rect,
            sandbox_badge_rect,
            mode_toggle_rect,
            setting_submit_rect,
            copy_submit_rect,
        }
    }
}
