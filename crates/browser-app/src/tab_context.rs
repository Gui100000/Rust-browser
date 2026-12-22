//! Per-tab Dual/Secondary Browser Context wiring (`TabContextRegistry`, `TabContextCommand`,
//! and `TabContextPanelModel` synchronization) for [`BrowserApp`].

use agent_mcp::{AgentError, TabContextInspection};
use browser_core::action_log::{
    ActionActorSegment, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};
use browser_core::{
    AuditEventKind, AuditOutcome, AuditRecord, CoreError, SelectiveCopyItem, SelectiveCopyRecord,
    TabContextMode, TabId, TabManager, TrustLevel, UnifiedSharedRiskAck, redact_sensitive_text,
};
use browser_ui::TabContextCommand;

use crate::BrowserApp;

fn map_tab_context_core_error(err: CoreError) -> AgentError {
    match err {
        CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
        other => AgentError::Core(other),
    }
}

impl BrowserApp {
    /// Synchronizes the active tab's [`browser_core::SecondaryTabContext`] into
    /// [`browser_ui::HeadlessUiShell::tab_context_panel`].
    pub fn sync_active_tab_context_panel(&mut self) {
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        self.ui
            .tab_context_panel_mut()
            .set_active_tab(active_tab_id);
        if let Some(tab_id) = active_tab_id {
            self.sync_tab_context_panel_for(tab_id);
        }
    }

    pub(crate) fn sync_tab_context_panel_for(&mut self, tab_id: TabId) {
        if let Ok(Some(ctx)) = self
            .orchestrator
            .tab_context_registry()
            .get_tab_context(tab_id)
        {
            self.ui.sync_tab_context(ctx);
        }
    }

    /// Returns the active [`TabContextMode`] for the currently active tab (defaults to
    /// [`TabContextMode::DualIsolated`]).
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if no tab is active or the
    /// tab is not registered in the orchestrator.
    pub fn active_tab_context_mode(&self) -> Result<TabContextMode, AgentError> {
        let active_tab_id = self
            .tabs
            .active_tab()
            .map(|tab| tab.id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(TabId(0))))?;
        self.orchestrator.tab_context_mode(active_tab_id)
    }

    /// Returns a metadata-only, redacted [`TabContextInspection`] snapshot for the currently
    /// active tab without exposing raw secrets.
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if no tab is active or the
    /// tab is not registered in the orchestrator.
    pub fn inspect_active_tab_context(&self) -> Result<TabContextInspection, AgentError> {
        let active_tab_id = self
            .tabs
            .active_tab()
            .map(|tab| tab.id)
            .ok_or(AgentError::Core(CoreError::TabNotFound(TabId(0))))?;
        self.orchestrator.inspect_tab_context(active_tab_id)
    }

    /// Inserts or updates a per-tab isolated agent setting on `tab_id` (strictly requires
    /// [`TrustLevel::UserDirect`]), records redacted audit/action-log entries, and synchronizes
    /// [`browser_ui::TabContextPanelModel`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `editor_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered or `key`/`value` fails
    ///   validation.
    pub fn set_agent_tab_setting(
        &mut self,
        tab_id: TabId,
        editor_trust: TrustLevel,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), AgentError> {
        let key_str = key.into();
        let value_str = value.into();
        let result = self
            .orchestrator
            .tab_context_registry()
            .set_agent_setting(tab_id, editor_trust, key_str.clone(), value_str.clone())
            .map_err(map_tab_context_core_error);

        let session_id = self.tabs.session_id().0.clone();
        let redacted_key = redact_sensitive_text(&key_str);
        let redacted_val = redact_sensitive_text(&value_str);
        match &result {
            Ok(()) => {
                let summary = format!(
                    "tab_context set_agent_setting tab={} key={redacted_key} value={redacted_val}",
                    tab_id.0
                );
                let audit = AuditRecord::new(
                    self.actor_for_trust(editor_trust),
                    editor_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    summary.clone(),
                )
                .with_tab_id(tab_id);
                self.orchestrator.audit_sink().record(audit);
                let entry = BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "tab_context.set_agent_setting",
                    summary,
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_session_id(&session_id)
                .with_tab_id(tab_id.0)
                .with_trust_level(editor_trust)
                .with_tag("tab_context");
                self.record_action_log(entry);
                self.sync_tab_context_panel_for(tab_id);
            }
            Err(err) => {
                let summary = format!(
                    "tab_context denied set_agent_setting tab={} trust={editor_trust:?}: {err}",
                    tab_id.0
                );
                let audit = AuditRecord::new(
                    self.actor_for_trust(editor_trust),
                    editor_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    summary.clone(),
                )
                .with_tab_id(tab_id);
                self.orchestrator.audit_sink().record(audit);
                let entry = BrowserActionLogEntry::new(
                    ActionActorSegment::AiAgent,
                    "tab_context.set_agent_setting",
                    summary,
                    ActionSeverity::Blocked,
                    ActionOutcome::DeniedByPolicy,
                )
                .with_session_id(&session_id)
                .with_tab_id(tab_id.0)
                .with_error_code("TAB_CONTEXT_TAINT_BLOCKED")
                .with_trust_level(editor_trust)
                .with_tag("tab_context");
                self.record_action_log(entry);
            }
        }
        result
    }

    /// Removes a per-tab isolated agent setting by `key` on `tab_id` (strictly requires
    /// [`TrustLevel::UserDirect`]), records redacted audit/action-log entries, and synchronizes
    /// [`browser_ui::TabContextPanelModel`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `editor_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered or `key` fails validation.
    pub fn remove_agent_tab_setting(
        &mut self,
        tab_id: TabId,
        editor_trust: TrustLevel,
        key: &str,
    ) -> Result<Option<String>, AgentError> {
        let result = self
            .orchestrator
            .tab_context_registry()
            .remove_agent_setting(tab_id, editor_trust, key)
            .map_err(map_tab_context_core_error);

        let session_id = self.tabs.session_id().0.clone();
        let redacted_key = redact_sensitive_text(key);
        match &result {
            Ok(removed) => {
                let summary = format!(
                    "tab_context remove_agent_setting tab={} key={redacted_key} existed={}",
                    tab_id.0,
                    removed.is_some()
                );
                let audit = AuditRecord::new(
                    self.actor_for_trust(editor_trust),
                    editor_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    summary.clone(),
                )
                .with_tab_id(tab_id);
                self.orchestrator.audit_sink().record(audit);
                let entry = BrowserActionLogEntry::new(
                    ActionActorSegment::Human,
                    "tab_context.remove_agent_setting",
                    summary,
                    ActionSeverity::Info,
                    ActionOutcome::Succeeded,
                )
                .with_session_id(&session_id)
                .with_tab_id(tab_id.0)
                .with_trust_level(editor_trust)
                .with_tag("tab_context");
                self.record_action_log(entry);
                self.sync_tab_context_panel_for(tab_id);
            }
            Err(err) => {
                let summary = format!(
                    "tab_context denied remove_agent_setting tab={} trust={editor_trust:?}: {err}",
                    tab_id.0
                );
                let audit = AuditRecord::new(
                    self.actor_for_trust(editor_trust),
                    editor_trust,
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    summary.clone(),
                )
                .with_tab_id(tab_id);
                self.orchestrator.audit_sink().record(audit);
                let entry = BrowserActionLogEntry::new(
                    ActionActorSegment::AiAgent,
                    "tab_context.remove_agent_setting",
                    summary,
                    ActionSeverity::Blocked,
                    ActionOutcome::DeniedByPolicy,
                )
                .with_session_id(&session_id)
                .with_tab_id(tab_id.0)
                .with_error_code("TAB_CONTEXT_TAINT_BLOCKED")
                .with_trust_level(editor_trust)
                .with_tag("tab_context");
                self.record_action_log(entry);
            }
        }
        result
    }

    /// Selectively copies a single [`SelectiveCopyItem`] from Human -> Agent for `tab_id`
    /// (strictly requires [`TrustLevel::UserDirect`]) and synchronizes
    /// [`browser_ui::TabContextPanelModel`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered or `item` fails validation.
    pub fn selective_copy_to_agent(
        &mut self,
        tab_id: TabId,
        actor_trust: TrustLevel,
        item: SelectiveCopyItem,
    ) -> Result<SelectiveCopyRecord, AgentError> {
        let cookie_copy_target = match &item {
            SelectiveCopyItem::CookiePartitionEntry { domain, name, .. } => {
                Some((domain.trim().to_owned(), name.trim().to_owned()))
            }
            _ => None,
        };
        let actor = self.actor_for_trust(actor_trust);
        let record =
            self.orchestrator
                .selective_copy_human_to_agent(tab_id, actor, actor_trust, item)?;
        if let Some((domain, name)) = cookie_copy_target
            && let Some(human_partition_id) = self
                .tabs
                .get_tab(tab_id)
                .map(|tab| tab.storage_partition.0.clone())
            && let Ok(Some(ctx)) = self
                .orchestrator
                .tab_context_registry()
                .get_tab_context(tab_id)
        {
            let agent_partition_id = &ctx.agent_profile().oauth_cookie_partition_id;
            let _ = self.cookie_jar.copy_cookie_between_partitions(
                &human_partition_id,
                agent_partition_id,
                &domain,
                &name,
            );
        }
        self.sync_tab_context_panel_for(tab_id);
        self.sync_action_log_viewer();
        Ok(record)
    }

    /// Switches `tab_id` to [`TabContextMode::UnifiedShared`] with an explicit human
    /// [`UnifiedSharedRiskAck`] (strictly requires [`TrustLevel::UserDirect`]) and synchronizes
    /// [`browser_ui::TabContextPanelModel`].
    ///
    /// Terminal sandboxing and HITL real-terminal promotion gating remain unconditionally
    /// enforced even in [`TabContextMode::UnifiedShared`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered or `risk_acknowledgment` is
    ///   empty/invalid.
    pub fn opt_in_unified_shared_tab_context(
        &mut self,
        tab_id: TabId,
        actor_trust: TrustLevel,
        risk_acknowledgment: impl AsRef<str>,
    ) -> Result<UnifiedSharedRiskAck, AgentError> {
        let actor = self.actor_for_trust(actor_trust);
        let ack = self.orchestrator.opt_in_unified_shared_context(
            tab_id,
            actor,
            actor_trust,
            risk_acknowledgment,
        )?;
        self.sync_tab_context_panel_for(tab_id);
        self.sync_action_log_viewer();
        Ok(ack)
    }

    /// Reverts `tab_id` back to the default [`TabContextMode::DualIsolated`] mode (clearing any
    /// prior [`UnifiedSharedRiskAck`]) and synchronizes [`browser_ui::TabContextPanelModel`].
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`.
    /// - Returns [`AgentError::Core`] if `tab_id` is not registered.
    pub fn restore_dual_isolated_tab_context(
        &mut self,
        tab_id: TabId,
        actor_trust: TrustLevel,
    ) -> Result<(), AgentError> {
        let actor = self.actor_for_trust(actor_trust);
        self.orchestrator
            .restore_dual_isolated_context(tab_id, actor, actor_trust)?;
        self.sync_tab_context_panel_for(tab_id);
        self.sync_action_log_viewer();
        Ok(())
    }

    /// Unconditionally returns `true`: agent terminal sandboxing is strictly required for every
    /// tab regardless of whether the tab is in [`TabContextMode::DualIsolated`] or
    /// [`TabContextMode::UnifiedShared`].
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self, tab_id: TabId) -> bool {
        self.orchestrator.is_terminal_sandbox_required(tab_id)
    }

    /// Unconditionally returns `true`: HITL approval before real-terminal promotion is strictly
    /// required for every tab regardless of [`TabContextMode`].
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self, tab_id: TabId) -> bool {
        self.orchestrator
            .is_hitl_terminal_promotion_required(tab_id)
    }

    /// Executes a typed [`TabContextCommand`] emitted by [`browser_ui::HeadlessUiShell`] against
    /// [`agent_mcp::SharedStateOrchestrator`]'s [`browser_core::TabContextRegistry`] and
    /// synchronizes [`browser_ui::TabContextPanelModel`].
    ///
    /// # Errors
    /// Returns [`AgentError::TaintDenied`] if `actor_trust != TrustLevel::UserDirect`, or
    /// [`AgentError::Core`] if validation or tab lookup fails.
    pub fn handle_tab_context_command(
        &mut self,
        command: TabContextCommand,
        actor_trust: TrustLevel,
    ) -> Result<(), AgentError> {
        let result = match command {
            TabContextCommand::SetAgentSetting { tab_id, key, value } => {
                self.set_agent_tab_setting(tab_id, actor_trust, key, value)
            }
            TabContextCommand::RemoveAgentSetting { tab_id, key } => self
                .remove_agent_tab_setting(tab_id, actor_trust, &key)
                .map(|_| ()),
            TabContextCommand::SelectiveCopyFromHuman { tab_id, item } => self
                .selective_copy_to_agent(tab_id, actor_trust, item)
                .map(|_| ()),
            TabContextCommand::OptInUnifiedShared {
                tab_id,
                risk_acknowledgment,
            } => self
                .opt_in_unified_shared_tab_context(tab_id, actor_trust, risk_acknowledgment)
                .map(|_| ()),
            TabContextCommand::RestoreDualIsolated { tab_id } => {
                self.restore_dual_isolated_tab_context(tab_id, actor_trust)
            }
        };

        match &result {
            Ok(()) => {
                self.ui.tab_context_panel_mut().last_error = None;
            }
            Err(err) => {
                self.ui.tab_context_panel_mut().last_error = Some(err.to_string());
            }
        }
        result
    }
}
