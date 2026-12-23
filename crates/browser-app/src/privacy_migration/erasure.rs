//! Privacy browsing-data erasure, migration backup pruning, and session rotation for
//! [`BrowserApp`].

#[cfg(any(feature = "persistence", feature = "desktop-profiles"))]
use std::path::{Path, PathBuf};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ClearBrowsingDataScope, CoreError,
    ErasureReceipt, SessionId, TabId, TabManager, TrustLevel,
};
use browser_ui::UiShell;

use crate::BrowserApp;
use crate::bootstrap::build_web_engine;

impl BrowserApp {
    /// Fallibly clears user-selected browsing data categories, rotates the shared [`SessionId`]
    /// when cookies or storage are cleared, resynchronizes [`browser_ui::HeadlessUiShell`] tab
    /// summaries and active tab state, resets [`web_engine::PureRustWebEngine`] snapshot state
    /// cleanly when any category is cleared, and records a redacted [`AuditRecord`] on
    /// [`Self::audit_sink`].
    ///
    /// On persistence failure, aborts before revoking session grants, closing orchestrator tabs,
    /// or replacing the web engine, records [`AuditEventKind::DataErased`] with
    /// [`AuditOutcome::Error`], and returns `Err(CoreError)`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if durable tab or profile storage fails to commit the erasure.
    pub fn try_clear_browsing_data(
        &mut self,
        scope: ClearBrowsingDataScope,
    ) -> Result<ErasureReceipt, CoreError> {
        let existing_tab_ids: Vec<TabId> = if scope.open_tabs {
            self.tabs
                .list_tabs()
                .into_iter()
                .map(|tab| tab.id)
                .collect()
        } else {
            Vec::new()
        };

        let previous_session_id = self.tabs.session_id().0.clone();
        let receipt = match self.tabs.try_clear_session_data(scope) {
            Ok(receipt) => receipt,
            Err(err) => {
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::DataErased,
                    AuditOutcome::Error {
                        message: browser_core::redact_sensitive_text(&err.to_string()),
                    },
                    format!(
                        "failed to clear browsing data (history={}, cookies={}, storage={}, cache={}, open_tabs={})",
                        scope.history, scope.cookies, scope.storage, scope.cache, scope.open_tabs,
                    ),
                );
                if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    audit = audit.with_tab_id(active_id);
                }
                self.orchestrator.audit_sink().record(audit);
                return Err(err);
            }
        };

        #[cfg(feature = "persistence")]
        if (scope.history || scope.cookies)
            && let Some(ref store) = self.profile_store
            && let Err(err) = store.clear_browsing_data_atomic(scope.history, scope.cookies)
        {
            let mut audit = AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::DataErased,
                AuditOutcome::Error {
                    message: browser_core::redact_sensitive_text(&err.to_string()),
                },
                format!(
                    "failed to atomically clear persisted profile browsing data (history={}, cookies={}, storage={}, cache={}, open_tabs={})",
                    scope.history, scope.cookies, scope.storage, scope.cache, scope.open_tabs,
                ),
            );
            if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
                audit = audit.with_tab_id(active_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(err);
        }

        #[cfg(any(feature = "persistence", feature = "desktop-profiles"))]
        let backup_snapshots_removed = match self.purge_migration_backups_for_scope(scope) {
            Ok(removed) => removed,
            Err(err) => {
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::DataErased,
                    AuditOutcome::Error {
                        message: browser_core::redact_sensitive_text(&err.to_string()),
                    },
                    format!(
                        "failed to remove migration backup snapshots during browsing data erasure (history={}, cookies={}, storage={}, cache={}, open_tabs={})",
                        scope.history, scope.cookies, scope.storage, scope.cache, scope.open_tabs,
                    ),
                );
                if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    audit = audit.with_tab_id(active_id);
                }
                self.orchestrator.audit_sink().record(audit);
                return Err(err);
            }
        };
        #[cfg(not(any(feature = "persistence", feature = "desktop-profiles")))]
        let backup_snapshots_removed: usize = 0;

        if receipt.session_rotated {
            self.orchestrator
                .set_session_id(Some(self.tabs.session_id().0.clone()));
            let _ = self
                .orchestrator
                .pre_authorization_store()
                .revoke_session(&previous_session_id);
        }
        if scope.cookies {
            let _ = self.oauth_cookie_vault.clear();
            self.cookie_jar.clear();
        }

        let history_entries_cleared = if scope.history {
            let removed = self.browsing_history.clear();
            self.sync_history_drawer();
            removed
        } else {
            0
        };

        if scope.open_tabs {
            for tab_id in existing_tab_ids {
                let _ = self.orchestrator.close_tab(tab_id);
            }
        } else if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            let _ = self.orchestrator.set_active_tab(active_id);
        }

        if !scope.is_empty() {
            let media_preferences = self.orchestrator.engine().media_query_context();
            let replacement = build_web_engine(
                self.host_target,
                &self.config,
                &self.ui.layout(),
                &media_preferences,
                self.http_fetcher.as_ref(),
                self.js_worker_executable.as_deref(),
                &self.privacy_signals,
            );
            let _ = self.orchestrator.replace_engine(replacement);
            self.ui.sync_compatibility_notices(Vec::new());
            self.clear_viewport_accessibility_fingerprint();
        }

        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();

        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::DataErased,
            AuditOutcome::Allowed,
            format!(
                "cleared browsing data (history={}, cookies={}, storage={}, cache={}, open_tabs={}): history_entries_cleared={}, tabs_closed={}, partitions_reset={}, session_rotated={}, backup_snapshots_removed={}",
                scope.history,
                scope.cookies,
                scope.storage,
                scope.cache,
                scope.open_tabs,
                history_entries_cleared,
                receipt.tabs_closed,
                receipt.partitions_reset,
                receipt.session_rotated,
                backup_snapshots_removed,
            ),
        );
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(active_id);
        }
        self.orchestrator.audit_sink().record(audit);

        Ok(receipt)
    }

    #[cfg(any(feature = "persistence", feature = "desktop-profiles"))]
    fn purge_migration_backups_for_scope(
        &self,
        scope: ClearBrowsingDataScope,
    ) -> Result<usize, CoreError> {
        if !(scope.history || scope.open_tabs || scope == ClearBrowsingDataScope::all()) {
            return Ok(0);
        }

        let profile_dir = self
            .config_path
            .as_deref()
            .and_then(Path::parent)
            .filter(|dir| !dir.as_os_str().is_empty());

        let mut targets: Vec<PathBuf> = Vec::new();
        let push_unique = |targets: &mut Vec<PathBuf>, candidate: PathBuf| {
            if !targets.contains(&candidate) {
                targets.push(candidate);
            }
        };

        if scope.history || scope.open_tabs {
            #[cfg(feature = "persistence")]
            if let Some(tabs_path) = self.tabs.path() {
                push_unique(&mut targets, tabs_path.to_path_buf());
            }
            if let Some(dir) = profile_dir {
                push_unique(&mut targets, dir.join("tabs.redb"));
            }
        }

        if scope == ClearBrowsingDataScope::all() {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                push_unique(&mut targets, store.path().to_path_buf());
            }
            if let Some(dir) = profile_dir {
                push_unique(&mut targets, dir.join("audit.redb"));
                push_unique(&mut targets, dir.join("profile.redb"));
            }
            if let Some(ref cfg_path) = self.config_path {
                push_unique(&mut targets, cfg_path.clone());
            }
        }

        let mut total_removed = 0usize;
        for target in targets {
            total_removed += browser_core::remove_migration_backups(&target)?;
        }
        Ok(total_removed)
    }

    /// Clears user-selected browsing data categories, rotates the shared [`SessionId`] when
    /// cookies or storage are cleared, resynchronizes [`browser_ui::HeadlessUiShell`] tab summaries
    /// and active tab state, resets [`web_engine::PureRustWebEngine`] snapshot state cleanly when any category
    /// is cleared, and records a redacted [`AuditRecord`] on [`Self::audit_sink`].
    ///
    /// Backward-compatible wrapper over [`Self::try_clear_browsing_data`]; returns an honest
    /// zeroed [`ErasureReceipt`] if durable persistence fails.
    pub fn clear_browsing_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
        self.try_clear_browsing_data(scope)
            .unwrap_or_else(|_| ErasureReceipt::zeroed(scope))
    }

    /// Fallibly rotates the shared [`SessionId`], keeps [`browser_ui::HeadlessUiShell`] tab state
    /// synchronized, records a redacted [`AuditEventKind::DataErased`] audit entry, and returns
    /// the newly assigned [`SessionId`].
    ///
    /// On persistence failure, preserves existing session state and grants, records
    /// [`AuditOutcome::Error`], and returns `Err(CoreError)`.
    ///
    /// # Errors
    /// Returns [`CoreError`] if durable tab storage fails to commit the rotated session metadata.
    pub fn try_rotate_session(&mut self) -> Result<SessionId, CoreError> {
        let previous_session_id = self.tabs.session_id().0.clone();
        let next_session = match self.tabs.try_rotate_session() {
            Ok(session) => session,
            Err(err) => {
                let mut audit = AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::DataErased,
                    AuditOutcome::Error {
                        message: browser_core::redact_sensitive_text(&err.to_string()),
                    },
                    "failed to rotate browser session identifier",
                );
                if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
                    audit = audit.with_tab_id(active_id);
                }
                self.orchestrator.audit_sink().record(audit);
                return Err(err);
            }
        };
        self.orchestrator
            .set_session_id(Some(next_session.0.clone()));
        let _ = self
            .orchestrator
            .pre_authorization_store()
            .revoke_session(&previous_session_id);
        self.ui.sync_tabs(&self.tabs.list_tabs());

        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::DataErased,
            AuditOutcome::Allowed,
            "rotated browser session identifier",
        );
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(active_id);
        }
        self.orchestrator.audit_sink().record(audit);

        Ok(next_session)
    }

    /// Rotates the shared [`SessionId`] in the active tab manager, keeps
    /// [`browser_ui::HeadlessUiShell`] tab state synchronized, records a redacted
    /// [`AuditEventKind::DataErased`] audit entry, and returns the newly assigned [`SessionId`].
    ///
    /// Backward-compatible wrapper over [`Self::try_rotate_session`]; returns the unchanged
    /// [`SessionId`] if durable persistence fails.
    pub fn rotate_session(&mut self) -> SessionId {
        self.try_rotate_session()
            .unwrap_or_else(|_| self.tabs.session_id().clone())
    }
}
