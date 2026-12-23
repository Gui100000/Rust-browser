//! Durable `redb` persistence attachment and profile bootstrap entrypoints for [`BrowserApp`].

use std::path::Path;
#[cfg(feature = "persistence")]
use std::sync::Arc;

use browser_core::ViewportSize;
#[cfg(feature = "persistence")]
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, CoreError, TabManager, TrustLevel,
};

#[cfg(feature = "persistence")]
use crate::tab_manager::BrowserTabManager;
use crate::{AppHostTarget, BrowserApp};

impl BrowserApp {
    /// Attaches an already-opened [`browser_core::RedbTabManager`], registers restored tabs,
    /// closes stale initial tabs, and synchronizes the web engine and UI shell.
    #[cfg(feature = "persistence")]
    #[must_use]
    pub fn with_attached_redb_tab_manager(mut self, manager: browser_core::RedbTabManager) -> Self {
        let manager = manager.with_navigation_policy(self.config.navigation.clone());
        let restored_tabs = manager.list_tabs();
        let active_tab = manager.active_tab().map(|tab| (tab.id, tab.url.clone()));
        let restored_ids: std::collections::BTreeSet<browser_core::TabId> =
            restored_tabs.iter().map(|tab| tab.id).collect();

        self.tabs = BrowserTabManager::Redb(manager);
        self.orchestrator
            .set_session_id(Some(self.tabs.session_id().0.clone()));
        for tab in &restored_tabs {
            self.orchestrator.register_tab(tab.id);
        }
        for existing in self.orchestrator.tab_targets_snapshot() {
            if !restored_ids.contains(&existing.tab_id) {
                let _ = self.orchestrator.close_tab(existing.tab_id);
            }
        }
        if let Some((active_id, active_url)) = active_tab {
            let _ = self.orchestrator.set_active_tab(active_id);
            if let Ok(final_url) = self.sync_engine_to_url_for_tab(Some(active_id), &active_url)
                && !final_url.is_empty()
                && final_url != active_url
            {
                let _ = self.tabs.update_tab_url(active_id, &final_url);
            }
        }
        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();
        self.sync_active_tab_context_panel();
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!(
                "attached durable RedbTabManager (restored_tabs={})",
                restored_tabs.len()
            ),
        ));
        self
    }

    /// Alias for [`Self::with_attached_redb_tab_manager`] that attaches an already-opened
    /// [`browser_core::RedbTabManager`] without dropping or reopening the database handle.
    #[cfg(feature = "persistence")]
    #[must_use]
    pub fn with_opened_redb_tab_manager(self, manager: browser_core::RedbTabManager) -> Self {
        self.with_attached_redb_tab_manager(manager)
    }

    /// Opens or creates a [`browser_core::RedbTabManager`] at `path` and attaches it.
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening or validating the `redb` database path fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_tab_manager(
        self,
        path: impl AsRef<Path>,
        session_id: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let manager = browser_core::RedbTabManager::open(path, session_id)?;
        Ok(self.with_attached_redb_tab_manager(manager))
    }

    /// Opens or creates a durable ACID [`browser_core::RedbAuditSink`] at `path` and attaches it
    /// as the non-pausable compliance [`browser_core::AuditSink`] on
    /// [`agent_mcp::SharedStateOrchestrator`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening or validating the `redb` audit store path fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_audit_sink(mut self, path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let sink = browser_core::RedbAuditSink::open(path)?;
        self.orchestrator.set_audit_sink_boxed(Box::new(sink));
        Ok(self)
    }

    /// Attaches an already-opened durable ACID [`browser_core::RedbProfileStore`] (`profile.redb`),
    /// hydrating persisted bookmarks, browsing history, and downloads into the active stores and
    /// synchronizing UI drawers.
    ///
    /// # Errors
    /// Returns [`CoreError`] if reading the persisted profile snapshot fails.
    #[cfg(feature = "persistence")]
    pub fn with_attached_redb_profile_store(
        mut self,
        store: browser_core::RedbProfileStore,
    ) -> Result<Self, CoreError> {
        let store = Arc::new(store.with_navigation_policy(self.config.navigation.clone()));
        let snapshot = store.load_snapshot()?;
        self.bookmarks
            .hydrate_from_persisted(snapshot.bookmarks, snapshot.next_bookmark_id);
        self.browsing_history
            .hydrate_from_persisted(snapshot.history, snapshot.next_history_id);
        self.downloads
            .hydrate_from_persisted(snapshot.downloads, snapshot.next_download_id);
        crate::profile_vault::attach_governance_and_oauth_vault(&mut self, Arc::clone(&store))?;
        self.profile_store = Some(store);
        self.sync_browsing_drawers();
        Ok(self)
    }

    /// Opens or creates a durable ACID [`browser_core::RedbProfileStore`] (`profile.redb`) at
    /// `path`, hydrating persisted bookmarks, browsing history, and downloads.
    ///
    /// # Errors
    /// Returns [`CoreError`] if opening, migrating, or reading `profile.redb` fails.
    #[cfg(feature = "persistence")]
    pub fn with_redb_profile_store(self, path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let store = browser_core::RedbProfileStore::open(path)?;
        self.with_attached_redb_profile_store(store)
    }

    /// Bootstraps a [`BrowserApp`] backed by `profile_dir` (`config.toml`, `audit.redb`,
    /// `tabs.redb`, and `profile.redb`) using the shared target-agnostic profile bootstrap.
    ///
    /// # Errors
    /// Returns [`crate::ProfileBootstrapError`] if `profile_dir` fails validation, `config.toml`
    /// cannot be loaded or migrated, or a required persistent store fails to open, preserving any
    /// earlier pre-migration backups created before the failure.
    pub fn open_with_profile(
        host_target: AppHostTarget,
        profile_dir: impl AsRef<Path>,
        viewport: ViewportSize,
        options: &crate::ProfileBootstrapOptions,
    ) -> Result<(Self, crate::ProfileBootstrapReport), crate::ProfileBootstrapError> {
        crate::profile_init::open_with_profile(host_target, profile_dir.as_ref(), viewport, options)
    }
}
