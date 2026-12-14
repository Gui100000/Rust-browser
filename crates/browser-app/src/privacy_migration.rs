//! Privacy data erasure, session rotation, 4-channel document normalization, lifecycle hooks,
//! `SKILL.md` registry loading, and portable/encrypted migration bundles for [`BrowserApp`].

#[cfg(feature = "desktop-profiles")]
use std::path::Path;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ClearBrowsingDataScope, CoreError,
    DownloadId, DownloadItem as CoreDownloadItem, ErasureReceipt, HistoryEntryId, InMemoryHookBus,
    InMemorySkillRegistry, LifecycleEvent, LifecycleHook, SessionId, SkillManifest, SkillRegistry,
    TabId, TabManager, TrustLevel,
};
use browser_migrator::{ExportSelection, PortableMigrationBundle, PortableMigrator};
use file_normalizer::{NormalizationInput, NormalizedBundle};
use web_engine::PureRustWebEngine;

use crate::BrowserApp;

impl BrowserApp {
    /// Clears user-selected browsing data categories, rotates the shared [`SessionId`] when
    /// cookies or storage are cleared, resynchronizes [`browser_ui::HeadlessUiShell`] tab summaries
    /// and active tab state, resets [`PureRustWebEngine`] snapshot state cleanly when any category
    /// is cleared, and records a redacted [`AuditRecord`] on [`Self::audit_sink`].
    ///
    /// Open tabs are preserved when `scope.open_tabs` is `false` and closed across the tab
    /// manager, orchestrator, and UI shell when `scope.open_tabs` is `true`.
    pub fn clear_browsing_data(&mut self, scope: ClearBrowsingDataScope) -> ErasureReceipt {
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
        let receipt = self.tabs.clear_session_data(scope);
        if receipt.session_rotated {
            let _ = self
                .orchestrator
                .pre_authorization_store()
                .revoke_session(&previous_session_id);
        }
        if scope.cookies {
            let _ = self.oauth_cookie_vault.clear();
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
            let _ = self.orchestrator.replace_engine(PureRustWebEngine::new());
            self.sync_web_engine_viewport_metrics();
            self.ui.sync_compatibility_notices(Vec::new());
        }

        self.ui.sync_tabs(&self.tabs.list_tabs());
        self.sync_active_tab_navigation_state();

        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::DataErased,
            AuditOutcome::Allowed,
            format!(
                "cleared browsing data (history={}, cookies={}, storage={}, cache={}, open_tabs={}): history_entries_cleared={}, tabs_closed={}, partitions_reset={}, session_rotated={}",
                scope.history,
                scope.cookies,
                scope.storage,
                scope.cache,
                scope.open_tabs,
                history_entries_cleared,
                receipt.tabs_closed,
                receipt.partitions_reset,
                receipt.session_rotated,
            ),
        );
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(active_id);
        }
        self.orchestrator.audit_sink().record(audit);

        receipt
    }

    /// Removes a single browsing history entry by [`HistoryEntryId`] and synchronizes the
    /// History drawer model.
    pub fn remove_history_entry(&mut self, id: HistoryEntryId) -> bool {
        let removed = self.browsing_history.delete_entry(id);
        if removed {
            self.sync_history_drawer();
        }
        removed
    }

    /// Clears all entries from [`Self::browsing_history_store`] and synchronizes the History
    /// drawer model.
    pub fn clear_browsing_history(&mut self) -> usize {
        let removed = self.browsing_history.clear();
        self.sync_history_drawer();
        removed
    }

    /// Removes a tracked download by [`DownloadId`] and synchronizes the Downloads drawer model.
    pub fn remove_download(&mut self, id: DownloadId) -> Option<CoreDownloadItem> {
        let removed = self.downloads.remove(id);
        if removed.is_some() {
            self.sync_downloads_drawer();
        }
        removed
    }

    /// Rotates the shared [`SessionId`] in [`browser_core::InMemoryTabManager`], keeps
    /// [`browser_ui::HeadlessUiShell`] tab state synchronized, records a redacted
    /// [`AuditEventKind::DataErased`] audit entry, and returns the newly assigned [`SessionId`].
    pub fn rotate_session(&mut self) -> SessionId {
        let previous_session_id = self.tabs.session_id().0.clone();
        let next_session = self.tabs.rotate_session();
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

        next_session
    }

    /// Normalizes a document through the unified `file-normalizer`
    /// [`file_normalizer::UniversalNormalizer`] configured inside
    /// [`agent_mcp::SharedStateOrchestrator`] and emits [`LifecycleEvent::On4ChannelNormalized`]
    /// on the lifecycle hook bus.
    pub fn normalize_document(
        &self,
        input: &NormalizationInput,
    ) -> Result<NormalizedBundle, file_normalizer::NormalizerError> {
        let bundle = self.orchestrator.normalizer().normalize(input)?;
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::On4ChannelNormalized {
                source_uri: bundle.raw.source_uri.clone(),
                mime_type: bundle.raw.mime_type.clone(),
                markdown_len: bundle.markdown.len(),
                code_block_count: bundle.code_blocks.len(),
            });
        Ok(bundle)
    }

    /// Returns a shared reference to the lifecycle hook bus.
    #[must_use]
    pub const fn hook_bus(&self) -> &InMemoryHookBus {
        self.orchestrator.hook_bus()
    }

    /// Returns a mutable reference to the lifecycle hook bus.
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        self.orchestrator.hook_bus_mut()
    }

    /// Registers a [`LifecycleHook`] on the browser's lifecycle hook bus.
    pub fn register_hook<H: LifecycleHook + 'static>(&mut self, hook: H) {
        self.orchestrator.register_hook(hook);
    }

    /// Returns a shared reference to the `SKILL.md` registry.
    #[must_use]
    pub const fn skill_registry(&self) -> &InMemorySkillRegistry {
        self.orchestrator.skill_registry()
    }

    /// Returns a mutable reference to the `SKILL.md` registry.
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        self.orchestrator.skill_registry_mut()
    }

    /// Parses and registers a UTF-8 `SKILL.md` workflow in the in-memory skill registry.
    pub fn register_skill_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, CoreError> {
        self.orchestrator
            .skill_registry_mut()
            .register_markdown(markdown, trust)
    }

    /// Scans a desktop filesystem directory for `SKILL.md` or `*.md` skill definitions
    /// and registers them with [`TrustLevel::TrustedSystem`] provenance.
    ///
    /// Gated behind the `desktop-profiles` feature so Android and iOS builds stay
    /// free of desktop filesystem assumptions.
    #[cfg(feature = "desktop-profiles")]
    pub fn load_skills_from_directory(&mut self, dir: &Path) -> Result<usize, CoreError> {
        load_skills_from_dir_into(
            self.orchestrator.skill_registry_mut(),
            dir,
            TrustLevel::TrustedSystem,
        )
    }

    /// Exports a portable migration bundle safe for all targets (Desktop, Android, iOS).
    pub fn export_portable_bundle(
        &self,
        bundle: &PortableMigrationBundle,
    ) -> Result<String, browser_migrator::MigrationError> {
        self.migrator.export_bundle(bundle)
    }

    /// Exports an Argon2id + XChaCha20Poly1305 encrypted portable migration bundle with
    /// selective category filtering safe for all targets (Desktop, Android, iOS).
    pub fn export_encrypted_bundle(
        &self,
        bundle: &PortableMigrationBundle,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<String, browser_migrator::MigrationError> {
        self.migrator
            .export_encrypted_bundle(bundle, passphrase, selection)
    }

    /// Decrypts and validates an encrypted portable migration bundle safe for all targets
    /// (Desktop, Android, iOS).
    pub fn import_encrypted_bundle(
        &self,
        encoded: &str,
        passphrase: &str,
    ) -> Result<PortableMigrationBundle, browser_migrator::MigrationError> {
        self.migrator.import_encrypted_bundle(encoded, passphrase)
    }
}

#[cfg(feature = "desktop-profiles")]
pub(crate) fn load_skills_from_dir_into(
    registry: &mut InMemorySkillRegistry,
    dir: &Path,
    trust: TrustLevel,
) -> Result<usize, CoreError> {
    let entries = std::fs::read_dir(dir).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to read skill directory `{}`: {err}",
            dir.display()
        ))
    })?;

    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect entry in `{}`: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.is_file() {
            let is_skill_file = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("SKILL.md") || name.ends_with(".md"));
            if is_skill_file {
                paths.push(path);
            }
        } else if path.is_dir() {
            let nested = path.join("SKILL.md");
            if nested.is_file() {
                paths.push(nested);
            }
        }
    }
    paths.sort();

    let mut loaded = 0usize;
    for path in paths {
        let content = std::fs::read_to_string(&path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to read skill file `{}`: {err}",
                path.display()
            ))
        })?;
        registry.register_markdown(&content, trust)?;
        loaded += 1;
    }
    Ok(loaded)
}
