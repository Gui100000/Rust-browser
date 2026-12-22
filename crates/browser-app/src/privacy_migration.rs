//! Privacy data erasure, session rotation, 4-channel document normalization, lifecycle hooks,
//! `SKILL.md` registry loading, and portable/encrypted migration bundles for [`BrowserApp`].

#[cfg(any(feature = "persistence", feature = "desktop-profiles"))]
use std::path::{Path, PathBuf};

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ClearBrowsingDataScope, CoreError,
    ErasureReceipt, InMemoryHookBus, InMemorySkillRegistry, LifecycleEvent, LifecycleHook,
    SessionId, SkillManifest, SkillRegistry, TabId, TabManager, TrustLevel,
};
use browser_migrator::{ExportSelection, PortableMigrationBundle, PortableMigrator};
use browser_ui::UiShell;
use file_normalizer::{
    ChannelSelection, NormalizationInput, NormalizedBundle, ProjectedNormalizedBundle,
};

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

    /// Normalizes a document into a compact [`ProjectedNormalizedBundle`] using `selection`
    /// through the unified `file-normalizer` [`file_normalizer::UniversalNormalizer`] configured
    /// inside [`agent_mcp::SharedStateOrchestrator`] and emits
    /// [`LifecycleEvent::On4ChannelNormalized`] on the lifecycle hook bus.
    pub fn normalize_document_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, file_normalizer::NormalizerError> {
        let bundle = self
            .orchestrator
            .normalizer()
            .normalize_projected(input, selection)?;
        let source_uri = bundle
            .raw
            .as_ref()
            .map_or_else(|| bundle.provenance.clone(), |raw| raw.source_uri.clone());
        let mime_type = bundle
            .raw
            .as_ref()
            .map_or_else(|| input.mime_type.clone(), |raw| raw.mime_type.clone());
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::On4ChannelNormalized {
                source_uri,
                mime_type,
                markdown_len: bundle.markdown.as_ref().map_or(0, String::len),
                code_block_count: bundle.code_blocks.as_ref().map_or(0, Vec::len),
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
    /// and registers them with [`TrustLevel::UserDirect`] provenance.
    ///
    /// Gated behind the `desktop-profiles` feature so Android and iOS builds stay
    /// free of desktop filesystem assumptions.
    #[cfg(feature = "desktop-profiles")]
    pub fn load_skills_from_directory(&mut self, dir: &Path) -> Result<usize, CoreError> {
        load_skills_from_dir_into(
            self.orchestrator.skill_registry_mut(),
            dir,
            TrustLevel::UserDirect,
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
