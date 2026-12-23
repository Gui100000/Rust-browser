//! Portable and encrypted profile migration bundles and Netscape HTML/CSV import/export for
//! [`BrowserApp`].

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TabManager, TrustLevel,
};
use browser_migrator::{
    ExportSelection, MigrationError, PortableBookmark, PortableHistoryEntry,
    PortableMigrationBundle, PortableMigrator, PortableSettings,
};
use browser_ui::GranularSettingsModel;

use crate::BrowserApp;

impl BrowserApp {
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

    /// Exports all stored bookmarks to Netscape Bookmark HTML format after validating URLs
    /// and scrubbing sensitive query/fragment parameters.
    ///
    /// # Errors
    /// Returns [`MigrationError`] if any bookmark URL violates safety rules or exceeds size limits.
    pub fn export_bookmarks_html(&self) -> Result<String, MigrationError> {
        let portable = self.portable_bookmarks_snapshot();
        let count = portable.len();
        let result = browser_migrator::export_bookmarks_html(&portable);
        self.record_migration_audit(
            "export_bookmarks_html",
            result.is_ok(),
            format!("exported {count} bookmarks as Netscape HTML"),
        );
        result
    }

    /// Imports bookmarks from Netscape Bookmark HTML into [`Self::bookmark_store`], persists
    /// them when `persistence` is enabled, synchronizes the Bookmarks drawer, and records a
    /// redacted [`AuditRecord`].
    ///
    /// # Errors
    /// Returns [`MigrationError`] if the HTML payload is invalid, oversized, or contains
    /// disallowed URLs.
    pub fn import_bookmarks_html(&mut self, html: &str) -> Result<usize, MigrationError> {
        let parsed = match browser_migrator::import_bookmarks_html(html) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_migration_audit(
                    "import_bookmarks_html",
                    false,
                    "failed to import bookmarks from Netscape HTML",
                );
                return Err(err);
            }
        };
        let imported = self.apply_portable_bookmarks(&parsed)?;
        self.record_migration_audit(
            "import_bookmarks_html",
            true,
            format!("imported {imported} bookmarks from Netscape HTML"),
        );
        Ok(imported)
    }

    /// Exports all stored bookmarks to RFC 4180 CSV format after validating URLs and scrubbing
    /// sensitive query/fragment parameters.
    ///
    /// # Errors
    /// Returns [`MigrationError`] if any bookmark URL violates safety rules or exceeds size limits.
    pub fn export_bookmarks_csv(&self) -> Result<String, MigrationError> {
        let portable = self.portable_bookmarks_snapshot();
        let count = portable.len();
        let result = browser_migrator::export_bookmarks_csv(&portable);
        self.record_migration_audit(
            "export_bookmarks_csv",
            result.is_ok(),
            format!("exported {count} bookmarks as CSV"),
        );
        result
    }

    /// Imports bookmarks from RFC 4180 CSV into [`Self::bookmark_store`], persists them when
    /// `persistence` is enabled, synchronizes the Bookmarks drawer, and records a redacted
    /// [`AuditRecord`].
    ///
    /// # Errors
    /// Returns [`MigrationError`] if the CSV payload is invalid, oversized, or contains
    /// disallowed URLs.
    pub fn import_bookmarks_csv(&mut self, csv_data: &str) -> Result<usize, MigrationError> {
        let parsed = match browser_migrator::import_bookmarks_csv(csv_data) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_migration_audit(
                    "import_bookmarks_csv",
                    false,
                    "failed to import bookmarks from CSV",
                );
                return Err(err);
            }
        };
        let imported = self.apply_portable_bookmarks(&parsed)?;
        self.record_migration_audit(
            "import_bookmarks_csv",
            true,
            format!("imported {imported} bookmarks from CSV"),
        );
        Ok(imported)
    }

    /// Exports stored browsing history to RFC 4180 CSV format after validating URLs and
    /// scrubbing sensitive query/fragment parameters.
    ///
    /// # Errors
    /// Returns [`MigrationError`] if any history URL violates safety rules or exceeds size limits.
    pub fn export_history_csv(&self) -> Result<String, MigrationError> {
        let portable = self.portable_history_snapshot();
        let count = portable.len();
        let result = browser_migrator::export_history_csv(&portable);
        self.record_migration_audit(
            "export_history_csv",
            result.is_ok(),
            format!("exported {count} history entries as CSV"),
        );
        result
    }

    /// Imports browsing history from RFC 4180 CSV into [`Self::browsing_history_store`],
    /// persists entries when `persistence` is enabled, synchronizes the History drawer, and
    /// records a redacted [`AuditRecord`].
    ///
    /// # Errors
    /// Returns [`MigrationError`] if the CSV payload is invalid, oversized, or contains
    /// disallowed URLs.
    pub fn import_history_csv(&mut self, csv_data: &str) -> Result<usize, MigrationError> {
        let parsed = match browser_migrator::import_history_csv(csv_data) {
            Ok(entries) => entries,
            Err(err) => {
                self.record_migration_audit(
                    "import_history_csv",
                    false,
                    "failed to import browsing history from CSV",
                );
                return Err(err);
            }
        };
        let imported = self.apply_portable_history(&parsed)?;
        self.record_migration_audit(
            "import_history_csv",
            true,
            format!("imported {imported} history entries from CSV"),
        );
        Ok(imported)
    }

    /// Builds a [`PortableMigrationBundle`] snapshot from the current bookmarks, browsing
    /// history, and browser settings.
    #[must_use]
    pub fn build_portable_migration_bundle(&self) -> PortableMigrationBundle {
        PortableMigrationBundle {
            schema_version: 1,
            bookmarks: self.portable_bookmarks_snapshot(),
            history: self.portable_history_snapshot(),
            settings: PortableSettings {
                config: self.config.clone(),
            },
        }
    }

    /// Applies selected categories from a validated [`PortableMigrationBundle`] to this
    /// [`BrowserApp`], synchronizing the Bookmarks drawer, History drawer, and settings.
    ///
    /// Returns `(bookmarks_applied, history_applied, settings_applied)`.
    ///
    /// # Errors
    /// Returns [`MigrationError::Validation`] if any selected bookmark, history entry, or
    /// settings value violates security policy.
    pub fn apply_portable_migration_bundle(
        &mut self,
        bundle: &PortableMigrationBundle,
        selection: ExportSelection,
    ) -> Result<(usize, usize, bool), MigrationError> {
        let bookmarks_applied = if selection.include_bookmarks {
            self.apply_portable_bookmarks(&bundle.bookmarks)?
        } else {
            0
        };
        let history_applied = if selection.include_history {
            self.apply_portable_history(&bundle.history)?
        } else {
            0
        };
        let settings_applied = if selection.include_settings {
            bundle
                .settings
                .config
                .validate()
                .map_err(|err| MigrationError::Validation(err.to_string()))?;
            let model = GranularSettingsModel::from_config(&bundle.settings.config);
            self.update_settings(model)
                .map_err(|err| MigrationError::Validation(err.to_string()))?;
            true
        } else {
            false
        };
        Ok((bookmarks_applied, history_applied, settings_applied))
    }

    /// Builds a [`PortableMigrationBundle`] from live profile state, encrypts the selected
    /// categories with Argon2id + XChaCha20Poly1305, and records a redacted [`AuditRecord`].
    ///
    /// # Errors
    /// Returns [`MigrationError`] if encryption or URL/size validation fails.
    pub fn export_encrypted_profile_bundle(
        &self,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<String, MigrationError> {
        let bundle = self.build_portable_migration_bundle();
        let result = self.export_encrypted_bundle(&bundle, passphrase, selection);
        self.record_migration_audit(
            "export_encrypted_bundle",
            result.is_ok(),
            format!(
                "encrypted profile bundle export (bookmarks={}, history={}, settings={})",
                selection.include_bookmarks, selection.include_history, selection.include_settings,
            ),
        );
        result
    }

    /// Decrypts an encrypted profile bundle with `passphrase`, applies the selected categories
    /// to live profile state, synchronizes drawers, and records a redacted [`AuditRecord`].
    ///
    /// Returns `(bookmarks_applied, history_applied, settings_applied)`.
    ///
    /// # Errors
    /// Returns [`MigrationError`] if decryption fails (e.g. wrong passphrase) or bundle
    /// validation fails.
    pub fn import_encrypted_profile_bundle(
        &mut self,
        encoded: &str,
        passphrase: &str,
        selection: ExportSelection,
    ) -> Result<(usize, usize, bool), MigrationError> {
        let bundle = match self.import_encrypted_bundle(encoded, passphrase) {
            Ok(decoded) => decoded,
            Err(err) => {
                self.record_migration_audit(
                    "import_encrypted_bundle",
                    false,
                    "failed to decrypt or validate encrypted profile bundle",
                );
                return Err(err);
            }
        };
        let applied = match self.apply_portable_migration_bundle(&bundle, selection) {
            Ok(counts) => counts,
            Err(err) => {
                self.record_migration_audit(
                    "import_encrypted_bundle",
                    false,
                    "failed to apply decrypted profile bundle",
                );
                return Err(err);
            }
        };
        self.record_migration_audit(
            "import_encrypted_bundle",
            true,
            format!(
                "imported encrypted profile bundle (bookmarks={}, history={}, settings={})",
                applied.0, applied.1, applied.2,
            ),
        );
        Ok(applied)
    }

    fn portable_bookmarks_snapshot(&self) -> Vec<PortableBookmark> {
        self.bookmarks
            .list()
            .into_iter()
            .map(|entry| PortableBookmark {
                title: entry.title,
                url: entry.url,
                folder: (!entry.folder.is_empty()).then_some(entry.folder),
            })
            .collect()
    }

    fn portable_history_snapshot(&self) -> Vec<PortableHistoryEntry> {
        self.browsing_history
            .list()
            .into_iter()
            .map(|entry| PortableHistoryEntry {
                url: entry.url,
                title: entry.title,
                visit_count: 1,
            })
            .collect()
    }

    fn apply_portable_bookmarks(
        &mut self,
        bookmarks: &[PortableBookmark],
    ) -> Result<usize, MigrationError> {
        for (index, bm) in bookmarks.iter().enumerate() {
            browser_core::config::validate_safe_url(&bm.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed bookmark URL at index {index}: {err}"
                ))
            })?;
        }
        let mut count = 0usize;
        for bm in bookmarks {
            let folder = bm.folder.as_deref().unwrap_or_default();
            let entry = self
                .bookmarks
                .upsert(bm.url.as_str(), bm.title.as_str(), folder)
                .map_err(|err| MigrationError::Validation(err.to_string()))?;
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.put_bookmark(&entry);
            }
            #[cfg(not(feature = "persistence"))]
            let _ = entry;
            count += 1;
        }
        self.sync_bookmarks_drawer();
        Ok(count)
    }

    fn apply_portable_history(
        &mut self,
        entries: &[PortableHistoryEntry],
    ) -> Result<usize, MigrationError> {
        for (index, entry) in entries.iter().enumerate() {
            browser_core::config::validate_safe_url(&entry.url).map_err(|err| {
                MigrationError::Validation(format!(
                    "disallowed history URL at index {index}: {err}"
                ))
            })?;
        }
        let mut count = 0usize;
        for item in entries {
            let record = self
                .browsing_history
                .record_visit(item.url.as_str(), item.title.as_str(), None)
                .map_err(|err| MigrationError::Validation(err.to_string()))?;
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.put_history_entry(&record);
            }
            #[cfg(not(feature = "persistence"))]
            let _ = record;
            count += 1;
        }
        self.sync_history_drawer();
        Ok(count)
    }

    fn record_migration_audit(&self, operation: &str, succeeded: bool, summary: impl Into<String>) {
        let outcome = if succeeded {
            AuditOutcome::Allowed
        } else {
            AuditOutcome::Error {
                message: format!("migration operation '{operation}' failed"),
            }
        };
        let mut audit = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::SensitiveAction,
            outcome,
            summary,
        );
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(active_id);
        }
        self.orchestrator.audit_sink().record(audit);
    }
}
