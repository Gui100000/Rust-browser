//! Opt-in Pure-Rust ACID persistence backed by `redb`.
//!
//! Enabled only when the `persistence` Cargo feature is active, keeping default
//! and `--no-default-features` mobile/headless dependency graphs free of disk
//! storage crates.

use std::cell::RefCell;
use std::fs::OpenOptions;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use redb::{Database, ReadableDatabase, WriteTransaction};

use crate::config_store::{
    MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for, prune_old_versioned_backups,
    versioned_backup_path_for,
};
use crate::error::CoreError;
use crate::secure_fs;

mod audit_batcher;
mod audit_store;
mod profile_store;
mod tab_store;

pub use self::audit_store::{AUDIT_STORE_SCHEMA_VERSION, RedbAuditSink};
pub use self::profile_store::{
    GovernanceProfileSnapshot, MAX_PERSISTED_ACTION_LOG_ROWS, MAX_PERSISTED_BOOKMARK_ROWS,
    MAX_PERSISTED_BRIDGE_BANS, MAX_PERSISTED_DOWNLOAD_ROWS, MAX_PERSISTED_HANDOFF_PACKETS,
    MAX_PERSISTED_HISTORY_ROWS, MAX_PERSISTED_OAUTH_VAULT_ROWS, MAX_PERSISTED_PRE_AUTH_GRANTS,
    PROFILE_STORE_SCHEMA_VERSION, ProfileSnapshot, RedbProfileStore,
};
pub use self::tab_store::{RedbTabManager, TAB_STORE_SCHEMA_VERSION};

/// Pre-upgrade backup pair recorded when a `redb` store migrates its on-disk schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreMigrationBackup {
    /// Path to the migrated `redb` store file (for example, `tabs.redb` or `audit.redb`).
    pub target_path: PathBuf,
    /// Path to the verified sibling `.bak` snapshot created prior to migration.
    pub backup_path: PathBuf,
}

thread_local! {
    static MIGRATION_BACKUP_STACK: RefCell<Vec<Vec<StoreMigrationBackup>>> =
        const { RefCell::new(Vec::new()) };
}

struct MigrationBackupCaptureGuard {
    active: bool,
}

impl MigrationBackupCaptureGuard {
    fn enter() -> Self {
        MIGRATION_BACKUP_STACK.with(|stack| {
            stack.borrow_mut().push(Vec::new());
        });
        Self { active: true }
    }

    fn finish(mut self) -> Vec<StoreMigrationBackup> {
        self.active = false;
        MIGRATION_BACKUP_STACK.with(|stack| stack.borrow_mut().pop().unwrap_or_default())
    }
}

impl Drop for MigrationBackupCaptureGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = MIGRATION_BACKUP_STACK.try_with(|stack| {
                let _ = stack.borrow_mut().pop();
            });
        }
    }
}

fn record_migration_backup(target_path: &Path, backup_path: &Path) {
    let record = StoreMigrationBackup {
        target_path: target_path.to_path_buf(),
        backup_path: backup_path.to_path_buf(),
    };
    MIGRATION_BACKUP_STACK.with(|stack| {
        let mut frames = stack.borrow_mut();
        for frame in frames.iter_mut() {
            if !frame.contains(&record) {
                frame.push(record.clone());
            }
        }
    });
}

/// Runs `f` while collecting any pre-upgrade `.bak` snapshots created by `redb` store migrations
/// on the current thread (such as [`RedbAuditSink::open`] and [`RedbTabManager::open`]).
///
/// Returns both the closure result and every [`StoreMigrationBackup`] committed before `f`
/// returned (including partial migrations that committed before a subsequent store failed to open).
pub fn capture_migration_backups<T>(f: impl FnOnce() -> T) -> (T, Vec<StoreMigrationBackup>) {
    let guard = MigrationBackupCaptureGuard::enter();
    let result = f();
    let backups = guard.finish();
    (result, backups)
}

impl RedbAuditSink {
    /// Opens or creates a durable `redb` audit log database at `path` and returns any pre-upgrade
    /// `.bak` snapshot created if an in-place schema migration occurred.
    pub fn open_with_migration_backup(
        path: impl AsRef<Path>,
    ) -> Result<(Self, Option<PathBuf>), CoreError> {
        let (res, backups) = capture_migration_backups(|| Self::open(path));
        let sink = res?;
        Ok((sink, backups.into_iter().next().map(|b| b.backup_path)))
    }
}

impl RedbTabManager {
    /// Opens or creates a durable `redb` tab store at `path` and returns any pre-upgrade `.bak`
    /// snapshot created if an in-place schema migration occurred.
    pub fn open_with_migration_backup(
        path: impl AsRef<Path>,
        default_session_id: impl Into<String>,
    ) -> Result<(Self, Option<PathBuf>), CoreError> {
        let (res, backups) = capture_migration_backups(|| Self::open(path, default_session_id));
        let manager = res?;
        Ok((manager, backups.into_iter().next().map(|b| b.backup_path)))
    }
}

/// Metadata key storing the integer schema version inside `redb` metadata tables.
pub const SCHEMA_VERSION_KEY: &str = "schema_version";

/// Maximum permitted byte length for a single serialized JSON value stored in `redb`.
pub const MAX_PERSISTED_JSON_BYTES: usize = 1024 * 1024;

/// Maximum number of persisted audit rows loaded or migrated from `redb` in a single operation.
pub const MAX_PERSISTED_AUDIT_ROWS: usize = 65_536;

/// Maximum number of persisted tab or history rows loaded, migrated, or stored in `redb`.
pub const MAX_PERSISTED_TAB_ROWS: usize = 4_096;

/// Opens or creates a `redb` [`Database`] at `path` with owner-only (`0600`) Unix permissions.
///
/// Delegates file opening and descriptor-level permission hardening to
/// [`secure_fs::open_private_read_write_file`].
pub(crate) fn open_or_create_redb_database(
    path: &Path,
    store_label: &str,
) -> Result<Database, CoreError> {
    let file = secure_fs::open_private_read_write_file(path, store_label)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    let backend = redb::backends::FileBackend::new(file);

    redb::Builder::new()
        .create_with_backend(backend)
        .map_err(|err| CoreError::ConfigError(format!("failed to open {store_label}: {err}")))
}

/// Creates a verified atomic `<path>.v{schema_version}.bak` snapshot of `path` before running
/// an in-place schema upgrade and prunes older versioned backups beyond
/// [`MAX_RETAINED_SCHEMA_BACKUPS`].
pub(crate) fn backup_store_file(path: &Path, schema_version: u32) -> Result<PathBuf, CoreError> {
    let backup = versioned_backup_path_for(path, schema_version);
    secure_fs::create_atomic_backup(path, &backup)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    let _ = prune_old_versioned_backups(path, MAX_RETAINED_SCHEMA_BACKUPS, Some(&backup));
    Ok(backup)
}

/// Runs sequential `vN -> vN+1` migrations on an open `redb` [`Database`] inside a single atomic
/// write transaction after writing a verified `.bak` snapshot of `path`.
///
/// Callers should create `pre_upgrade_backup` via [`backup_store_file`] while no [`Database`]
/// handle holds an exclusive lock on `path` (required on Windows, where mandatory byte-range
/// locks block reading the file from a second handle).
///
/// - If `current_version > target_version`, fails closed with [`CoreError::ConfigError`] without
///   modifying disk state and points the operator to the `.bak` backup file.
/// - If `current_version == target_version`, performs no work and returns `Ok(None)`.
/// - If `current_version < target_version`, uses `pre_upgrade_backup` (or creates a verified
///   `<path>.bak` copy if `None`), runs each `v -> v + 1` step inside a single `redb` write
///   transaction, updates the stored schema version, and commits atomically. On any step failure,
///   the transaction is aborted, the `.bak` snapshot remains intact, and an actionable
///   [`CoreError::ConfigError`] is returned.
#[allow(clippy::too_many_arguments)]
pub(crate) fn migrate_redb_store<F, W>(
    path: &Path,
    db: &Database,
    store_label: &str,
    current_version: u32,
    target_version: u32,
    pre_upgrade_backup: Option<PathBuf>,
    mut migrate_step: F,
    mut write_version: W,
) -> Result<Option<PathBuf>, CoreError>
where
    F: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
    W: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
{
    if current_version > target_version {
        let backup = backup_path_for(path);
        return Err(CoreError::ConfigError(format!(
            "unsupported future {store_label} schema_version {current_version} (maximum supported is {target_version}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
            path.display(),
            backup.display()
        )));
    }
    if current_version == target_version {
        return Ok(None);
    }

    let backup = match pre_upgrade_backup {
        Some(existing) => existing,
        None => backup_store_file(path, current_version)?,
    };
    let write_txn = db.begin_write().map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to begin {store_label} migration transaction: {err}; pre-upgrade backup preserved at '{}'",
            backup.display()
        ))
    })?;

    let mut version = current_version;
    while version < target_version {
        if let Err(err) = migrate_step(&write_txn, version) {
            return Err(CoreError::ConfigError(format!(
                "{store_label} migration v{version} -> v{} failed: {err}; pre-upgrade backup preserved at '{}'",
                version + 1,
                backup.display()
            )));
        }
        version += 1;
        if let Err(err) = write_version(&write_txn, version) {
            return Err(CoreError::ConfigError(format!(
                "{store_label} migration failed recording schema_version {version}: {err}; pre-upgrade backup preserved at '{}'",
                backup.display()
            )));
        }
    }

    write_txn.commit().map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to commit {store_label} migration to schema_version {target_version}: {err}; pre-upgrade backup preserved at '{}'",
            backup.display()
        ))
    })?;

    record_migration_backup(path, &backup);

    Ok(Some(backup))
}

struct ProbeFileCleanupGuard {
    path: PathBuf,
}

impl Drop for ProbeFileCleanupGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Copies `path` to an exclusive randomized sibling temporary file (`O_EXCL`, `0o600` on Unix),
/// runs `redb` crash repair and schema-version inspection on that isolated copy, and always
/// removes the probe file before returning.
fn probe_schema_version_on_repair_copy<R>(
    path: &Path,
    store_label: &str,
    read_schema_version: &mut R,
) -> Result<Option<u32>, CoreError>
where
    R: FnMut(&redb::ReadTransaction) -> Result<Option<u32>, CoreError>,
{
    let (probe_path, probe_file) =
        secure_fs::create_exclusive_sibling_temp_file(path, "repair-probe")
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    // Declared before any moved/opened handles so `probe_file` and `probe_db` always drop first
    // (required on Windows before removing the file) on every return path.
    let _cleanup_guard = ProbeFileCleanupGuard {
        path: probe_path.clone(),
    };

    {
        let mut probe_file = probe_file;
        let mut open_src = OpenOptions::new();
        open_src.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            let nofollow = crate::path_guard::unix_o_nofollow_flag();
            if nofollow != 0 {
                open_src.custom_flags(nofollow);
            }
        }
        let mut src = open_src.open(path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to open {store_label} '{}' for isolated repair probe: {err}",
                path.display()
            ))
        })?;
        let src_meta = src.metadata().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect {store_label} '{}' for isolated repair probe: {err}",
                path.display()
            ))
        })?;
        if !src_meta.is_file() {
            return Err(CoreError::ConfigError(format!(
                "{store_label} '{}' must be a regular file",
                path.display()
            )));
        }
        let expected_len = src_meta.len();
        let copied = io::copy(&mut src, &mut probe_file).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to copy {store_label} '{}' into isolated repair probe: {err}",
                path.display()
            ))
        })?;
        if copied != expected_len {
            return Err(CoreError::ConfigError(format!(
                "isolated repair probe copy size mismatch for {store_label} '{}' (expected {expected_len} bytes, copied {copied})",
                path.display()
            )));
        }
    }

    let probe_db = open_or_create_redb_database(&probe_path, store_label)?;
    let version = {
        let read_txn = probe_db.begin_read().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to begin {store_label} read during isolated repair probe: {err}"
            ))
        })?;
        read_schema_version(&read_txn)?
    };
    drop(probe_db);
    Ok(version)
}

/// Opens or creates a `redb` store at `path` with shared path validation, read-only schema
/// pre-check, isolated sibling-copy probing on `RepairAborted`, future-schema rejection,
/// pre-upgrade versioned `.v{N}.bak` backup, permission hardening, and atomic
/// [`migrate_redb_store`].
pub(crate) fn open_and_migrate_redb_store<R, F, W>(
    path: &Path,
    store_label: &str,
    target_version: u32,
    mut read_schema_version: R,
    migrate_step: F,
    write_version: W,
) -> Result<(Database, Option<u32>), CoreError>
where
    R: FnMut(&redb::ReadTransaction) -> Result<Option<u32>, CoreError>,
    F: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
    W: FnMut(&WriteTransaction, u32) -> Result<(), CoreError>,
{
    validate_store_path(path)?;

    // Inspect existing database read-only first so unsupported future schema versions
    // fail closed without opening the file read-write or mutating a single byte on disk.
    // If an unclean prior shutdown requires redb crash repair (`RepairAborted`), probe
    // on an isolated sibling temporary copy before ever opening the live path read-write.
    let detected_version = if path.exists() {
        match redb::ReadOnlyDatabase::open(path) {
            Ok(ro_db) => {
                let version = {
                    let read_txn = ro_db.begin_read().map_err(|err| {
                        CoreError::ConfigError(format!("failed to begin {store_label} read: {err}"))
                    })?;
                    read_schema_version(&read_txn)?
                };
                let _ = ro_db.close();
                version
            }
            Err(redb::DatabaseError::RepairAborted) => {
                probe_schema_version_on_repair_copy(path, store_label, &mut read_schema_version)?
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect {store_label}: {err}"
                )));
            }
        }
    } else {
        None
    };

    if let Some(current_version) = detected_version
        && current_version > target_version
    {
        let backup = backup_path_for(path);
        return Err(CoreError::ConfigError(format!(
            "unsupported future {store_label} schema_version {current_version} (maximum supported is {target_version}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
            path.display(),
            backup.display()
        )));
    }

    let pre_upgrade_backup = if let Some(current_version) = detected_version
        && current_version < target_version
    {
        Some(backup_store_file(path, current_version)?)
    } else {
        None
    };

    let db = open_or_create_redb_database(path, store_label)?;
    secure_fs::harden_file_permissions(path, store_label)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    if let Some(current_version) = detected_version {
        let _ = migrate_redb_store(
            path,
            &db,
            store_label,
            current_version,
            target_version,
            pre_upgrade_backup,
            migrate_step,
            write_version,
        )?;
    }

    Ok((db, detected_version))
}

/// Validates a filesystem path before opening or creating a `redb` store.
///
/// Fails closed on empty paths, NUL bytes, `..` parent-directory traversal
/// components, symbolic links, directories, and existing 0-byte empty/truncated files.
pub(crate) fn validate_store_path(path: &Path) -> Result<(), CoreError> {
    crate::path_guard::validate_output_file_path(path, "persistence store")
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    secure_fs::recover_prev_sibling_if_missing(path)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.len() == 0 => Err(CoreError::ConfigError(
            "persistence store file is empty or truncated".to_owned(),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to inspect persistence store path: {err}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{ReadableTable, TableDefinition};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static MOD_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_store_dir(label: &str) -> PathBuf {
        let seq = MOD_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-persistence-mod-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn seed_legacy_v0_audit_store(path: &Path) {
        use crate::audit::{ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord};
        use crate::taint::TrustLevel;

        const AUDIT_META_TABLE: TableDefinition<&str, u64> =
            TableDefinition::new("audit_sink_meta");
        const AUDIT_RECORDS_TABLE: TableDefinition<u64, &str> =
            TableDefinition::new("audit_sink_records");
        let mut rec = AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "https://example.org",
        );
        rec.sequence = 1;
        let mut value = serde_json::to_value(&rec).expect("serialize audit record");
        value
            .as_object_mut()
            .expect("json object")
            .remove("schema_version");
        let legacy_rec = serde_json::to_string(&value).expect("encode legacy json");

        let db = open_or_create_redb_database(path, "legacy audit seed").expect("create db");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(AUDIT_META_TABLE).expect("open meta");
            meta.insert("next_sequence", 2u64).expect("insert seq");
            let mut recs = txn.open_table(AUDIT_RECORDS_TABLE).expect("open recs");
            recs.insert(1u64, legacy_rec.as_str()).expect("insert rec");
        }
        txn.commit().expect("commit legacy audit");
    }

    fn seed_legacy_v0_tab_store(path: &Path) {
        const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("tab_manager_meta");
        const TABS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_tabs");
        const HISTORY_TABLE: TableDefinition<u64, &str> =
            TableDefinition::new("tab_manager_history");
        let db = open_or_create_redb_database(path, "legacy tab seed").expect("create db");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(META_TABLE).expect("open meta");
            let state_json = r#"{"base_session_id":"legacy-sess","session_generation":0,"session_id":"legacy-sess","next_id":2,"active_tab_id":1,"max_history_per_tab":64}"#;
            meta.insert("state", state_json).expect("insert state");
            let mut tabs = txn.open_table(TABS_TABLE).expect("open tabs");
            let tab_json = r#"{"id":1,"url":"https://legacy.example","title":"Legacy","state":"ready","active":true}"#;
            tabs.insert(1u64, tab_json).expect("insert tab");
            let mut history = txn.open_table(HISTORY_TABLE).expect("open history");
            let hist_json = r#"{"entries":[{"url":"https://legacy.example","title":"Legacy","visited_at_ms":1700000000000}],"current_index":0}"#;
            history.insert(1u64, hist_json).expect("insert history");
        }
        txn.commit().expect("commit legacy tabs");
    }

    #[test]
    fn capture_migration_backups_records_migrated_audit_and_tab_stores() {
        let dir = temp_store_dir("capture-both");
        let audit_path = dir.join("audit.redb");
        let tabs_path = dir.join("tabs.redb");
        seed_legacy_v0_audit_store(&audit_path);
        seed_legacy_v0_tab_store(&tabs_path);

        let (open_res, backups) = capture_migration_backups(|| -> Result<(), CoreError> {
            let _audit = RedbAuditSink::open(&audit_path)?;
            let _tabs = RedbTabManager::open(&tabs_path, "default")?;
            Ok(())
        });
        open_res.expect("both legacy stores should migrate cleanly");
        assert_eq!(
            backups,
            vec![
                StoreMigrationBackup {
                    target_path: audit_path.clone(),
                    backup_path: versioned_backup_path_for(&audit_path, 0),
                },
                StoreMigrationBackup {
                    target_path: tabs_path.clone(),
                    backup_path: versioned_backup_path_for(&tabs_path, 0),
                },
            ]
        );
        assert!(versioned_backup_path_for(&audit_path, 0).exists());
        assert!(versioned_backup_path_for(&tabs_path, 0).exists());

        // Reopening already-migrated v1 stores produces no new migration backups.
        let (reopen_res, second_backups) =
            capture_migration_backups(|| -> Result<(), CoreError> {
                let _audit = RedbAuditSink::open(&audit_path)?;
                let _tabs = RedbTabManager::open(&tabs_path, "default")?;
                Ok(())
            });
        reopen_res.expect("v1 stores should reopen cleanly");
        assert!(second_backups.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_with_migration_backup_surfaces_backup_paths_individually() {
        let dir = temp_store_dir("open-individual");
        let audit_path = dir.join("audit.redb");
        let tabs_path = dir.join("tabs.redb");
        seed_legacy_v0_audit_store(&audit_path);
        seed_legacy_v0_tab_store(&tabs_path);

        let (audit, audit_bak) = RedbAuditSink::open_with_migration_backup(&audit_path)
            .expect("open_with_migration_backup should migrate audit store");
        assert_eq!(audit_bak, Some(versioned_backup_path_for(&audit_path, 0)));
        drop(audit);

        let (tabs, tabs_bak) = RedbTabManager::open_with_migration_backup(&tabs_path, "sess")
            .expect("open_with_migration_backup should migrate tab store");
        assert_eq!(tabs_bak, Some(versioned_backup_path_for(&tabs_path, 0)));
        drop(tabs);

        let (_audit2, audit_bak2) = RedbAuditSink::open_with_migration_backup(&audit_path)
            .expect("v1 audit store should reopen without backup");
        assert_eq!(audit_bak2, None);

        let (_tabs2, tabs_bak2) = RedbTabManager::open_with_migration_backup(&tabs_path, "sess")
            .expect("v1 tab store should reopen without backup");
        assert_eq!(tabs_bak2, None);

        let _ = fs::remove_dir_all(&dir);
    }

    const PROBE_META_TABLE: TableDefinition<&str, u64> = TableDefinition::new("probe_test_meta");

    fn seed_versioned_probe_store(path: &Path, version: u64) {
        let db = open_or_create_redb_database(path, "probe test seed").expect("create probe db");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(PROBE_META_TABLE).expect("open meta table");
            meta.insert(SCHEMA_VERSION_KEY, version)
                .expect("insert schema_version");
        }
        txn.commit().expect("commit probe seed");
    }

    /// Sets the `redb` god byte `RECOVERY_REQUIRED` bit (byte offset 9, bit 1 = `0x02`)
    /// so `ReadOnlyDatabase::open` returns `DatabaseError::RepairAborted`.
    fn mark_redb_recovery_required(path: &Path) {
        use std::io::{Read, Seek, SeekFrom, Write};

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open redb file to set recovery flag");
        let mut god_byte = [0u8; 1];
        file.seek(SeekFrom::Start(9)).expect("seek god byte");
        file.read_exact(&mut god_byte).expect("read god byte");
        god_byte[0] |= 0x02;
        file.seek(SeekFrom::Start(9)).expect("seek god byte");
        file.write_all(&god_byte).expect("write god byte");
        file.sync_all().expect("sync god byte");
        drop(file);

        assert!(
            matches!(
                redb::ReadOnlyDatabase::open(path),
                Err(redb::DatabaseError::RepairAborted)
            ),
            "setting RECOVERY_REQUIRED must trigger ReadOnlyDatabase::open -> RepairAborted"
        );
    }

    fn read_probe_schema_version(txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
        let table = match txn.open_table(PROBE_META_TABLE) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to open probe meta table: {err}"
                )));
            }
        };
        match table.get(SCHEMA_VERSION_KEY) {
            Ok(Some(v)) => Ok(Some(v.value() as u32)),
            Ok(None) => Ok(None),
            Err(err) => Err(CoreError::ConfigError(format!(
                "failed to read probe schema version: {err}"
            ))),
        }
    }

    fn list_repair_probe_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .expect("read test dir")
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_owned();
                name.contains(".repair-probe.").then_some(name)
            })
            .collect()
    }

    #[test]
    fn repair_aborted_future_schema_leaves_live_file_untouched_and_cleans_probe() {
        let dir = temp_store_dir("repair-aborted-future");
        let db_path = dir.join("future.redb");
        seed_versioned_probe_store(&db_path, 99);
        mark_redb_recovery_required(&db_path);

        let before_bytes = fs::read(&db_path).expect("read live bytes before open");

        let err = open_and_migrate_redb_store(
            &db_path,
            "test store",
            1,
            read_probe_schema_version,
            |_txn, _v| Ok(()),
            |_txn, _v| Ok(()),
        )
        .expect_err("future schema under RepairAborted must fail closed");

        match err {
            CoreError::ConfigError(msg) => {
                assert!(
                    msg.contains("unsupported future test store schema_version 99"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected CoreError::ConfigError, got {other:?}"),
        }

        let after_bytes = fs::read(&db_path).expect("read live bytes after open");
        assert_eq!(
            before_bytes, after_bytes,
            "live future-schema database must remain byte-for-byte untouched on disk"
        );
        assert!(
            list_repair_probe_files(&dir).is_empty(),
            "temporary repair-probe file must be cleaned up on future-schema rejection"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_aborted_supported_and_legacy_schema_repairs_and_cleans_probe() {
        // 1. Current schema (v1) requiring crash repair: repairs live DB and removes probe file.
        let dir = temp_store_dir("repair-aborted-supported");
        let current_path = dir.join("current.redb");
        seed_versioned_probe_store(&current_path, 1);
        mark_redb_recovery_required(&current_path);

        let (db, detected) = open_and_migrate_redb_store(
            &current_path,
            "test store",
            1,
            read_probe_schema_version,
            |_txn, _v| Ok(()),
            |_txn, _v| Ok(()),
        )
        .expect("v1 RepairAborted database should repair and open cleanly");
        assert_eq!(detected, Some(1));
        drop(db);
        assert!(
            list_repair_probe_files(&dir).is_empty(),
            "temporary repair-probe file must be cleaned up after successful repair"
        );
        // Live DB should now open read-only without RepairAborted.
        let ro = redb::ReadOnlyDatabase::open(&current_path)
            .expect("repaired live database should open read-only");
        let _ = ro.close();

        // 2. Legacy schema (v0) requiring crash repair + migration to v1.
        let legacy_path = dir.join("legacy.redb");
        seed_versioned_probe_store(&legacy_path, 0);
        mark_redb_recovery_required(&legacy_path);

        let (db, detected) = open_and_migrate_redb_store(
            &legacy_path,
            "test store",
            1,
            read_probe_schema_version,
            |_txn, _v| Ok(()),
            |txn, new_ver| {
                let mut meta = txn
                    .open_table(PROBE_META_TABLE)
                    .map_err(|err| CoreError::ConfigError(err.to_string()))?;
                meta.insert(SCHEMA_VERSION_KEY, u64::from(new_ver))
                    .map_err(|err| CoreError::ConfigError(err.to_string()))?;
                Ok(())
            },
        )
        .expect("v0 RepairAborted database should repair and migrate cleanly");
        assert_eq!(detected, Some(0));
        let read_txn = db.begin_read().expect("begin read after migration");
        assert_eq!(
            read_probe_schema_version(&read_txn).expect("read migrated version"),
            Some(1)
        );
        drop(read_txn);
        drop(db);
        assert!(
            versioned_backup_path_for(&legacy_path, 0).exists(),
            "pre-upgrade v0 backup should exist"
        );
        assert!(
            list_repair_probe_files(&dir).is_empty(),
            "temporary repair-probe file must be cleaned up after legacy migration"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn repair_aborted_probe_error_leaves_live_file_untouched_and_cleans_probe() {
        let dir = temp_store_dir("repair-aborted-error");
        let db_path = dir.join("probe-err.redb");
        seed_versioned_probe_store(&db_path, 1);
        mark_redb_recovery_required(&db_path);

        let before_bytes = fs::read(&db_path).expect("read live bytes before open");

        let err = open_and_migrate_redb_store(
            &db_path,
            "test store",
            1,
            |_txn| {
                Err(CoreError::ConfigError(
                    "simulated schema read failure".to_owned(),
                ))
            },
            |_txn, _v| Ok(()),
            |_txn, _v| Ok(()),
        )
        .expect_err("probe schema read error must fail closed");

        match err {
            CoreError::ConfigError(msg) => {
                assert!(
                    msg.contains("simulated schema read failure"),
                    "unexpected error message: {msg}"
                );
            }
            other => panic!("expected CoreError::ConfigError, got {other:?}"),
        }

        let after_bytes = fs::read(&db_path).expect("read live bytes after open");
        assert_eq!(
            before_bytes, after_bytes,
            "live database must remain byte-for-byte untouched when probe inspection fails"
        );
        assert!(
            list_repair_probe_files(&dir).is_empty(),
            "temporary repair-probe file must be cleaned up on probe error"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
