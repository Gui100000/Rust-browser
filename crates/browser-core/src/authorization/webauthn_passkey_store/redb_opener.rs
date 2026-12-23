//! Hardened `redb` database schema inspection, migration, and opening for passkey storage.

use std::path::Path;

use redb::{Database, ReadableTable, TableDefinition, WriteTransaction};

use crate::error::CoreError;

/// Current supported schema version for encrypted `redb` passkey databases (`passkeys.redb`).
pub(in crate::authorization) const PASSKEY_STORE_SCHEMA_VERSION: u32 = 1;

const PASSKEY_STORE_LABEL: &str = "redb passkey store";
const PASSKEY_META_TABLE: TableDefinition<'_, &str, u64> =
    TableDefinition::new("passkey_store_meta");
const PASSKEY_SCHEMA_VERSION_KEY: &str = "schema_version";
pub(super) const PASSKEY_TABLE: TableDefinition<'_, &[u8], &[u8]> =
    TableDefinition::new("webauthn_passkeys_v1");

fn read_passkey_schema_version(read_txn: &redb::ReadTransaction) -> Result<Option<u32>, CoreError> {
    let has_legacy_table = match read_txn.open_table(PASSKEY_TABLE) {
        Ok(_) => true,
        Err(redb::TableError::TableDoesNotExist(_)) => false,
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect passkey table: {err}"
            )));
        }
    };

    match read_txn.open_table(PASSKEY_META_TABLE) {
        Ok(table) => match table.get(PASSKEY_SCHEMA_VERSION_KEY).map_err(|err| {
            CoreError::ConfigError(format!("failed to read passkey schema_version: {err}"))
        })? {
            Some(raw_ver) => {
                let parsed = u32::try_from(raw_ver.value()).map_err(|_| {
                    CoreError::ConfigError(format!(
                        "passkey store schema_version {} exceeds u32 range",
                        raw_ver.value()
                    ))
                })?;
                Ok(Some(parsed))
            }
            None if has_legacy_table => Ok(Some(0)),
            None => Ok(None),
        },
        Err(redb::TableError::TableDoesNotExist(_)) => {
            if has_legacy_table {
                Ok(Some(0))
            } else {
                Ok(None)
            }
        }
        Err(err) => Err(CoreError::ConfigError(format!(
            "failed to open passkey meta table: {err}"
        ))),
    }
}

fn migrate_passkey_step(write_txn: &WriteTransaction, from_version: u32) -> Result<(), CoreError> {
    match from_version {
        0 => {
            let _table = write_txn.open_table(PASSKEY_TABLE).map_err(|err| {
                CoreError::ConfigError(format!(
                    "failed to open passkey table during v0 -> v1 migration: {err}"
                ))
            })?;
            Ok(())
        }
        other => Err(CoreError::ConfigError(format!(
            "unsupported passkey store migration step from schema_version {other}"
        ))),
    }
}

pub(super) fn write_passkey_schema_version(
    write_txn: &WriteTransaction,
    version: u32,
) -> Result<(), CoreError> {
    let mut meta = write_txn.open_table(PASSKEY_META_TABLE).map_err(|err| {
        CoreError::ConfigError(format!("failed to open passkey meta table: {err}"))
    })?;
    meta.insert(PASSKEY_SCHEMA_VERSION_KEY, u64::from(version))
        .map_err(|err| {
            CoreError::ConfigError(format!("failed to write passkey schema_version: {err}"))
        })?;
    Ok(())
}

#[cfg(feature = "persistence")]
pub(super) fn open_hardened_passkey_db(path: &Path) -> Result<(Database, Option<u32>), CoreError> {
    crate::persistence::open_and_migrate_redb_store(
        path,
        PASSKEY_STORE_LABEL,
        PASSKEY_STORE_SCHEMA_VERSION,
        read_passkey_schema_version,
        migrate_passkey_step,
        write_passkey_schema_version,
    )
}

#[cfg(not(feature = "persistence"))]
pub(super) fn open_hardened_passkey_db(path: &Path) -> Result<(Database, Option<u32>), CoreError> {
    use std::fs::OpenOptions;
    use std::io::{self, ErrorKind};
    use std::path::PathBuf;

    use redb::ReadableDatabase as _;

    use crate::config_store::{
        MAX_RETAINED_SCHEMA_BACKUPS, backup_path_for, prune_old_versioned_backups,
        versioned_backup_path_for,
    };
    use crate::secure_fs;

    struct ProbeCleanup(PathBuf);
    impl Drop for ProbeCleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    crate::path_guard::validate_output_file_path(path, PASSKEY_STORE_LABEL)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
    secure_fs::recover_prev_sibling_if_missing(path)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.len() == 0 => {
            return Err(CoreError::ConfigError(
                "passkey store file is empty or truncated".to_owned(),
            ));
        }
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(CoreError::ConfigError(format!(
                "failed to inspect passkey store path: {err}"
            )));
        }
    }

    let open_rw = |target: &Path| -> Result<Database, CoreError> {
        let file = secure_fs::open_private_read_write_file(target, PASSKEY_STORE_LABEL)
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        let backend = redb::backends::FileBackend::new(file);
        redb::Builder::new()
            .create_with_backend(backend)
            .map_err(|err| {
                CoreError::ConfigError(format!("failed to open {PASSKEY_STORE_LABEL}: {err}"))
            })
    };

    let detected_version = if path.exists() {
        match redb::ReadOnlyDatabase::open(path) {
            Ok(ro_db) => {
                let version = {
                    let read_txn = ro_db.begin_read().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to begin {PASSKEY_STORE_LABEL} read: {err}"
                        ))
                    })?;
                    read_passkey_schema_version(&read_txn)?
                };
                let _ = ro_db.close();
                version
            }
            Err(redb::DatabaseError::RepairAborted) => {
                let (probe_path, probe_file) =
                    secure_fs::create_exclusive_sibling_temp_file(path, "repair-probe")
                        .map_err(|err| CoreError::ConfigError(err.to_string()))?;
                let _cleanup = ProbeCleanup(probe_path.clone());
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
                            "failed to open {PASSKEY_STORE_LABEL} '{}' for isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    let src_meta = src.metadata().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to inspect {PASSKEY_STORE_LABEL} '{}' for isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    if !src_meta.is_file() {
                        return Err(CoreError::ConfigError(format!(
                            "{PASSKEY_STORE_LABEL} '{}' must be a regular file",
                            path.display()
                        )));
                    }
                    let copied = io::copy(&mut src, &mut probe_file).map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to copy {PASSKEY_STORE_LABEL} '{}' into isolated repair probe: {err}",
                            path.display()
                        ))
                    })?;
                    if copied != src_meta.len() {
                        return Err(CoreError::ConfigError(format!(
                            "isolated repair probe copy size mismatch for {PASSKEY_STORE_LABEL} '{}'",
                            path.display()
                        )));
                    }
                }
                let probe_db = open_rw(&probe_path)?;
                let version = {
                    let read_txn = probe_db.begin_read().map_err(|err| {
                        CoreError::ConfigError(format!(
                            "failed to begin {PASSKEY_STORE_LABEL} read during isolated repair probe: {err}"
                        ))
                    })?;
                    read_passkey_schema_version(&read_txn)?
                };
                drop(probe_db);
                version
            }
            Err(err) => {
                return Err(CoreError::ConfigError(format!(
                    "failed to inspect {PASSKEY_STORE_LABEL}: {err}"
                )));
            }
        }
    } else {
        None
    };

    if let Some(current_version) = detected_version
        && current_version > PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup = backup_path_for(path);
        return Err(CoreError::ConfigError(format!(
            "unsupported future {PASSKEY_STORE_LABEL} schema_version {current_version} (maximum supported is {PASSKEY_STORE_SCHEMA_VERSION}); leaving '{}' unchanged — upgrade browser-app or restore from '{}'",
            path.display(),
            backup.display()
        )));
    }

    let pre_upgrade_backup = if let Some(current_version) = detected_version
        && current_version < PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup = versioned_backup_path_for(path, current_version);
        secure_fs::create_atomic_backup(path, &backup)
            .map_err(|err| CoreError::ConfigError(err.to_string()))?;
        let _ = prune_old_versioned_backups(path, MAX_RETAINED_SCHEMA_BACKUPS, Some(&backup));
        Some(backup)
    } else {
        None
    };

    let db = open_rw(path)?;
    secure_fs::harden_file_permissions(path, PASSKEY_STORE_LABEL)
        .map_err(|err| CoreError::ConfigError(err.to_string()))?;

    if let Some(current_version) = detected_version
        && current_version < PASSKEY_STORE_SCHEMA_VERSION
    {
        let backup_display = pre_upgrade_backup
            .as_ref()
            .map_or_else(|| backup_path_for(path), Clone::clone);
        let write_txn = db.begin_write().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to begin {PASSKEY_STORE_LABEL} migration transaction: {err}; pre-upgrade backup preserved at '{}'",
                backup_display.display()
            ))
        })?;
        let mut version = current_version;
        while version < PASSKEY_STORE_SCHEMA_VERSION {
            migrate_passkey_step(&write_txn, version)?;
            version += 1;
            write_passkey_schema_version(&write_txn, version)?;
        }
        write_txn.commit().map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to commit {PASSKEY_STORE_LABEL} migration to schema_version {PASSKEY_STORE_SCHEMA_VERSION}: {err}; pre-upgrade backup preserved at '{}'",
                backup_display.display()
            ))
        })?;
    }

    Ok((db, detected_version))
}
