//! Durable single-file ACID [`crate::audit::AuditSink`] backed by Pure-Rust `redb`.

mod codec;
mod migration;
mod query;
mod write;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use redb::{Database, TableDefinition};

use crate::error::CoreError;
use crate::persistence::audit_batcher::AuditBatcher;
use crate::persistence::open_and_migrate_redb_store;

#[cfg(test)]
use self::codec::bound_identifier;
#[cfg(test)]
use self::write::AppendRecordError;
#[cfg(test)]
use crate::audit::{AUDIT_RECORD_SCHEMA_VERSION, AuditRecord, AuditSink};
#[cfg(test)]
use crate::persistence::{MAX_PERSISTED_AUDIT_ROWS, MAX_PERSISTED_JSON_BYTES, SCHEMA_VERSION_KEY};
#[cfg(test)]
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};

pub(super) use self::codec::build_truncated_fallback_record;
use self::migration::{
    initialize_new_audit_store, migrate_audit_store_step, read_audit_schema_version,
    read_initial_next_sequence, write_audit_schema_version,
};

/// Current supported schema version for [`RedbAuditSink`] databases.
pub const AUDIT_STORE_SCHEMA_VERSION: u32 = 1;

pub(super) const AUDIT_META_TABLE: TableDefinition<&str, u64> =
    TableDefinition::new("audit_sink_meta");
pub(super) const AUDIT_RECORDS_TABLE: TableDefinition<u64, &str> =
    TableDefinition::new("audit_sink_records");
pub(super) const NEXT_SEQUENCE_KEY: &str = "next_sequence";

/// Thread-safe, durable [`crate::audit::AuditSink`] backed by Pure-Rust `redb`.
///
/// Unlike [`crate::InMemoryAuditSink`] (capped at 1,024 RAM entries), `RedbAuditSink`
/// durably persists redacted [`crate::audit::AuditRecord`] entries to a single ACID `redb`
/// database file with a persisted monotonic `sequence` counter across process restarts.
pub struct RedbAuditSink {
    db: Arc<Mutex<Database>>,
    dropped_record_count: Arc<AtomicU64>,
    batcher: AuditBatcher,
}

impl Drop for RedbAuditSink {
    fn drop(&mut self) {
        self.batcher.shutdown();
    }
}

impl std::fmt::Debug for RedbAuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedbAuditSink")
            .field("len", &self.len().ok())
            .field("dropped_record_count", &self.dropped_record_count())
            .finish_non_exhaustive()
    }
}

impl RedbAuditSink {
    /// Opens or creates a durable `redb` audit log database at `path`.
    ///
    /// Legacy unversioned stores are backed up atomically to `<path>.bak` and upgraded to
    /// [`AUDIT_STORE_SCHEMA_VERSION`] in a single write transaction while preserving monotonic
    /// `next_sequence` continuity. Stores declaring a future `schema_version` fail closed
    /// without modifying disk state.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref();
        let (db, detected_version) = open_and_migrate_redb_store(
            path,
            "redb audit store",
            AUDIT_STORE_SCHEMA_VERSION,
            read_audit_schema_version,
            migrate_audit_store_step,
            write_audit_schema_version,
        )?;

        if detected_version.is_none() {
            initialize_new_audit_store(&db)?;
        }

        let initial_next_sequence = read_initial_next_sequence(&db)?;

        let db = Arc::new(Mutex::new(db));
        let dropped_record_count = Arc::new(AtomicU64::new(0));
        let batcher = AuditBatcher::spawn(
            Arc::clone(&db),
            initial_next_sequence,
            Arc::clone(&dropped_record_count),
        )?;

        Ok(Self {
            db,
            dropped_record_count,
            batcher,
        })
    }

    /// Returns the number of audit records dropped after both primary and fallback persistence failed.
    #[must_use]
    pub fn dropped_record_count(&self) -> u64 {
        self.dropped_record_count.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
#[path = "../audit_store_tests.rs"]
mod tests;
