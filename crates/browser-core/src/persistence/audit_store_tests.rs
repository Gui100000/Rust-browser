use super::*;
use crate::audit::{ActorIdentity, AuditEventKind, AuditOutcome};
use crate::taint::TrustLevel;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static AUDIT_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_audit_path(label: &str) -> PathBuf {
    let seq = AUDIT_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-redb-audit-{label}-{}-{seq}.redb",
        std::process::id()
    ))
}

#[test]
fn redb_audit_sink_persists_over_1024_records_and_monotonic_sequence_across_reopen() {
    let path = temp_audit_path("over1024");
    let _ = std::fs::remove_file(&path);

    let total_before_reopen = 1_100_usize;
    {
        let sink = RedbAuditSink::open(&path).expect("open redb audit sink");
        for i in 0..total_before_reopen {
            sink.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("event {i} Bearer sk-secret-token-{i}"),
            ));
        }
        assert_eq!(sink.len().expect("len"), total_before_reopen);
    }

    // Reopen and append more entries, verifying sequence continuity and redaction.
    let reopened = RedbAuditSink::open(&path).expect("reopen redb audit sink");
    assert_eq!(reopened.len().expect("reopened len"), total_before_reopen);
    assert_eq!(
        reopened.next_sequence().expect("next seq"),
        (total_before_reopen as u64) + 1
    );

    reopened.record(AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: "agent-1".to_owned(),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::Navigation,
        AuditOutcome::Denied {
            reason: "blocked api_key=sk-live-secret-9999".to_owned(),
        },
        "post-reopen check",
    ));

    let snap = reopened.snapshot();
    assert_eq!(snap.len(), total_before_reopen + 1);
    assert_eq!(snap.first().map(|r| r.sequence), Some(1));
    assert_eq!(
        snap.last().map(|r| r.sequence),
        Some((total_before_reopen as u64) + 1)
    );
    for (idx, rec) in snap.iter().enumerate() {
        assert_eq!(rec.sequence, (idx as u64) + 1);
        assert!(!rec.summary.contains("sk-secret-token-"));
    }

    let jsonl = reopened.export_jsonl().expect("export jsonl");
    assert_eq!(jsonl.lines().count(), total_before_reopen + 1);
    assert!(!jsonl.contains("sk-live-secret-9999"));
    assert!(!jsonl.contains("sk-secret-token-"));

    // Clear preserves monotonic sequence.
    reopened.clear().expect("clear");
    assert!(reopened.is_empty().expect("empty after clear"));
    assert_eq!(
        reopened.next_sequence().expect("seq preserved"),
        (total_before_reopen as u64) + 2
    );

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn legacy_unversioned_audit_store_backs_up_migrates_and_preserves_sequence() {
    let path = temp_audit_path("legacy-v0");
    let backup = crate::config_store::versioned_backup_path_for(&path, 0);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);

    // Seed a legacy v0 audit.redb without schema_version key or field.
    {
        let db = Database::create(&path).expect("create legacy audit db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, 4_u64).expect("seed seq");

            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            let legacy_json = r#"{"sequence":3,"timestamp_utc_ms":1700000000000,"actor":{"kind":"human"},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{"status":"allowed"},"summary":"legacy entry"}"#;
            records
                .insert(3_u64, legacy_json)
                .expect("insert legacy record");
        }
        write_txn.commit().expect("commit");
    }

    let reopened = RedbAuditSink::open(&path).expect("legacy audit store should migrate");
    assert!(backup.exists(), "pre-upgrade .bak snapshot must be created");
    assert_eq!(
        reopened.schema_version().expect("schema version"),
        AUDIT_STORE_SCHEMA_VERSION
    );
    assert_eq!(reopened.next_sequence().expect("next seq preserved"), 4);

    let rows = reopened.try_snapshot().expect("try_snapshot succeeds");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sequence, 3);
    assert_eq!(rows[0].schema_version, AUDIT_RECORD_SCHEMA_VERSION);
    assert_eq!(rows[0].summary, "legacy entry");

    drop(reopened);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);
}

#[test]
fn audit_store_fails_closed_on_future_schema_and_surfaces_corrupted_rows() {
    let future_path = temp_audit_path("future-v99");
    let future_backup = crate::config_store::backup_path_for(&future_path);
    let _ = std::fs::remove_file(&future_path);
    let _ = std::fs::remove_file(&future_backup);

    {
        let db = Database::create(&future_path).expect("create future audit db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, 1_u64).expect("seq");
            meta.insert(SCHEMA_VERSION_KEY, 99_u64).expect("future ver");
        }
        write_txn.commit().expect("commit");
    }

    let before = std::fs::read(&future_path).expect("read before");
    let err = RedbAuditSink::open(&future_path)
        .expect_err("future audit schema_version must fail closed");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("99"));
    assert!(!future_backup.exists());
    assert_eq!(std::fs::read(&future_path).expect("read after"), before);
    let _ = std::fs::remove_file(&future_path);

    // Corrupted record must fail closed in try_snapshot()/export_jsonl() and surface in snapshot().
    let corrupt_path = temp_audit_path("corrupt-row");
    let _ = std::fs::remove_file(&corrupt_path);
    let sink = RedbAuditSink::open(&corrupt_path).expect("open clean store");
    sink.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "valid row",
    ));
    drop(sink);

    // Inject a corrupted JSON row directly into the v1 database.
    {
        let db = Database::create(&corrupt_path).expect("reopen raw db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            records
                .insert(2_u64, "{not-valid-json")
                .expect("insert corrupt row");
        }
        write_txn.commit().expect("commit");
    }

    let reopened = RedbAuditSink::open(&corrupt_path).expect("reopen v1 store");
    let err = reopened
        .try_snapshot()
        .expect_err("try_snapshot must fail on corrupted row");
    assert!(err.to_string().contains("sequence=2"));
    assert!(reopened.export_jsonl().is_err());

    // Infallible AuditSink::snapshot must surface an explicit error entry instead of silently dropping row 2.
    let snap = reopened.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[1].sequence, 2);
    assert!(matches!(
        snap[1].outcome,
        AuditOutcome::Denied { ref reason } if reason.contains("audit_record_decode_error")
    ));

    drop(reopened);
    let _ = std::fs::remove_file(&corrupt_path);
}

#[cfg(unix)]
#[test]
fn redb_audit_store_creates_and_tightens_database_to_owner_only_0600_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let path = temp_audit_path("unix-perm-0600");
    let _ = std::fs::remove_file(&path);

    let sink = RedbAuditSink::open(&path).expect("open new audit store");
    let created_mode = std::fs::symlink_metadata(&path)
        .expect("stat created audit.redb")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        created_mode, 0o600,
        "new audit.redb must be created with mode 0600, got {created_mode:o}"
    );
    drop(sink);

    // Relax permissions to 0644 and verify reopening tightens them back to 0600.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("relax permissions to 0644");
    let reopened = RedbAuditSink::open(&path).expect("reopen audit store");
    let tightened_mode = std::fs::symlink_metadata(&path)
        .expect("stat reopened audit.redb")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        tightened_mode, 0o600,
        "reopening audit.redb must tighten mode to 0600, got {tightened_mode:o}"
    );
    drop(reopened);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn oversized_audit_record_persists_utf8_safe_redacted_fallback_even_when_all_fields_oversized() {
    let path = temp_audit_path("oversized-fallback-utf8");
    let _ = std::fs::remove_file(&path);

    let sink = RedbAuditSink::open(&path).expect("open audit sink");
    let utf8_chunk = "🚀日本語é";
    let huge_summary = format!(
        "Authorization: Bearer sk-secret-summary-123 {}",
        utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
    );
    let huge_reason = format!(
        "api_key=sk-secret-outcome-456 {}",
        utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
    );
    let huge_agent_id = format!(
        "token=sk-secret-agent-789 {}",
        utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
    );
    let huge_corr_id = format!(
        "password=sk-secret-corr-000 {}",
        utf8_chunk.repeat(MAX_PERSISTED_JSON_BYTES / utf8_chunk.len() + 32)
    );

    let mut oversized = AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: huge_agent_id,
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::McpToolCall,
        AuditOutcome::Denied {
            reason: huge_reason,
        },
        huge_summary,
    )
    .with_correlation_id(huge_corr_id)
    .with_tab_id(crate::tab::TabId(42));
    oversized.timestamp_utc_ms = 1_760_000_000_123;

    // Strict try_record remains fail-closed.
    let err = sink
        .try_record(oversized.clone())
        .expect_err("try_record must fail closed on oversized record");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert_eq!(sink.len().expect("len still 0"), 0);
    assert_eq!(sink.next_sequence().expect("seq still 1"), 1);

    // Infallible AuditSink::record persists a redacted, UTF-8-safe truncated fallback.
    sink.record(oversized);
    assert_eq!(sink.len().expect("fallback persisted"), 1);
    assert_eq!(sink.next_sequence().expect("seq advanced"), 2);
    assert_eq!(sink.dropped_record_count(), 0);

    let rows = sink.try_snapshot().expect("fallback row decodes cleanly");
    assert_eq!(rows.len(), 1);
    let saved = &rows[0];
    assert_eq!(saved.sequence, 1);
    assert_eq!(saved.timestamp_utc_ms, 1_760_000_000_123);
    assert_eq!(saved.trust, TrustLevel::ExternalToolOutput);
    assert_eq!(saved.event, AuditEventKind::McpToolCall);
    assert_eq!(saved.tab_id, Some(crate::tab::TabId(42)));
    assert!(
        saved
            .summary
            .contains("[truncated: oversized audit record]")
    );
    assert!(matches!(
        saved.outcome,
        AuditOutcome::Denied { ref reason } if reason.contains("[truncated]")
    ));
    assert!(matches!(
        saved.actor,
        ActorIdentity::AutonomousAgent { ref agent_id } if agent_id.contains("[truncated]")
    ));
    assert!(
        saved
            .correlation_id
            .as_deref()
            .is_some_and(|id| id.contains("[truncated]"))
    );

    let serialized = serde_json::to_string(saved).expect("serialize fallback");
    assert!(serialized.len() <= MAX_PERSISTED_JSON_BYTES);
    for (label, canary) in [
        ("summary", "sk-secret-summary-123"),
        ("outcome", "sk-secret-outcome-456"),
        ("agent", "sk-secret-agent-789"),
        ("correlation_id", "sk-secret-corr-000"),
    ] {
        assert!(
            !serialized.contains(canary),
            "fallback record must not leak {label} canary"
        );
    }

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn decode_persisted_audit_record_rejects_sequence_key_mismatch() {
    let path = temp_audit_path("seq-mismatch");
    let _ = std::fs::remove_file(&path);

    let sink = RedbAuditSink::open(&path).expect("open audit sink");
    sink.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "valid entry",
    ));
    drop(sink);

    // Inject a syntactically valid record whose payload sequence disagrees with its table key.
    {
        let db = Database::create(&path).expect("open raw db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            let mismatched_json = r#"{"schema_version":1,"sequence":99,"timestamp_utc_ms":1700000000000,"actor":{"kind":"human"},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{"status":"allowed"},"summary":"tampered sequence"}"#;
            records
                .insert(7_u64, mismatched_json)
                .expect("insert mismatched record");
        }
        write_txn.commit().expect("commit");
    }

    let reopened = RedbAuditSink::open(&path).expect("reopen");
    let err = reopened
        .try_snapshot()
        .expect_err("try_snapshot must reject sequence mismatch");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("key=7"));
    assert!(err.to_string().contains("payload=99"));
    assert!(reopened.export_jsonl().is_err());

    let snap = reopened.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[1].sequence, 7);
    assert!(matches!(
        snap[1].outcome,
        AuditOutcome::Denied { ref reason } if reason.contains("sequence mismatch")
    ));

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn audit_store_enforces_max_persisted_audit_rows_on_snapshot_and_v0_migration() {
    let path = temp_audit_path("row-cap-v1");
    let _ = std::fs::remove_file(&path);

    let over_cap = (MAX_PERSISTED_AUDIT_ROWS + 1) as u64;
    {
        let db = Database::create(&path).expect("create db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, over_cap + 1).expect("seq");
            meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                .expect("ver");

            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            for seq in 1..=over_cap {
                let row = format!(
                    r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"r{seq}"}}"#
                );
                records.insert(seq, row.as_str()).expect("insert row");
            }
        }
        write_txn.commit().expect("commit");
    }

    let sink = RedbAuditSink::open(&path).expect("open v1 store");
    let err = sink
        .try_snapshot()
        .expect_err("try_snapshot must fail above MAX_PERSISTED_AUDIT_ROWS");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("maximum allowed rows"));

    let snap = sink.snapshot();
    assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS + 1);
    let last = snap.last().expect("truncation placeholder");
    assert!(matches!(
        last.outcome,
        AuditOutcome::Error { ref message } if message.contains("audit_snapshot_truncated")
    ));
    drop(sink);
    let _ = std::fs::remove_file(&path);

    // Verify v0 migration also fails closed above MAX_PERSISTED_AUDIT_ROWS.
    let v0_path = temp_audit_path("row-cap-v0");
    let v0_backup = crate::config_store::versioned_backup_path_for(&v0_path, 0);
    let _ = std::fs::remove_file(&v0_path);
    let _ = std::fs::remove_file(&v0_backup);
    {
        let db = Database::create(&v0_path).expect("create v0 db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, over_cap + 1).expect("seq");
            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            for seq in 1..=over_cap {
                let row = format!(
                    r#"{{"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"v0-{seq}"}}"#
                );
                records.insert(seq, row.as_str()).expect("insert v0 row");
            }
        }
        write_txn.commit().expect("commit v0");
    }

    let migration_err = RedbAuditSink::open(&v0_path)
        .expect_err("v0 migration must fail closed above MAX_PERSISTED_AUDIT_ROWS");
    assert!(matches!(migration_err, CoreError::ConfigError(_)));
    assert!(migration_err.to_string().contains("maximum allowed rows"));
    let _ = std::fs::remove_file(&v0_path);
    let _ = std::fs::remove_file(&v0_backup);
}

#[test]
fn dropped_record_count_surfaces_diagnostic_placeholder_in_snapshot() {
    let path = temp_audit_path("dropped-counter");
    let _ = std::fs::remove_file(&path);

    let sink = RedbAuditSink::open(&path).expect("open audit sink");
    assert_eq!(sink.dropped_record_count(), 0);
    sink.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "normal record",
    ));
    assert_eq!(sink.snapshot().len(), 1);

    sink.dropped_record_count.fetch_add(3, Ordering::Relaxed);
    assert_eq!(sink.dropped_record_count(), 3);

    let snap = sink.snapshot();
    assert_eq!(snap.len(), 2);
    assert!(matches!(
        snap[1].outcome,
        AuditOutcome::Error { ref message } if message.contains("audit_records_dropped") && message.contains('3')
    ));

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn redb_audit_sink_fifo_ring_buffer_evicts_oldest_with_small_cap_and_preserves_sequence() {
    let path = temp_audit_path("fifo-small-cap");
    let _ = std::fs::remove_file(&path);

    {
        let sink = RedbAuditSink::open(&path).expect("open audit sink");
        for idx in 1..=7_u64 {
            let mut record = AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("event-{idx}"),
            )
            .redacted();
            sink.append_redacted_record_with_cap(&mut record, 3)
                .map_err(AppendRecordError::into_core_error)
                .expect("append with cap=3");
        }

        assert_eq!(sink.len().expect("len capped at 3"), 3);
        assert_eq!(sink.next_sequence().expect("next seq monotonic"), 8);

        let snap = sink.try_snapshot().expect("try_snapshot succeeds");
        let seqs: Vec<u64> = snap.iter().map(|r| r.sequence).collect();
        assert_eq!(seqs, vec![5, 6, 7]);
        assert_eq!(snap[0].summary, "event-5");
        assert_eq!(snap[2].summary, "event-7");

        let jsonl = sink.export_jsonl().expect("export_jsonl succeeds");
        assert_eq!(jsonl.lines().count(), 3);
        assert!(!jsonl.contains("event-4"));
        assert!(jsonl.contains("event-5"));
        assert!(jsonl.contains("event-7"));
    }

    // Reopen and confirm monotonic sequence never reuses evicted sequence numbers.
    let reopened = RedbAuditSink::open(&path).expect("reopen");
    assert_eq!(reopened.len().expect("len after reopen"), 3);
    assert_eq!(reopened.next_sequence().expect("next seq after reopen"), 8);
    let mut record = AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "event-8",
    )
    .redacted();
    reopened
        .append_redacted_record_with_cap(&mut record, 3)
        .map_err(AppendRecordError::into_core_error)
        .expect("append post-reopen");
    let snap = reopened.try_snapshot().expect("try_snapshot post-reopen");
    let seqs: Vec<u64> = snap.iter().map(|r| r.sequence).collect();
    assert_eq!(seqs, vec![6, 7, 8]);
    assert_eq!(reopened.next_sequence().expect("next seq"), 9);

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn redb_audit_sink_fifo_eviction_past_max_persisted_audit_rows_keeps_exports_working() {
    let path = temp_audit_path("fifo-max-rows");
    let _ = std::fs::remove_file(&path);

    let cap = MAX_PERSISTED_AUDIT_ROWS as u64;
    // Seed exactly MAX_PERSISTED_AUDIT_ROWS rows in one write transaction.
    {
        let db = Database::create(&path).expect("create db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, cap + 1).expect("seq");
            meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                .expect("ver");

            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            for seq in 1..=cap {
                let row = format!(
                    r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"seed-{seq}"}}"#
                );
                records.insert(seq, row.as_str()).expect("insert seed row");
            }
        }
        write_txn.commit().expect("commit seed");
    }

    let sink = RedbAuditSink::open(&path).expect("open seeded store");
    assert_eq!(sink.len().expect("len at cap"), MAX_PERSISTED_AUDIT_ROWS);

    // Append 5 more records past MAX_PERSISTED_AUDIT_ROWS via both record() and try_record().
    for extra in 1..=3_u64 {
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("extra-record-{extra}"),
        ));
    }
    for extra in 4..=5_u64 {
        sink.try_record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("extra-record-{extra}"),
        ))
        .expect("try_record past cap succeeds via FIFO eviction");
    }

    assert_eq!(
        sink.len().expect("len remains capped"),
        MAX_PERSISTED_AUDIT_ROWS
    );
    assert_eq!(
        sink.next_sequence()
            .expect("next_sequence strictly monotonic"),
        cap + 6
    );

    let snap = sink
        .try_snapshot()
        .expect("try_snapshot succeeds after FIFO eviction");
    assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS);
    assert_eq!(snap.first().map(|r| r.sequence), Some(6));
    assert_eq!(snap.last().map(|r| r.sequence), Some(cap + 5));
    assert_eq!(
        snap.last().map(|r| r.summary.as_str()),
        Some("extra-record-5")
    );

    let infallible_snap = sink.snapshot();
    assert_eq!(infallible_snap.len(), MAX_PERSISTED_AUDIT_ROWS);
    assert_eq!(infallible_snap.last().map(|r| r.sequence), Some(cap + 5));

    let jsonl = sink
        .export_jsonl()
        .expect("export_jsonl succeeds after FIFO eviction");
    assert_eq!(jsonl.lines().count(), MAX_PERSISTED_AUDIT_ROWS);
    assert!(jsonl.contains("extra-record-5"));

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn redb_audit_sink_self_heals_pre_seeded_oversized_store_on_next_append() {
    let path = temp_audit_path("self-heal-oversized");
    let _ = std::fs::remove_file(&path);

    let seeded_rows = (MAX_PERSISTED_AUDIT_ROWS + 5) as u64;
    {
        let db = Database::create(&path).expect("create oversized db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, seeded_rows + 1)
                .expect("seq");
            meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                .expect("ver");

            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            for seq in 1..=seeded_rows {
                let row = format!(
                    r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"legacy-{seq}"}}"#
                );
                records.insert(seq, row.as_str()).expect("insert row");
            }
        }
        write_txn.commit().expect("commit oversized");
    }

    let sink = RedbAuditSink::open(&path).expect("open oversized v1 store");
    assert!(
        sink.try_snapshot().is_err(),
        "oversized store fails try_snapshot before self-heal"
    );

    // Next append atomically prunes all excess oldest rows down to MAX_PERSISTED_AUDIT_ROWS.
    sink.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "self-heal-trigger",
    ));

    assert_eq!(
        sink.len().expect("len healed to cap"),
        MAX_PERSISTED_AUDIT_ROWS
    );
    assert_eq!(
        sink.next_sequence().expect("next_sequence preserved"),
        seeded_rows + 2
    );

    let snap = sink
        .try_snapshot()
        .expect("try_snapshot recovers after self-heal");
    assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS);
    assert_eq!(snap.first().map(|r| r.sequence), Some(7));
    assert_eq!(snap.last().map(|r| r.sequence), Some(seeded_rows + 1));
    assert_eq!(
        snap.last().map(|r| r.summary.as_str()),
        Some("self-heal-trigger")
    );

    let jsonl = sink
        .export_jsonl()
        .expect("export_jsonl recovers after self-heal");
    assert_eq!(jsonl.lines().count(), MAX_PERSISTED_AUDIT_ROWS);
    assert!(jsonl.contains("self-heal-trigger"));

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn redb_audit_sink_and_bound_identifier_redact_all_secret_classes_across_fields() {
    let path = temp_audit_path("unified-redaction");
    let _ = std::fs::remove_file(&path);

    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sigSecret98765";
    let sk_secret = "sk-proj-secret123456789";
    let ghp_secret = "ghp_abcdef1234567890";
    let xoxb_secret = "xoxb-1234567890-abcdef";
    let aiza_secret = "AIzaSyD1234567890abcdef";
    let oauth_val = "ot_secret_value_42";
    let sess_val = "jsess_secret_99";

    // Short identifiers must also be redacted by bound_identifier.
    let short_bound = bound_identifier(&format!("id {sk_secret} oauth_token={oauth_val}"));
    assert!(!short_bound.contains(sk_secret));
    assert!(!short_bound.contains(oauth_val));
    assert!(short_bound.contains("[REDACTED]"));

    let sink = RedbAuditSink::open(&path).expect("open audit sink");

    // Construct records with raw fields (bypassing constructors to verify sink-side redaction too).
    let mut agent_rec = AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: format!("agent {sk_secret} jsessionid={sess_val}"),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::McpToolCall,
        AuditOutcome::Denied {
            reason: format!("denied {ghp_secret} oauth_token={oauth_val}"),
        },
        format!("summary {xoxb_secret} {jwt}"),
    )
    .with_correlation_id(format!("corr {aiza_secret} {jwt}"));
    // Mutate directly after construction to verify RedbAuditSink::try_record redacts all fields.
    agent_rec.correlation_id = Some(format!("late {aiza_secret} {jwt}"));
    agent_rec.actor = ActorIdentity::AutonomousAgent {
        agent_id: format!("late-agent {sk_secret}"),
    };
    sink.try_record(agent_rec).expect("try_record agent");

    let mut grounding_rec = AuditRecord::new(
        ActorIdentity::HeadlessGrounding {
            client_id: format!("client {ghp_secret} oauth_secret={oauth_val}"),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::GroundingRequest,
        AuditOutcome::Error {
            message: format!("err {aiza_secret} phpsessid={sess_val}"),
        },
        format!("grounding {sk_secret} x-api-key={oauth_val}"),
    )
    .with_correlation_id(format!("corr2 {xoxb_secret}"));
    grounding_rec.actor = ActorIdentity::HeadlessGrounding {
        client_id: format!("late-client {ghp_secret}"),
    };
    sink.record(grounding_rec);

    let snap = sink.try_snapshot().expect("try_snapshot");
    assert_eq!(snap.len(), 2);

    let jsonl = sink.export_jsonl().expect("export_jsonl");
    let debug_dump = format!("{snap:?}");
    for (label, value) in [
        ("jwt", jwt),
        ("jwt_header", "eyJhbGciOiJIUzI1NiJ9"),
        ("jwt_sig", "sigSecret98765"),
        ("sk_secret", sk_secret),
        ("ghp_secret", ghp_secret),
        ("xoxb_secret", xoxb_secret),
        ("aiza_secret", aiza_secret),
        ("oauth_val", oauth_val),
        ("sess_val", sess_val),
    ] {
        assert!(!jsonl.contains(value), "export_jsonl leaked {label}");
        assert!(!debug_dump.contains(value), "Debug leaked {label}");
    }
    assert!(jsonl.contains("[REDACTED]"));

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn concurrent_multi_thread_allowed_burst_batches_transactions_preserves_monotonic_order_and_redaction()
 {
    use std::sync::{Arc, Barrier};

    let path = temp_audit_path("concurrent-burst");
    let _ = std::fs::remove_file(&path);

    let sink = Arc::new(RedbAuditSink::open(&path).expect("open audit sink"));
    let thread_count = 8_usize;
    let records_per_thread = 100_usize;
    let total_records = thread_count * records_per_thread;
    let start_barrier = Arc::new(Barrier::new(thread_count));

    let mut handles = Vec::with_capacity(thread_count);
    for worker_idx in 0..thread_count {
        let sink = Arc::clone(&sink);
        let barrier = Arc::clone(&start_barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for item_idx in 0..records_per_thread {
                sink.record(AuditRecord::new(
                    ActorIdentity::AutonomousAgent {
                        agent_id: format!("agent-{worker_idx}"),
                    },
                    TrustLevel::ExternalToolOutput,
                    AuditEventKind::McpToolCall,
                    AuditOutcome::Allowed,
                    format!(
                        "worker={worker_idx} item={item_idx} Bearer sk-secret-burst-{worker_idx}-{item_idx}"
                    ),
                ));
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread should not panic");
    }

    let snap = sink.try_snapshot().expect("try_snapshot succeeds");
    assert_eq!(snap.len(), total_records);
    assert_eq!(
        sink.next_sequence().expect("next_sequence"),
        (total_records as u64) + 1
    );
    assert_eq!(sink.dropped_record_count(), 0);

    for (idx, record) in snap.iter().enumerate() {
        assert_eq!(record.sequence, (idx as u64) + 1);
        assert!(
            !record.summary.contains("sk-secret-burst-"),
            "redaction must hold under concurrent burst"
        );
        assert!(record.summary.contains("[REDACTED]"));
    }

    let batches = sink.batcher.committed_batch_count();
    assert!(batches > 0, "at least one batch must have committed");
    assert!(
        batches < total_records as u64,
        "expected fewer write transactions ({batches}) than total records ({total_records})"
    );

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn concurrent_batched_burst_enforces_max_persisted_audit_rows_fifo_eviction() {
    use std::sync::{Arc, Barrier};

    let path = temp_audit_path("concurrent-fifo-cap");
    let _ = std::fs::remove_file(&path);

    let cap = MAX_PERSISTED_AUDIT_ROWS as u64;
    let pre_seeded = cap - 20;
    {
        let db = Database::create(&path).expect("create seeded db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(AUDIT_META_TABLE).expect("meta");
            meta.insert(NEXT_SEQUENCE_KEY, pre_seeded + 1).expect("seq");
            meta.insert(SCHEMA_VERSION_KEY, u64::from(AUDIT_STORE_SCHEMA_VERSION))
                .expect("ver");

            let mut records = write_txn.open_table(AUDIT_RECORDS_TABLE).expect("records");
            for seq in 1..=pre_seeded {
                let row = format!(
                    r#"{{"schema_version":1,"sequence":{seq},"timestamp_utc_ms":1700000000000,"actor":{{"kind":"human"}},"trust":"user_direct","correlation_id":null,"tab_id":null,"event":"navigation","outcome":{{"status":"allowed"}},"summary":"seed-{seq}"}}"#
                );
                records.insert(seq, row.as_str()).expect("insert seed row");
            }
        }
        write_txn.commit().expect("commit seed");
    }

    let sink = Arc::new(RedbAuditSink::open(&path).expect("open seeded store"));
    let thread_count = 4_usize;
    let per_thread = 40_usize;
    let burst_total = (thread_count * per_thread) as u64;
    let barrier = Arc::new(Barrier::new(thread_count));

    let mut handles = Vec::with_capacity(thread_count);
    for t in 0..thread_count {
        let sink = Arc::clone(&sink);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            for i in 0..per_thread {
                sink.record(AuditRecord::new(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    AuditEventKind::Navigation,
                    AuditOutcome::Allowed,
                    format!("burst-{t}-{i}"),
                ));
            }
        }));
    }
    for handle in handles {
        handle.join().expect("join worker");
    }

    assert_eq!(sink.len().expect("len capped"), MAX_PERSISTED_AUDIT_ROWS);
    let expected_last_seq = pre_seeded + burst_total;
    assert_eq!(
        sink.next_sequence().expect("next_sequence"),
        expected_last_seq + 1
    );

    let snap = sink.try_snapshot().expect("try_snapshot after fifo burst");
    assert_eq!(snap.len(), MAX_PERSISTED_AUDIT_ROWS);
    assert_eq!(
        snap.first().map(|r| r.sequence),
        Some(expected_last_seq - cap + 1)
    );
    assert_eq!(snap.last().map(|r| r.sequence), Some(expected_last_seq));
    assert!(
        sink.batcher.committed_batch_count() < burst_total,
        "batched FIFO burst should use fewer write transactions than records"
    );

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn security_critical_records_are_durably_committed_before_record_returns_without_snapshot() {
    let path = temp_audit_path("critical-barrier");
    let _ = std::fs::remove_file(&path);

    let sink = RedbAuditSink::open(&path).expect("open audit sink");

    let read_raw_committed_count = |sink: &RedbAuditSink| -> (u64, u64) {
        let db = sink
            .db
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read_txn = db.begin_read().expect("begin raw read");
        let records = read_txn
            .open_table(AUDIT_RECORDS_TABLE)
            .expect("open records table");
        let meta = read_txn
            .open_table(AUDIT_META_TABLE)
            .expect("open meta table");
        let count = records.len().expect("count records");
        let next_seq = meta
            .get(NEXT_SEQUENCE_KEY)
            .expect("read next_sequence")
            .map_or(1, |v| v.value());
        (count, next_seq)
    };

    // Enqueue routine Allowed records first, then immediately emit a Denied record.
    for i in 0..5 {
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("routine-{i}"),
        ));
    }

    sink.record(AuditRecord::new(
        ActorIdentity::AutonomousAgent {
            agent_id: "agent-sec".to_owned(),
        },
        TrustLevel::ExternalToolOutput,
        AuditEventKind::TaintDecision,
        AuditOutcome::Denied {
            reason: "taint firewall block".to_owned(),
        },
        "blocked action",
    ));

    // Without calling snapshot(), len(), or flush(), the critical record and all prior
    // records must already be committed on disk in redb.
    assert_eq!(sink.batcher.pending_count(), 0);
    assert_eq!(read_raw_committed_count(&sink), (6, 7));

    // Verify EmergencyStop, HumanApprovalRequired, Approved, HookBlock, and DataErased
    // each trigger an immediate synchronous flush barrier.
    let critical_cases = [
        (AuditEventKind::EmergencyStop, AuditOutcome::Allowed),
        (
            AuditEventKind::Navigation,
            AuditOutcome::HumanApprovalRequired,
        ),
        (AuditEventKind::Navigation, AuditOutcome::Approved),
        (AuditEventKind::HookBlock, AuditOutcome::Allowed),
        (AuditEventKind::CircuitBreakerTrip, AuditOutcome::Allowed),
        (AuditEventKind::HandoffTriggered, AuditOutcome::Allowed),
        (AuditEventKind::HandoffResolved, AuditOutcome::Allowed),
        (AuditEventKind::SensitiveAction, AuditOutcome::Allowed),
        (AuditEventKind::DataErased, AuditOutcome::Allowed),
    ];

    for (idx, (event, outcome)) in critical_cases.into_iter().enumerate() {
        sink.record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            event,
            outcome,
            format!("critical-case-{idx}"),
        ));
        let expected_count = 7 + idx as u64;
        assert_eq!(sink.batcher.pending_count(), 0);
        assert_eq!(
            read_raw_committed_count(&sink),
            (expected_count, expected_count + 1),
            "critical event {event:?} must be durably on disk immediately upon return"
        );
    }

    drop(sink);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn dropping_redb_audit_sink_flushes_pending_allowed_burst_before_reopen() {
    let path = temp_audit_path("drop-flush");
    let _ = std::fs::remove_file(&path);

    let burst_len = 250_usize;
    {
        let sink = RedbAuditSink::open(&path).expect("open audit sink");
        for i in 0..burst_len {
            sink.record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("drop-flush-event-{i}"),
            ));
        }
        // Intentionally do NOT call snapshot(), len(), or flush() before Drop.
    }

    let reopened = RedbAuditSink::open(&path).expect("reopen after drop");
    assert_eq!(reopened.len().expect("len after reopen"), burst_len);
    assert_eq!(
        reopened
            .next_sequence()
            .expect("next_sequence after reopen"),
        (burst_len as u64) + 1
    );
    let snap = reopened.try_snapshot().expect("try_snapshot after reopen");
    assert_eq!(snap.len(), burst_len);
    for (idx, rec) in snap.iter().enumerate() {
        assert_eq!(rec.sequence, (idx as u64) + 1);
        assert_eq!(rec.summary, format!("drop-flush-event-{idx}"));
    }

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}
