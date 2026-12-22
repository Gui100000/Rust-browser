use std::time::{SystemTime, UNIX_EPOCH};

use super::serialization::MAX_JSON_NESTING_DEPTH;
use super::*;
use crate::taint::TrustLevel;

fn temp_file_path(suffix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "rust_browser_action_log_{}_{}_{suffix}",
        std::process::id(),
        nanos
    ))
}

#[test]
fn actor_segments_expose_labels_and_parse_round_trip() {
    assert_eq!(ActionActorSegment::Human.label(), "Human");
    assert_eq!(ActionActorSegment::AiAgent.label(), "AI Agent");
    assert_eq!(ActionActorSegment::NonAgenticLlm.label(), "Non-Agentic LLM");
    assert_eq!(format!("{}", ActionActorSegment::AiAgent), "AI Agent");

    for segment in ActionActorSegment::ALL {
        assert_eq!(
            ActionActorSegment::parse_str(segment.as_str()),
            Some(segment)
        );
        assert_eq!(
            ActionActorSegment::parse_str(segment.label()),
            Some(segment)
        );
    }
    assert_eq!(ActionActorSegment::parse_str("unknown"), None);
}

#[test]
fn redacts_api_keys_oauth_secrets_cookies_jwts_and_auth_query_params() {
    let raw = "GET https://alice:s3cr3t@api.example/cb?access_token=at_123&oauth_secret=os_456&x-api-key=k_789&page=2 \
               Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValue99 \
               Cookie: sid=cookie_val_999; theme=dark \
               sk-proj-abc123456789 ghp_abcdef1234567890";

    let safe = redact_action_log_text(raw);
    for secret in [
        "s3cr3t",
        "at_123",
        "os_456",
        "k_789",
        "eyJhbGciOiJIUzI1NiJ9",
        "sigValue99",
        "cookie_val_999",
        "sk-proj-abc123456789",
        "ghp_abcdef1234567890",
    ] {
        assert!(
            !safe.contains(secret),
            "secret `{secret}` leaked in `{safe}`"
        );
    }
    assert!(safe.contains("page=2"));
    assert!(safe.contains("[REDACTED]"));
}

#[test]
fn redact_action_log_text_cow_borrows_clean_and_owns_every_secret_class() {
    use std::borrow::Cow;

    for clean in [
        "",
        "https://example.com/articles/rust-2024?page=2&sort=asc",
        "Tool call completed (see structuredContent).",
        "node_count=128 merkle_root_hash=abcdef0123456789",
    ] {
        let res = redact_action_log_text_cow(clean);
        assert!(
            matches!(res, Cow::Borrowed(s) if std::ptr::eq(s, clean)),
            "clean input `{clean}` must return Cow::Borrowed without allocating"
        );
    }

    let secret_cases = [
        (
            "https://alice:pw999@example.org/home",
            "pw999",
            "URL userinfo",
        ),
        (
            "Authorization: Bearer bearer_tok_987",
            "bearer_tok_987",
            "bearer header",
        ),
        (
            "oauth_secret=os_secret_val&ok=1",
            "os_secret_val",
            "extra sensitive key",
        ),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sigValue99",
            "eyJhbGciOiJIUzI1NiJ9",
            "JWT",
        ),
        ("key sk-live1234567890", "sk-live1234567890", "sk- prefix"),
        (
            "gh ghp_abcdef1234567890",
            "ghp_abcdef1234567890",
            "ghp_ prefix",
        ),
        (
            "slack xoxb-1234567890-abcdef",
            "xoxb-1234567890-abcdef",
            "xoxb- prefix",
        ),
        (
            "gcp AIzaSyD1234567890abcdef",
            "AIzaSyD1234567890abcdef",
            "AIza prefix",
        ),
    ];
    for (raw, secret, label) in secret_cases {
        let res = redact_action_log_text_cow(raw);
        assert!(
            matches!(res, Cow::Owned(_)),
            "{label} must return Cow::Owned"
        );
        assert!(
            !res.contains(secret),
            "{label} leaked raw credential in `{res}`"
        );
        assert!(res.contains("[REDACTED]"), "{label} missing [REDACTED]");
        assert_eq!(res.as_ref(), redact_action_log_text(raw));
    }
}

#[test]
fn debug_representation_is_redacted_and_bounded() {
    let mut entry = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "fetch",
        "initial",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    );
    entry.summary = format!("oauth_token=late_leak {}", "x".repeat(300));
    entry.target = Some("https://bob:pw123@example.com/private".to_owned());

    let dbg = format!("{entry:?}");
    assert!(!dbg.contains("late_leak"));
    assert!(!dbg.contains("pw123"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("..."));
}

#[test]
fn store_enforces_ring_buffer_capacity_and_monotonic_ids() {
    let store = BrowserActionLogStore::with_capacity(3);
    assert_eq!(store.capacity(), 3);
    assert!(store.is_empty());

    for idx in 1..=5u64 {
        let recorded = store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                format!("step-{idx}"),
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(idx * 1_000),
        );
        assert_eq!(recorded.entry_id, idx);
    }

    let snap = store.snapshot();
    assert_eq!(snap.len(), 3);
    assert_eq!(snap[0].entry_id, 3);
    assert_eq!(snap[1].entry_id, 4);
    assert_eq!(snap[2].entry_id, 5);
    assert!(store.get(2).is_none());
    assert_eq!(store.get(4).map(|e| e.summary), Some("step-4".to_owned()));
}

#[test]
fn zero_capacity_store_does_not_panic() {
    let store = BrowserActionLogStore::with_capacity(0);
    let entry = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::NonAgenticLlm,
        "summarize",
        "summary",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    assert_eq!(entry.entry_id, 1);
    assert!(store.is_empty());
}

#[test]
fn filtering_and_pagination_cover_all_dimensions() {
    let store = BrowserActionLogStore::new();
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Opened dashboard",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(1_000)
        .with_actor_id("user-1")
        .with_session_id("sess-a")
        .with_tab_id(10)
        .with_tag("nav"),
    );
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "Clicked checkout button",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_timestamp_ms(2_000)
        .with_actor_id("agent-7")
        .with_session_id("sess-a")
        .with_tab_id(10)
        .with_target("#checkout")
        .with_trust_level(TrustLevel::UntrustedWebContent)
        .with_tags(["security", "taint"]),
    );
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "ground",
            "Extracted checkout summary",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(3_000)
        .with_actor_id("llm-2")
        .with_session_id("sess-b")
        .with_tab_id(20)
        .with_tag("grounding"),
    );

    let agent_blocked = store.query(
        &ActionLogFilter::all()
            .with_segment(ActionActorSegment::AiAgent)
            .with_severity(ActionSeverity::Blocked)
            .with_outcome(ActionOutcome::DeniedByPolicy)
            .with_session_id("sess-a")
            .with_tab_id(10)
            .with_tag("taint")
            .with_text_contains("checkout"),
    );
    assert_eq!(agent_blocked.len(), 1);
    assert_eq!(agent_blocked[0].actor_id.as_deref(), Some("agent-7"));

    let time_window =
        store.query(&ActionLogFilter::all().with_time_range(Some(1_500), Some(3_000)));
    assert_eq!(time_window.len(), 2);

    let paged = store.query(&ActionLogFilter::all().with_offset(1).with_limit(1));
    assert_eq!(paged.len(), 1);
    assert_eq!(paged[0].segment, ActionActorSegment::AiAgent);
    assert_eq!(store.count(&ActionLogFilter::all()), 3);
}

#[test]
fn partial_and_full_deletion_preserve_monotonic_ids() {
    let store = BrowserActionLogStore::new();
    let e1 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "human nav",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(1_000)
        .with_session_id("s1"),
    );
    let e2 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "ground",
            "llm 1",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(2_000)
        .with_session_id("s1"),
    );
    let _e3 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "ground",
            "llm 2",
            ActionSeverity::Warning,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(3_000)
        .with_session_id("s2"),
    );
    let e4 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "click",
            "agent click",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(4_000)
        .with_session_id("s2"),
    );

    // Delete by IDs.
    assert_eq!(store.delete_by_ids(&[e1.entry_id, 999]), 1);
    assert_eq!(store.len(), 3);

    // Delete by filter (all NonAgenticLlm entries).
    let deleted_llm = store
        .delete_by_filter(&ActionLogFilter::all().with_segment(ActionActorSegment::NonAgenticLlm));
    assert_eq!(deleted_llm, 2);
    assert_eq!(store.len(), 1);
    assert_eq!(store.snapshot()[0].entry_id, e4.entry_id);
    assert!(store.get(e2.entry_id).is_none());

    // Full deletion.
    assert_eq!(store.clear_all(), 1);
    assert!(store.is_empty());

    // Monotonic ID continues after clear_all.
    let next = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "reload",
        "reloaded",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    assert_eq!(next.entry_id, 5);
}

#[test]
fn analyzer_detects_failure_loops_high_error_rates_policy_denials_and_rollbacks() {
    let store = BrowserActionLogStore::new();

    // 3 repeated failures on AI Agent within 5s -> RepeatedFailureLoop + HighSegmentErrorRate.
    for offset in [1_000u64, 2_500, 4_000] {
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::AiAgent,
                "click",
                "Element not interactable",
                ActionSeverity::Error,
                ActionOutcome::Failed,
            )
            .with_timestamp_ms(offset)
            .with_target("#pay-btn")
            .with_error_code("ERR_NOT_INTERACTABLE"),
        );
    }

    // Security policy denial with taint provenance.
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "submit_form",
            "Blocked by taint firewall",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_timestamp_ms(5_000)
        .with_error_code("TAINT_DENIED")
        .with_trust_level(TrustLevel::UntrustedWebContent),
    );

    // Rollback cluster (2 rollbacks within 3s).
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "autofill",
            "Reverted stale autofill",
            ActionSeverity::Warning,
            ActionOutcome::RolledBack,
        )
        .with_timestamp_ms(6_000)
        .with_error_code("ERR_STALE_DOM"),
    );
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::NonAgenticLlm,
            "autofill",
            "Reverted second stale autofill",
            ActionSeverity::Warning,
            ActionOutcome::RolledBack,
        )
        .with_timestamp_ms(8_000)
        .with_error_code("ERR_STALE_DOM"),
    );

    // Healthy human actions.
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "Visited docs",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(9_000),
    );

    let analyzer = ActionLogAnalyzer::new();
    let report = analyzer.analyze_store(&store, &ActionLogFilter::all());

    assert_eq!(report.total_entries_analyzed, 7);
    assert_eq!(report.policy_denial_count, 1);
    assert_eq!(report.rollback_count, 2);
    assert_eq!(report.top_error_codes[0].error_code, "ERR_NOT_INTERACTABLE");
    assert_eq!(report.top_error_codes[0].count, 3);

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop)
    );
    assert!(report.findings.iter().any(|f| {
        f.kind == ActionLogFindingKind::HighSegmentErrorRate
            && f.segment == Some(ActionActorSegment::AiAgent)
    }));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == ActionLogFindingKind::SecurityPolicyDenial)
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == ActionLogFindingKind::RollbackCluster)
    );

    let summary = report.to_human_summary();
    assert!(summary.contains("AI Agent"));
    assert!(summary.contains("Repeated failure loop"));
}

#[test]
fn json_and_ndjson_round_trip_with_append_replace_and_re_redaction() {
    let source = BrowserActionLogStore::new();
    source.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "navigate",
            "Line1\nLine2 \"quoted\" token=super_secret_1",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(12_345)
        .with_actor_id("agent-alpha")
        .with_session_id("sess-1")
        .with_tab_id(42)
        .with_target("https://user:pw@example.com/path?api_key=raw_key&ok=1")
        .with_tags(["nav", "unicode-\u{2713}"]),
    );
    source.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "click",
            "Clicked save",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(12_500),
    );

    let json = source
        .export_json(&ActionLogFilter::all())
        .expect("JSON export succeeds");
    assert!(json.contains("\"schema_version\":1"));
    assert!(!json.contains("super_secret_1"));
    assert!(!json.contains("raw_key"));
    assert!(!json.contains("user:pw@"));

    let dest = BrowserActionLogStore::new();
    let first_import = dest
        .import_json(&json, ImportMode::Replace)
        .expect("JSON import succeeds");
    assert_eq!(first_import.imported_count, 2);
    assert_eq!(first_import.replaced_count, 0);
    assert_eq!(dest.len(), 2);

    let snap = dest.snapshot();
    assert_eq!(snap[0].actor_id.as_deref(), Some("agent-alpha"));
    assert_eq!(snap[0].tab_id, Some(42));
    assert!(snap[0].summary.contains("Line1\nLine2 \"quoted\""));
    assert_eq!(snap[0].tags, vec!["nav", "unicode-\u{2713}"]);

    // Export NDJSON and import in Append mode.
    let ndjson = dest
        .export_ndjson(&ActionLogFilter::all())
        .expect("NDJSON export succeeds");
    assert_eq!(ndjson.lines().count(), 2);

    let append_report = dest
        .import_ndjson(&ndjson, ImportMode::Append)
        .expect("NDJSON append succeeds");
    assert_eq!(append_report.imported_count, 2);
    assert_eq!(dest.len(), 4);

    // Import raw untrusted JSON containing unredacted secrets -> must be re-redacted.
    let untrusted_json = r#"{"schema_version":1,"entries":[{"entry_id":99,"timestamp_ms":500,"segment":"non_agentic_llm","actor_id":"llm-1","session_id":null,"tab_id":null,"action_kind":"prompt","target":"https://example.com?oauth_token=leak_me_now","summary":"Authorization: Bearer secret_jwt_token sk-live12345678","severity":"info","outcome":"succeeded","error_code":null,"taint_label":null,"tags":["password=rawpw"]}]}"#;
    let replace_report = dest
        .import_json(untrusted_json, ImportMode::Replace)
        .expect("untrusted JSON import succeeds");
    assert_eq!(replace_report.imported_count, 1);
    assert_eq!(replace_report.replaced_count, 4);

    let imported = &dest.snapshot()[0];
    assert!(!imported.summary.contains("secret_jwt_token"));
    assert!(!imported.summary.contains("sk-live12345678"));
    assert!(
        !imported
            .target
            .as_deref()
            .unwrap_or_default()
            .contains("leak_me_now")
    );
    assert!(!imported.tags[0].contains("rawpw"));
}

#[test]
fn import_enforces_schema_version_and_entry_cap() {
    let store = BrowserActionLogStore::new();
    let bad_schema = r#"{"schema_version":99,"entries":[]}"#;
    assert_eq!(
        store.import_json(bad_schema, ImportMode::Append),
        Err(ActionLogError::UnsupportedSchemaVersion {
            found: 99,
            supported: ACTION_LOG_SCHEMA_VERSION,
        })
    );

    let two_lines = format!(
        "{}\n{}",
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "a",
            "one",
            ActionSeverity::Info,
            ActionOutcome::Succeeded
        )
        .to_json_line(),
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "b",
            "two",
            ActionSeverity::Info,
            ActionOutcome::Succeeded
        )
        .to_json_line()
    );
    assert_eq!(
        store.import_ndjson_with_cap(&two_lines, ImportMode::Append, 1),
        Err(ActionLogError::ImportLimitExceeded { max_entries: 1 })
    );
}

#[test]
fn file_export_and_bounded_import_work_and_reject_oversized_files() {
    let store = BrowserActionLogStore::new();
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "navigate",
            "Loaded https://example.com?token=secret_file_tok",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(77_777),
    );

    let json_path = temp_file_path("bundle.json");
    let ndjson_path = temp_file_path("stream.ndjson");

    let written_json = store
        .export_to_file(
            &json_path,
            ActionLogFileFormat::Json,
            &ActionLogFilter::all(),
        )
        .expect("export json file succeeds");
    assert!(written_json > 0);

    let written_ndjson = store
        .export_to_file(
            &ndjson_path,
            ActionLogFileFormat::Ndjson,
            &ActionLogFilter::all(),
        )
        .expect("export ndjson file succeeds");
    assert!(written_ndjson > 0);

    // Oversized file rejection (cap smaller than file size).
    let dest = BrowserActionLogStore::new();
    assert_eq!(
        dest.import_from_file_with_limits(
            &json_path,
            ActionLogFileFormat::Json,
            ImportMode::Replace,
            16,
            100,
        ),
        Err(ActionLogError::FileTooLarge { max_bytes: 16 })
    );

    // Normal bounded file imports succeed.
    let r1 = dest
        .import_from_file(&json_path, ActionLogFileFormat::Json, ImportMode::Replace)
        .expect("import json file succeeds");
    assert_eq!(r1.imported_count, 1);

    let r2 = dest
        .import_from_file(
            &ndjson_path,
            ActionLogFileFormat::Ndjson,
            ImportMode::Append,
        )
        .expect("import ndjson file succeeds");
    assert_eq!(r2.imported_count, 1);
    assert_eq!(dest.len(), 2);
    assert!(!dest.snapshot()[0].summary.contains("secret_file_tok"));

    let _ = std::fs::remove_file(&json_path);
    let _ = std::fs::remove_file(&ndjson_path);
}

#[test]
fn export_to_file_rejects_empty_nul_and_traversal_paths() {
    let store = BrowserActionLogStore::new();
    for bad in [
        std::path::Path::new(""),
        std::path::Path::new("bad\0export.json"),
        std::path::Path::new("nested/../escape.json"),
        std::path::Path::new("../escape.json"),
    ] {
        let err = store
            .export_to_file(bad, ActionLogFileFormat::Json, &ActionLogFilter::all())
            .expect_err("invalid action log export path must be rejected");
        assert!(matches!(err, ActionLogError::IoError(_)));
    }
}

#[cfg(unix)]
#[test]
fn export_to_file_rejects_symlinks_and_enforces_0600_mode() {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let store = BrowserActionLogStore::new();
    store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigation",
            "Loaded https://example.org",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(88_888),
    );

    let root = temp_file_path("export-guard-root");
    let _ = std::fs::remove_dir_all(&root);
    let real_dir = root.join("real_dir");
    std::fs::create_dir_all(&real_dir).expect("create real_dir");

    let decoy = real_dir.join("decoy.json");
    std::fs::write(&decoy, b"untouched").expect("write decoy");

    let file_link = root.join("export_link.json");
    symlink(&decoy, &file_link).expect("create file symlink");
    let err = store
        .export_to_file(
            &file_link,
            ActionLogFileFormat::Json,
            &ActionLogFilter::all(),
        )
        .expect_err("symlink target must be rejected");
    assert!(matches!(err, ActionLogError::IoError(_)));
    assert_eq!(
        std::fs::read(&decoy).expect("read decoy"),
        b"untouched",
        "symlink target must not be overwritten"
    );

    let dir_link = root.join("link_dir");
    symlink(&real_dir, &dir_link).expect("create dir symlink");
    let parent_err = store
        .export_to_file(
            &dir_link.join("export.json"),
            ActionLogFileFormat::Ndjson,
            &ActionLogFilter::all(),
        )
        .expect_err("symlink parent dir must be rejected");
    assert!(matches!(parent_err, ActionLogError::IoError(_)));

    let valid_path = real_dir.join("valid_export.json");
    store
        .export_to_file(
            &valid_path,
            ActionLogFileFormat::Json,
            &ActionLogFilter::all(),
        )
        .expect("valid export should succeed");

    let mode = std::fs::symlink_metadata(&valid_path)
        .expect("stat exported action log")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "action log export must be created with 0600 mode, got {mode:o}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn store_is_thread_safe_under_concurrent_writes_and_reads() {
    let store = BrowserActionLogStore::with_capacity(64);
    std::thread::scope(|scope| {
        for worker in 0..4u64 {
            let store_ref = &store;
            scope.spawn(move || {
                for step in 0..10u64 {
                    store_ref.record(
                        BrowserActionLogEntry::new(
                            ActionActorSegment::AiAgent,
                            "click",
                            format!("worker-{worker}-step-{step}"),
                            ActionSeverity::Info,
                            ActionOutcome::Succeeded,
                        )
                        .with_tab_id(worker),
                    );
                    let _ = store_ref.query(&ActionLogFilter::all().with_tab_id(worker));
                }
            });
        }
    });
    assert_eq!(store.len(), 40);
}

#[test]
fn json_parser_handles_surrogate_pairs_unknown_fields_and_rejects_excessive_depth() {
    let store = BrowserActionLogStore::new();
    let payload = r#"{"schema_version":1,"future_meta":{"nested":[1,true,null]},"entries":[{"entry_id":1,"timestamp_ms":10,"segment":"human","action_kind":"note","summary":"Rocket \uD83D\uDE80 launched","severity":"info","outcome":"succeeded","unknown_extra":{"a":1},"tags":[]}]}"#;
    let report = store
        .import_json(payload, ImportMode::Replace)
        .expect("forward-compatible JSON with surrogate pair should parse");
    assert_eq!(report.imported_count, 1);
    assert_eq!(store.snapshot()[0].summary, "Rocket \u{1F680} launched");

    // Deeply nested unknown field exceeds MAX_JSON_NESTING_DEPTH.
    let deep_open = "[".repeat(MAX_JSON_NESTING_DEPTH + 4);
    let deep_close = "]".repeat(MAX_JSON_NESTING_DEPTH + 4);
    let deep_payload =
        format!(r#"{{"schema_version":1,"deep":{deep_open}1{deep_close},"entries":[]}}"#);
    assert!(matches!(
        store.import_json(&deep_payload, ImportMode::Append),
        Err(ActionLogError::InvalidJson(_))
    ));
}

#[test]
fn analyzer_clean_baseline_and_out_of_order_window_detection() {
    let analyzer = ActionLogAnalyzer::new();
    let clean = vec![
        BrowserActionLogEntry::new(
            ActionActorSegment::Human,
            "navigate",
            "ok",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(1_000),
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "extract",
            "ok",
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(2_000),
    ];
    let clean_report = analyzer.analyze(&clean);
    assert!(clean_report.findings.is_empty());
    assert_eq!(clean_report.policy_denial_count, 0);
    assert_eq!(clean_report.rollback_count, 0);

    // Out-of-order failures within 60s window still trigger RepeatedFailureLoop.
    let out_of_order = vec![
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "fill",
            "fail 3",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(5_000)
        .with_target("#email"),
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "fill",
            "fail 1",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(1_000)
        .with_target("#email"),
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "fill",
            "fail 2",
            ActionSeverity::Error,
            ActionOutcome::Failed,
        )
        .with_timestamp_ms(3_000)
        .with_target("#email"),
    ];
    let report = analyzer.analyze(&out_of_order);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.kind == ActionLogFindingKind::RepeatedFailureLoop)
    );
}

#[test]
fn delete_by_filter_supports_timestamp_and_tab_pruning() {
    let store = BrowserActionLogStore::new();
    for (ts, tab) in [(1_000u64, 1u64), (2_000, 1), (5_000, 2), (6_000, 2)] {
        store.record(
            BrowserActionLogEntry::new(
                ActionActorSegment::Human,
                "navigate",
                format!("ts-{ts}"),
                ActionSeverity::Info,
                ActionOutcome::Succeeded,
            )
            .with_timestamp_ms(ts)
            .with_tab_id(tab),
        );
    }

    // Delete entries before or at timestamp 2_000.
    let removed_old =
        store.delete_by_filter(&ActionLogFilter::all().with_time_range(None, Some(2_000)));
    assert_eq!(removed_old, 2);
    assert_eq!(store.len(), 2);

    // Delete remaining entries for tab 2.
    let removed_tab = store.delete_by_filter(&ActionLogFilter::all().with_tab_id(2));
    assert_eq!(removed_tab, 2);
    assert!(store.is_empty());
}

#[test]
fn record_discard_redacts_mutated_public_fields_and_exports_cleanly() {
    let store = BrowserActionLogStore::new();
    let mut entry = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "navigate",
        "initial clean summary",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    )
    .with_timestamp_ms(42_000);

    // Mutate public fields directly after construction to inject raw secrets.
    entry.summary = "Opened https://example.com?token=mutated_secret_tok".to_owned();
    entry.target = Some("https://api.example.com?api_key=mutated_key_999".to_owned());
    entry.actor_id = Some("agent Authorization: Bearer secret_bearer_token_abc".to_owned());
    entry.session_id = Some("sess password=mutated_pw".to_owned());
    entry.error_code = Some("ERR token=err_secret".to_owned());
    entry.tags.push("tag:token=tag_secret".to_owned());

    store.record_discard(entry);
    assert_eq!(store.len(), 1);

    let stored = store.get(1).expect("entry_id 1 should be assigned");
    for secret in [
        "mutated_secret_tok",
        "mutated_key_999",
        "secret_bearer_token_abc",
        "mutated_pw",
        "err_secret",
        "tag_secret",
    ] {
        assert!(!stored.summary.contains(secret));
        assert!(!stored.target.as_deref().unwrap_or("").contains(secret));
        assert!(!stored.actor_id.as_deref().unwrap_or("").contains(secret));
        assert!(!stored.session_id.as_deref().unwrap_or("").contains(secret));
        assert!(!stored.error_code.as_deref().unwrap_or("").contains(secret));
        assert!(stored.tags.iter().all(|t| !t.contains(secret)));
    }

    let json = store
        .export_json(&ActionLogFilter::all())
        .expect("export_json succeeds");
    let ndjson = store
        .export_ndjson(&ActionLogFilter::all())
        .expect("export_ndjson succeeds");
    assert!(!json.contains("mutated_secret_tok"));
    assert!(!ndjson.contains("mutated_secret_tok"));
    assert!(json.contains("token=[REDACTED]"));
    assert!(ndjson.contains("token=[REDACTED]"));
    assert!(!ndjson.contains("[REDACTED]]"));
    assert_eq!(ndjson.lines().count(), 1);
}

#[test]
fn query_with_total_matches_count_and_query_across_pagination_and_filters() {
    let store = BrowserActionLogStore::new();
    for i in 0..15u64 {
        let segment = if i % 2 == 0 {
            ActionActorSegment::AiAgent
        } else {
            ActionActorSegment::Human
        };
        let mut entry = BrowserActionLogEntry::new(
            segment,
            if i % 3 == 0 { "navigate" } else { "click" },
            format!("Step {i} on Example.COM"),
            ActionSeverity::Info,
            ActionOutcome::Succeeded,
        )
        .with_timestamp_ms(1_000 + i)
        .with_tab_id(i % 3);
        if i % 2 == 0 {
            entry = entry.with_tag("alpha");
        }
        store.record_discard(entry);
    }

    let filters = [
        ActionLogFilter::all(),
        ActionLogFilter::all().with_offset(3).with_limit(4),
        ActionLogFilter::all().with_offset(0).with_limit(0),
        ActionLogFilter::all().with_offset(100).with_limit(5),
        ActionLogFilter::all()
            .with_segment(ActionActorSegment::AiAgent)
            .with_text_contains("example.com")
            .with_offset(2)
            .with_limit(3),
        ActionLogFilter::all()
            .with_tag("alpha")
            .with_text_contains("NAVIGATE")
            .with_offset(1),
    ];

    for filter in &filters {
        let expected = (store.count(filter), store.query(filter));
        let actual = store.query_with_total(filter);
        assert_eq!(actual, expected, "mismatch for filter {filter:?}");
    }
}

#[test]
fn ascii_case_insensitive_text_filter_handles_mixed_case_empty_and_utf8() {
    let entry = BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "Navigate_URL",
        "Loaded Café \u{1F680} RustBrowser",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    )
    .with_target("https://Docs.RS/std")
    .with_actor_id("Agent-Alpha")
    .with_error_code("ERR_Timeout")
    .with_tag("MixedCaseTag");

    // Matches across every searchable field regardless of ASCII case.
    for needle in [
        "",
        "navigate_url",
        "DOCS.RS",
        "rustbrowser",
        "Café \u{1F680} RUST",
        "agent-alpha",
        "err_timeout",
        "mixedcasetag",
    ] {
        let filter = ActionLogFilter::all().with_text_contains(needle);
        assert!(
            filter.matches(&entry),
            "expected needle `{needle}` to match"
        );
    }

    // Non-matching needles, including needles longer than any field.
    for needle in [
        "nonexistent",
        "this_needle_is_much_longer_than_any_field_in_the_entry_0123456789_0123456789",
    ] {
        let filter = ActionLogFilter::all().with_text_contains(needle);
        assert!(
            !filter.matches(&entry),
            "expected needle `{needle}` not to match"
        );
    }
}

#[test]
fn json_import_rejects_invalid_rfc8259_numbers_and_control_chars() {
    let store = BrowserActionLogStore::new();

    for invalid_num in ["01", ".5", "1.", "1e999"] {
        // Invalid number in known integer field (schema_version / entry_id).
        let bundle_version = format!(r#"{{"schema_version":{invalid_num},"entries":[]}}"#);
        assert!(
            matches!(
                store.import_json(&bundle_version, ImportMode::Replace),
                Err(ActionLogError::InvalidJson(_))
            ),
            "bundle schema_version `{invalid_num}` must be rejected"
        );

        let ndjson_entry_id = format!(
            r#"{{"entry_id":{invalid_num},"timestamp_ms":1,"segment":"human","action_kind":"nav","summary":"ok","severity":"info","outcome":"succeeded"}}"#
        );
        assert!(
            matches!(
                store.import_ndjson(&ndjson_entry_id, ImportMode::Replace),
                Err(ActionLogError::InvalidJson(_))
            ),
            "ndjson entry_id `{invalid_num}` must be rejected"
        );

        // Invalid number inside an unknown/skipped field must also be rejected.
        let bundle_unknown =
            format!(r#"{{"schema_version":1,"unknown_num":{invalid_num},"entries":[]}}"#);
        assert!(
            matches!(
                store.import_json(&bundle_unknown, ImportMode::Replace),
                Err(ActionLogError::InvalidJson(_))
            ),
            "bundle unknown field `{invalid_num}` must be rejected"
        );
    }

    // Unescaped control character in string.
    let control_char_line = "{\"entry_id\":1,\"timestamp_ms\":1,\"segment\":\"human\",\"action_kind\":\"nav\",\"summary\":\"bad\x07char\",\"severity\":\"info\",\"outcome\":\"succeeded\"}";
    assert!(matches!(
        store.import_ndjson(control_char_line, ImportMode::Replace),
        Err(ActionLogError::InvalidJson(_))
    ));
}
