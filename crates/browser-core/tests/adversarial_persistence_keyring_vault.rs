#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use browser_core::{
    ApiKeyVault, BrowserConfig, ByokProviderRef, CoreError, DefaultTaintFirewall, LlmProviderId,
    MAX_PROVIDER_ID_LEN, MAX_VAULT_KEY_HANDLE_LEN, SecretApiKey, TaintGuardedVault, TrustLevel,
    VaultAccessOutcome, VaultConfig, VaultKeyHandle, ZeroizingMemoryVault,
};

#[cfg(feature = "desktop-keyring")]
use browser_core::{DEFAULT_KEYRING_SERVICE, OsKeyringVault};

#[cfg(feature = "persistence")]
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, AuditSink, ClearBrowsingDataScope,
    MAX_PERSISTED_JSON_BYTES, RedbAuditSink, RedbProfileStore, RedbTabManager, TabManager,
};

struct CountingSpyVault {
    inner: ZeroizingMemoryVault,
    calls: Arc<AtomicUsize>,
}

impl CountingSpyVault {
    fn new(calls: Arc<AtomicUsize>) -> Self {
        Self {
            inner: ZeroizingMemoryVault::new(),
            calls,
        }
    }
}

impl ApiKeyVault for CountingSpyVault {
    fn store_key(&self, handle: &VaultKeyHandle, secret: SecretApiKey) -> Result<(), CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.store_key(handle, secret)
    }

    fn get_key(&self, handle: &VaultKeyHandle) -> Result<Option<SecretApiKey>, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_key(handle)
    }

    fn delete_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.delete_key(handle)
    }

    fn contains_key(&self, handle: &VaultKeyHandle) -> Result<bool, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.contains_key(handle)
    }
}

// ============================================================================
// 1. Persistence Store Security & Corruption Resilience (`feature = "persistence"`)
// ============================================================================

#[cfg(feature = "persistence")]
mod persistence_tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use redb::{Database, TableDefinition};

    use super::*;

    const META_TABLE: TableDefinition<&str, &str> = TableDefinition::new("tab_manager_meta");
    const TABS_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_tabs");
    const HISTORY_TABLE: TableDefinition<u64, &str> = TableDefinition::new("tab_manager_history");
    const AUDIT_RECORDS_TABLE: TableDefinition<u64, &str> =
        TableDefinition::new("audit_sink_records");

    struct TempDirGuard {
        dir: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(1);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = std::env::temp_dir().join(format!(
                "rust_browser_adv_persist_{}_{}_{}_{label}",
                std::process::id(),
                nanos,
                seq
            ));
            fs::create_dir_all(&dir).expect("create isolated temp dir");
            Self { dir }
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }

        fn dir(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn persistence_rejects_traversal_nul_empty_directory_and_symlink_paths() {
        let tmp = TempDirGuard::new("path_validation");
        let existing_dir = tmp.path("subdir");
        fs::create_dir_all(&existing_dir).expect("create subdir");

        let traversal_relative = PathBuf::from("../escape.redb");
        let traversal_nested = tmp.dir().join("subdir").join("..").join("escape.redb");
        let nul_path = PathBuf::from(format!("{}/bad\0store.redb", tmp.dir().display()));
        let empty_path = PathBuf::from("");

        for bad_path in [
            &empty_path,
            &traversal_relative,
            &traversal_nested,
            &nul_path,
            &existing_dir,
        ] {
            let tab_err = RedbTabManager::open(bad_path, "sess-bad");
            assert!(
                matches!(tab_err, Err(CoreError::ConfigError(_))),
                "RedbTabManager::open must fail closed on {bad_path:?}, got {tab_err:?}"
            );

            let audit_err = RedbAuditSink::open(bad_path);
            assert!(
                matches!(audit_err, Err(CoreError::ConfigError(_))),
                "RedbAuditSink::open must fail closed on {bad_path:?}, got {audit_err:?}"
            );
        }

        #[cfg(unix)]
        {
            let target = tmp.path("victim.txt");
            fs::write(&target, b"do-not-overwrite-sentinel").expect("write victim file");
            let link = tmp.path("symlink_escape.redb");
            std::os::unix::fs::symlink(&target, &link).expect("create symlink");

            assert!(matches!(
                RedbTabManager::open(&link, "sess-symlink"),
                Err(CoreError::ConfigError(_))
            ));
            assert!(matches!(
                RedbAuditSink::open(&link),
                Err(CoreError::ConfigError(_))
            ));
            assert_eq!(
                fs::read(&target).expect("victim intact"),
                b"do-not-overwrite-sentinel"
            );
        }
    }

    #[test]
    fn persistence_fails_closed_on_empty_malformed_truncated_and_invalid_utf8_files() {
        let tmp = TempDirGuard::new("corrupt_files");

        // 1. Existing 0-byte empty file
        let empty_file = tmp.path("empty.redb");
        fs::write(&empty_file, b"").expect("write empty file");
        assert!(matches!(
            RedbTabManager::open(&empty_file, "sess-empty"),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            RedbAuditSink::open(&empty_file),
            Err(CoreError::ConfigError(_))
        ));
        assert_eq!(
            fs::metadata(&empty_file)
                .expect("empty file metadata")
                .len(),
            0,
            "failed open must not overwrite empty file"
        );

        // 2. Malformed ASCII garbage
        let garbage_file = tmp.path("garbage.redb");
        fs::write(&garbage_file, b"NOT_A_REDB_DATABASE_PAYLOAD").expect("write garbage");
        assert!(matches!(
            RedbTabManager::open(&garbage_file, "sess-garbage"),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            RedbAuditSink::open(&garbage_file),
            Err(CoreError::ConfigError(_))
        ));

        // 3. Invalid UTF-8 binary bytes
        let invalid_utf8 = tmp.path("invalid_utf8.redb");
        fs::write(
            &invalid_utf8,
            [0xff_u8, 0xfe, 0x80, 0xc0, 0x00, 0x01, 0x81, 0x99],
        )
        .expect("write invalid utf8");
        assert!(matches!(
            RedbTabManager::open(&invalid_utf8, "sess-utf8"),
            Err(CoreError::ConfigError(_))
        ));
        assert!(matches!(
            RedbAuditSink::open(&invalid_utf8),
            Err(CoreError::ConfigError(_))
        ));

        // 4. Truncated copies of a valid redb store
        let valid_tabs = tmp.path("valid_tabs.redb");
        {
            let mut mgr = RedbTabManager::open(&valid_tabs, "sess-valid").expect("open valid");
            mgr.create_tab("https://example.org/home")
                .expect("create tab");
        }
        let valid_bytes = fs::read(&valid_tabs).expect("read valid db bytes");
        assert!(valid_bytes.len() > 512);

        for cut_len in [1_usize, 16, 128, valid_bytes.len() / 2] {
            let truncated = tmp.path(&format!("truncated_{cut_len}.redb"));
            fs::write(&truncated, &valid_bytes[..cut_len]).expect("write truncated db");
            assert!(
                matches!(
                    RedbTabManager::open(&truncated, "sess-trunc"),
                    Err(CoreError::ConfigError(_))
                ),
                "truncated tab db ({cut_len} bytes) must fail closed"
            );
            assert!(
                matches!(
                    RedbAuditSink::open(&truncated),
                    Err(CoreError::ConfigError(_))
                ),
                "truncated audit db ({cut_len} bytes) must fail closed"
            );
        }

        // Original valid DB must remain completely intact and readable.
        let reopened = RedbTabManager::open(&valid_tabs, "ignored").expect("reopen valid");
        assert_eq!(reopened.list_tabs().len(), 1);
    }

    #[test]
    fn persistence_tab_store_fails_closed_on_corrupted_truncated_and_deeply_nested_json() {
        let tmp = TempDirGuard::new("corrupt_tab_json");
        let base_path = tmp.path("base.redb");
        let tab_id = {
            let mut mgr = RedbTabManager::open(&base_path, "sess-json").expect("open base");
            let id = mgr.create_tab("https://example.org/a").expect("create tab");
            mgr.navigate_tab(id, "https://example.org/b")
                .expect("navigate");
            id
        };

        let deeply_nested = format!("{}{}", "[".repeat(512), "]".repeat(512));
        let oversized_json = format!(
            "{{\"base_session_id\":\"{}\"}}",
            "x".repeat(MAX_PERSISTED_JSON_BYTES + 64)
        );
        let bad_payloads = [
            ("malformed", "{not-valid-json"),
            ("truncated", "{\"base_session_id\":\"sess\""),
            ("deeply_nested", deeply_nested.as_str()),
            ("oversized", oversized_json.as_str()),
        ];

        for (label, payload) in bad_payloads {
            // Corrupt META_TABLE
            let meta_db_path = tmp.path(&format!("corrupt_meta_{label}.redb"));
            fs::copy(&base_path, &meta_db_path).expect("copy base db");
            {
                let db = Database::create(&meta_db_path).expect("open raw redb");
                let txn = db.begin_write().expect("begin write");
                {
                    let mut table = txn.open_table(META_TABLE).expect("open meta table");
                    table.insert("state", payload).expect("inject bad meta");
                }
                txn.commit().expect("commit bad meta");
            }
            assert!(
                matches!(
                    RedbTabManager::open(&meta_db_path, "ignored"),
                    Err(CoreError::ConfigError(_))
                ),
                "corrupted meta ({label}) must fail closed"
            );

            // Corrupt TABS_TABLE
            let tabs_db_path = tmp.path(&format!("corrupt_tabs_{label}.redb"));
            fs::copy(&base_path, &tabs_db_path).expect("copy base db");
            {
                let db = Database::create(&tabs_db_path).expect("open raw redb");
                let txn = db.begin_write().expect("begin write");
                {
                    let mut table = txn.open_table(TABS_TABLE).expect("open tabs table");
                    table.insert(tab_id.0, payload).expect("inject bad tab");
                }
                txn.commit().expect("commit bad tab");
            }
            assert!(
                matches!(
                    RedbTabManager::open(&tabs_db_path, "ignored"),
                    Err(CoreError::ConfigError(_))
                ),
                "corrupted tab row ({label}) must fail closed"
            );

            // Corrupt HISTORY_TABLE
            let hist_db_path = tmp.path(&format!("corrupt_hist_{label}.redb"));
            fs::copy(&base_path, &hist_db_path).expect("copy base db");
            {
                let db = Database::create(&hist_db_path).expect("open raw redb");
                let txn = db.begin_write().expect("begin write");
                {
                    let mut table = txn.open_table(HISTORY_TABLE).expect("open history table");
                    table.insert(tab_id.0, payload).expect("inject bad history");
                }
                txn.commit().expect("commit bad history");
            }
            assert!(
                matches!(
                    RedbTabManager::open(&hist_db_path, "ignored"),
                    Err(CoreError::ConfigError(_))
                ),
                "corrupted history row ({label}) must fail closed"
            );
        }

        // Crafted out-of-bounds `current_index` in history stack must clamp cleanly without panic.
        let oob_hist_path = tmp.path("oob_history.redb");
        fs::copy(&base_path, &oob_hist_path).expect("copy base db");
        {
            let db = Database::create(&oob_hist_path).expect("open raw redb");
            let txn = db.begin_write().expect("begin write");
            {
                let mut table = txn.open_table(HISTORY_TABLE).expect("open history table");
                table
                    .insert(tab_id.0, "{\"entries\":[],\"current_index\":999999}")
                    .expect("inject oob history");
            }
            txn.commit().expect("commit oob history");
        }
        let mut recovered = RedbTabManager::open(&oob_hist_path, "ignored").expect("open oob");
        assert!(!recovered.can_go_back(tab_id));
        assert!(!recovered.can_go_forward(tab_id));
        assert_eq!(recovered.go_back(tab_id).expect("go_back no panic"), None);
    }

    #[test]
    fn persistence_oversized_payloads_and_blocked_urls_preserve_valid_state_and_cleanup() {
        let tmp = TempDirGuard::new("oversized_and_ssrf");
        let oversized_path = tmp.path("oversized_session.redb");
        let huge_session_id = "s".repeat(MAX_PERSISTED_JSON_BYTES + 128);
        assert!(matches!(
            RedbTabManager::open(&oversized_path, huge_session_id),
            Err(CoreError::ConfigError(_))
        ));

        let valid_path = tmp.path("valid_atomic.redb");
        let tab_id = {
            let mut mgr = RedbTabManager::open(&valid_path, "sess-atomic").expect("open valid");
            let id = mgr
                .create_tab("https://example.org/safe")
                .expect("create safe tab");

            // Attempt adversarial URLs — all must fail closed and never leak credentials.
            let secret_url = "https://alice:top-secret-pw-4242@example.org/private";
            let err = mgr
                .navigate_tab(id, secret_url)
                .expect_err("credential URL must be blocked");
            let err_text = err.to_string();
            assert!(!err_text.contains("top-secret-pw-4242"));
            assert!(!err_text.contains("alice"));

            for blocked in [
                "http://127.0.0.1/admin",
                "http://169.254.169.254/latest/meta-data/",
                "http://[::1]/internal",
                "javascript:alert(1)",
                "file:///etc/passwd",
            ] {
                assert!(
                    mgr.navigate_tab(id, blocked).is_err(),
                    "blocked URL {blocked} must fail closed"
                );
            }
            id
        };

        // Reopen and verify prior valid state is untouched and no stray temp files exist.
        let reopened = RedbTabManager::open(&valid_path, "ignored").expect("reopen atomic");
        assert_eq!(
            reopened.get_tab(tab_id).map(|t| t.url.as_str()),
            Some("https://example.org/safe")
        );
        let entries: Vec<String> = fs::read_dir(tmp.dir())
            .expect("read temp dir")
            .filter_map(|entry| {
                entry
                    .ok()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
            })
            .collect();
        assert!(
            entries.iter().all(|name| name.ends_with(".redb")),
            "unexpected stray temp files in store dir: {entries:?}"
        );
    }

    #[test]
    fn persistence_audit_sink_redacts_secrets_on_disk_caps_oversized_and_survives_corrupt_rows() {
        let tmp = TempDirGuard::new("audit_redaction_and_corrupt");
        let db_path = tmp.path("audit.redb");

        let sentinel_bearer = "sk-live-raw-bearer-99999";
        let sentinel_apikey = "sk-ant-raw-apikey-88888";
        let sentinel_pw = "UltraSecretPass777";
        let sentinel_url_pw = "hunter2rawsecret";

        {
            let sink = RedbAuditSink::open(&db_path).expect("open audit sink");
            sink.try_record(AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Denied {
                    reason: format!("blocked api_key={sentinel_apikey} password={sentinel_pw}"),
                },
                format!(
                    "Authorization: Bearer {sentinel_bearer} https://alice:{sentinel_url_pw}@example.org/"
                ),
            ))
            .expect("record redacted entry");

            // Strict `try_record()` must fail closed without advancing sequence or corrupting state.
            let oversized = AuditRecord::new(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                "A".repeat(MAX_PERSISTED_JSON_BYTES + 256),
            );
            let expected_ts = oversized.timestamp_utc_ms;
            assert!(matches!(
                sink.try_record(oversized.clone()),
                Err(CoreError::ConfigError(_))
            ));
            assert_eq!(sink.len().expect("len unchanged after try_record"), 1);
            assert_eq!(
                sink.next_sequence()
                    .expect("seq unchanged after try_record"),
                2
            );

            // Infallible trait `record()` must persist a bounded, redacted truncated fallback entry.
            sink.record(oversized);
            assert_eq!(sink.len().expect("len with fallback"), 2);
            assert_eq!(sink.next_sequence().expect("seq advanced"), 3);
            assert_eq!(sink.dropped_record_count(), 0);
            let persisted = sink.try_snapshot().expect("snapshot with fallback");
            assert_eq!(persisted.len(), 2);
            assert_eq!(persisted[1].sequence, 2);
            assert_eq!(persisted[1].timestamp_utc_ms, expected_ts);
            assert_eq!(persisted[1].actor, ActorIdentity::Human);
            assert_eq!(persisted[1].trust, TrustLevel::UserDirect);
            assert_eq!(persisted[1].event, AuditEventKind::Navigation);
            assert_eq!(persisted[1].outcome, AuditOutcome::Allowed);
            assert!(
                persisted[1]
                    .summary
                    .contains("[truncated: oversized audit record]")
            );
            assert!(persisted[1].to_json_line().len() <= MAX_PERSISTED_JSON_BYTES);
        }

        // Verify raw on-disk `.redb` bytes contain NONE of the raw secret sentinels.
        let raw_disk_bytes = fs::read(&db_path).expect("read raw audit db");
        let raw_disk_lossy = String::from_utf8_lossy(&raw_disk_bytes);
        for sentinel in [
            sentinel_bearer,
            sentinel_apikey,
            sentinel_pw,
            sentinel_url_pw,
        ] {
            assert!(
                !raw_disk_lossy.contains(sentinel),
                "raw secret sentinel '{sentinel}' must never appear in on-disk redb bytes"
            );
        }

        // Inject malformed, deeply nested, and oversized rows directly into redb.
        {
            let db = Database::create(&db_path).expect("open raw audit redb");
            let txn = db.begin_write().expect("begin write");
            {
                let mut table = txn
                    .open_table(AUDIT_RECORDS_TABLE)
                    .expect("open audit records");
                table
                    .insert(900_u64, "{truncated-corrupt-json")
                    .expect("inject malformed");
                let nested = format!("{}{}", "[".repeat(512), "]".repeat(512));
                table
                    .insert(901_u64, nested.as_str())
                    .expect("inject deeply nested");
                let huge = "Z".repeat(MAX_PERSISTED_JSON_BYTES + 128);
                table
                    .insert(902_u64, huge.as_str())
                    .expect("inject oversized");
            }
            txn.commit().expect("commit injected rows");
        }

        let reopened = RedbAuditSink::open(&db_path).expect("reopen audit sink");
        // Strict snapshot/export APIs fail closed on corrupted/oversized rows instead of silently dropping them.
        assert!(
            matches!(reopened.try_snapshot(), Err(CoreError::ConfigError(_))),
            "try_snapshot must fail closed on corrupted/oversized rows"
        );
        assert!(
            matches!(reopened.export_jsonl(), Err(CoreError::ConfigError(_))),
            "export_jsonl must fail closed on corrupted/oversized rows"
        );
        // Infallible AuditSink::snapshot surfaces explicit decode-error entries for rows 900, 901, 902.
        let snap = reopened.snapshot();
        assert_eq!(
            snap.len(),
            5,
            "snapshot must surface explicit error entries instead of silently dropping corrupted/oversized rows"
        );
        assert_eq!(snap[0].sequence, 1);
        assert_eq!(snap[1].sequence, 2);
        assert!(
            snap[1]
                .summary
                .contains("[truncated: oversized audit record]")
        );
        for (idx, expected_seq) in [(2, 900_u64), (3, 901_u64), (4, 902_u64)] {
            assert_eq!(snap[idx].sequence, expected_seq);
            assert!(matches!(
                snap[idx].outcome,
                AuditOutcome::Denied { ref reason } if reason.contains("audit_record_decode_error")
            ));
        }
        let valid_json = snap[0].to_json_line();
        for sentinel in [
            sentinel_bearer,
            sentinel_apikey,
            sentinel_pw,
            sentinel_url_pw,
        ] {
            assert!(!valid_json.contains(sentinel));
        }

        // Clear must leave zero residual entries across reopen while keeping monotonic sequence.
        reopened.clear().expect("clear audit sink");
        drop(reopened);

        let after_clear = RedbAuditSink::open(&db_path).expect("reopen after clear");
        assert!(after_clear.is_empty().expect("empty after clear"));
        assert_eq!(after_clear.len().expect("len 0"), 0);
        assert!(after_clear.snapshot().is_empty());
        assert!(after_clear.export_jsonl().expect("empty jsonl").is_empty());
        assert_eq!(after_clear.next_sequence().expect("monotonic seq"), 3);
    }

    #[test]
    fn persistence_tab_manager_clear_and_close_leave_no_residual_entries_across_reopen() {
        let tmp = TempDirGuard::new("tab_clear_residuals");
        let db_path = tmp.path("tabs.redb");

        let (t1, t2) = {
            let mut mgr = RedbTabManager::open(&db_path, "sess-clean").expect("open");
            let t1 = mgr
                .create_tab("https://example.org/one")
                .expect("create t1");
            mgr.navigate_tab(t1, "https://example.org/one-next")
                .expect("nav t1");
            let t2 = mgr
                .create_child_tab(t1, "https://example.org/two")
                .expect("create t2");
            mgr.close_tab(t1).expect("close t1");
            (t1, t2)
        };

        {
            let mut reopened = RedbTabManager::open(&db_path, "ignored").expect("reopen");
            assert!(reopened.get_tab(t1).is_none());
            assert!(reopened.tab_history_snapshot(t1).is_none());
            assert!(reopened.get_tab(t2).is_some());

            let receipt = reopened.clear_session_data(ClearBrowsingDataScope::all());
            assert_eq!(receipt.tabs_closed, 1);
            assert!(receipt.session_rotated);
        }

        let after_clear = RedbTabManager::open(&db_path, "ignored").expect("reopen after clear");
        assert!(after_clear.list_tabs().is_empty());
        assert!(after_clear.active_tab().is_none());
        assert!(after_clear.tab_history_snapshot(t2).is_none());
        assert_eq!(after_clear.session_id().0, "sess-clean-r1");
    }

    fn sample_encrypted_vault_envelope(tag: &str) -> String {
        format!(
            r#"{{"kdf":"argon2id","cipher":"xchacha20poly1305","nonce_b64":"bm9uY2Ut{tag}","ciphertext_b64":"Y2lwaGVydGV4dC0{tag}"}}"#
        )
    }

    #[test]
    fn persistence_profile_store_cookie_clear_preserves_oauth_and_lookalike_vault_records() {
        let tmp = TempDirGuard::new("profile_cookie_prefix_clear");
        let db_path = tmp.path("profile.redb");

        let oauth_github = sample_encrypted_vault_envelope("oauth-github");
        let oauth_google = sample_encrypted_vault_envelope("oauth-google");
        let lookalike_my_cookie = sample_encrypted_vault_envelope("lookalike-my-cookie");
        let lookalike_oauth_cookie = sample_encrypted_vault_envelope("lookalike-oauth-cookie");
        let cookie_session = sample_encrypted_vault_envelope("cookie-session");
        let cookie_prefs = sample_encrypted_vault_envelope("cookie-prefs");

        {
            let store = RedbProfileStore::open(&db_path).expect("open profile.redb");
            store
                .put_encrypted_oauth_record("oauth:github", &oauth_github)
                .expect("persist oauth:github");
            store
                .put_encrypted_oauth_record("oauth:google", &oauth_google)
                .expect("persist oauth:google");
            store
                .put_encrypted_oauth_record("my_cookie:1", &lookalike_my_cookie)
                .expect("persist lookalike my_cookie:1");
            store
                .put_encrypted_oauth_record("oauth:cookie:1", &lookalike_oauth_cookie)
                .expect("persist lookalike oauth:cookie:1");
            store
                .put_encrypted_oauth_record("cookie:session-1", &cookie_session)
                .expect("persist cookie:session-1");
            store
                .put_encrypted_oauth_record("cookie:prefs-2", &cookie_prefs)
                .expect("persist cookie:prefs-2");

            let (history_removed, cookies_removed) = store
                .clear_browsing_data_atomic(false, true)
                .expect("clear only cookie:* rows");
            assert_eq!(history_removed, 0);
            assert_eq!(
                cookies_removed, 2,
                "must count only deleted cookie:* rows and exclude oauth:* / lookalike keys"
            );

            let remaining = store
                .list_encrypted_oauth_records()
                .expect("list remaining vault records");
            assert_eq!(remaining.len(), 4);
            assert_eq!(remaining.get("oauth:github"), Some(&oauth_github));
            assert_eq!(remaining.get("oauth:google"), Some(&oauth_google));
            assert_eq!(remaining.get("my_cookie:1"), Some(&lookalike_my_cookie));
            assert_eq!(
                remaining.get("oauth:cookie:1"),
                Some(&lookalike_oauth_cookie)
            );
            assert!(!remaining.contains_key("cookie:session-1"));
            assert!(!remaining.contains_key("cookie:prefs-2"));
        }

        // Reopen profile.redb to verify durable preservation and idempotent repeat clear.
        let reopened = RedbProfileStore::open(&db_path).expect("reopen profile.redb");
        let persisted = reopened
            .list_encrypted_oauth_records()
            .expect("list persisted records after reopen");
        assert_eq!(persisted.len(), 4);
        assert_eq!(persisted.get("oauth:github"), Some(&oauth_github));
        assert_eq!(persisted.get("oauth:google"), Some(&oauth_google));
        assert_eq!(persisted.get("my_cookie:1"), Some(&lookalike_my_cookie));
        assert_eq!(
            persisted.get("oauth:cookie:1"),
            Some(&lookalike_oauth_cookie)
        );

        let (history_removed_again, cookies_removed_again) = reopened
            .clear_browsing_data_atomic(false, true)
            .expect("repeat cookie clear on non-cookie vault");
        assert_eq!((history_removed_again, cookies_removed_again), (0, 0));
        assert_eq!(
            reopened
                .list_encrypted_oauth_records()
                .expect("records still intact")
                .len(),
            4
        );
    }

    #[test]
    fn persistence_profile_store_cookie_clear_handles_empty_and_oauth_only_tables() {
        let tmp = TempDirGuard::new("profile_cookie_clear_empty_oauth_only");
        let db_path = tmp.path("profile.redb");

        let store = RedbProfileStore::open(&db_path).expect("open fresh profile.redb");

        // 1. Empty OAUTH_VAULT_TABLE returns (0, 0).
        let (h_empty, c_empty) = store
            .clear_browsing_data_atomic(false, true)
            .expect("clear cookies on empty vault");
        assert_eq!((h_empty, c_empty), (0, 0));

        // 2. OAuth-only table returns (0, 0) and preserves all OAuth rows.
        let oauth_env = sample_encrypted_vault_envelope("oauth-only");
        store
            .put_encrypted_oauth_record("oauth:provider-alpha", &oauth_env)
            .expect("persist oauth:provider-alpha");

        let (h_oauth_only, c_oauth_only) = store
            .clear_browsing_data_atomic(false, true)
            .expect("clear cookies on oauth-only vault");
        assert_eq!((h_oauth_only, c_oauth_only), (0, 0));

        let remaining = store
            .list_encrypted_oauth_records()
            .expect("list oauth-only vault");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining.get("oauth:provider-alpha"), Some(&oauth_env));
    }
}

// ============================================================================
// 2. BYOK Vault Taint Isolation, URL Policy & Multi-Threaded Race Safety
// ============================================================================

#[test]
fn taint_guarded_vault_fails_closed_for_untrusted_and_pauses_external_tool_output() {
    let handle = VaultKeyHandle::new("byok:openai:prod").expect("valid handle");

    for strict in [true, false] {
        let calls = Arc::new(AtomicUsize::new(0));
        let spy = CountingSpyVault::new(Arc::clone(&calls));
        let guarded = TaintGuardedVault::new(spy, DefaultTaintFirewall::new(strict));

        // Seed a key as UserDirect.
        let seeded = guarded
            .store_key(
                TrustLevel::UserDirect,
                &handle,
                SecretApiKey::new("sk-user-direct-secret-001").expect("valid secret"),
            )
            .expect("UserDirect store allowed");
        assert_eq!(seeded, VaultAccessOutcome::Allowed(()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // UntrustedWebContent MUST fail closed with CoreError::TaintBlocked on EVERY op
        // without touching the underlying vault (even when strict = false).
        let spy_before = guarded_vault_op_probe(&guarded, &handle);
        let calls_before_adversarial = calls.load(Ordering::SeqCst);

        let untrusted_store = guarded.store_key(
            TrustLevel::UntrustedWebContent,
            &handle,
            SecretApiKey::new("sk-attacker-overwrite").expect("valid"),
        );
        assert!(matches!(untrusted_store, Err(CoreError::TaintBlocked(_))));

        let untrusted_get = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
        assert!(matches!(untrusted_get, Err(CoreError::TaintBlocked(_))));

        let untrusted_delete = guarded.delete_key(TrustLevel::UntrustedWebContent, &handle);
        assert!(matches!(untrusted_delete, Err(CoreError::TaintBlocked(_))));

        let untrusted_contains = guarded.contains_key(TrustLevel::UntrustedWebContent, &handle);
        assert!(matches!(
            untrusted_contains,
            Err(CoreError::TaintBlocked(_))
        ));

        // ExternalToolOutput MUST pause with RequireHumanApproval on EVERY op.
        let ext_store = guarded
            .store_key(
                TrustLevel::ExternalToolOutput,
                &handle,
                SecretApiKey::new("sk-tool-overwrite").expect("valid"),
            )
            .expect("RequireHumanApproval outcome");
        assert!(ext_store.requires_human_approval());
        assert!(!ext_store.is_allowed());

        let ext_get = guarded
            .get_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("RequireHumanApproval outcome");
        assert!(ext_get.requires_human_approval());
        assert!(ext_get.into_allowed().is_none());

        let ext_delete = guarded
            .delete_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("RequireHumanApproval outcome");
        assert!(ext_delete.requires_human_approval());

        let ext_contains = guarded
            .contains_key(TrustLevel::ExternalToolOutput, &handle)
            .expect("RequireHumanApproval outcome");
        assert!(ext_contains.requires_human_approval());

        // Underlying vault MUST have zero additional calls across all denied/paused ops.
        assert_eq!(calls.load(Ordering::SeqCst), calls_before_adversarial);

        // Verify original secret is intact.
        assert_eq!(spy_before, "sk-user-direct-secret-001");
        let after = guarded_vault_op_probe(&guarded, &handle);
        assert_eq!(after, "sk-user-direct-secret-001");
    }

    // Separate direct zero-call spy verification.
    let zero_calls = Arc::new(AtomicUsize::new(0));
    let spy = CountingSpyVault::new(Arc::clone(&zero_calls));
    let guarded = TaintGuardedVault::new(spy, DefaultTaintFirewall::new(false));
    let _ = guarded.get_key(TrustLevel::UntrustedWebContent, &handle);
    let _ = guarded.store_key(
        TrustLevel::UntrustedWebContent,
        &handle,
        SecretApiKey::new("sk-never-stored").expect("valid"),
    );
    let _ = guarded.delete_key(TrustLevel::UntrustedWebContent, &handle);
    let _ = guarded.contains_key(TrustLevel::UntrustedWebContent, &handle);
    let _ = guarded.get_key(TrustLevel::ExternalToolOutput, &handle);
    let _ = guarded.store_key(
        TrustLevel::ExternalToolOutput,
        &handle,
        SecretApiKey::new("sk-never-stored-2").expect("valid"),
    );
    let _ = guarded.delete_key(TrustLevel::ExternalToolOutput, &handle);
    let _ = guarded.contains_key(TrustLevel::ExternalToolOutput, &handle);
    assert_eq!(zero_calls.load(Ordering::SeqCst), 0);
    let present = guarded
        .contains_key(TrustLevel::UserDirect, &handle)
        .expect("contains_key");
    assert_eq!(present, VaultAccessOutcome::Allowed(false));
    assert_eq!(zero_calls.load(Ordering::SeqCst), 1);
}

fn guarded_vault_op_probe(
    guarded: &TaintGuardedVault<CountingSpyVault, DefaultTaintFirewall>,
    handle: &VaultKeyHandle,
) -> String {
    match guarded
        .get_key(TrustLevel::UserDirect, handle)
        .expect("UserDirect get allowed")
    {
        VaultAccessOutcome::Allowed(Some(secret)) => secret.expose_secret().to_owned(),
        other => panic!("expected Allowed(Some(secret)), got {other:?}"),
    }
}

#[test]
fn secret_api_key_and_vault_never_leak_raw_secrets_in_debug_or_errors_and_clear_removes_all() {
    let raw_secret = "sk-live-canary-secret-never-leak-7391";
    let secret = SecretApiKey::new(raw_secret).expect("valid secret");
    assert_eq!(format!("{secret:?}"), "SecretApiKey(\"[REDACTED]\")");
    assert!(!format!("{secret:?}").contains(raw_secret));

    for bad_secret in ["", "   ", "\t\n\r "] {
        let err = SecretApiKey::new(bad_secret).expect_err("empty/whitespace secret rejected");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(!err.to_string().contains(raw_secret));
    }

    let vault = ZeroizingMemoryVault::new();
    let h1 = VaultKeyHandle::new("byok:openai:slot1").expect("valid handle");
    let h2 = VaultKeyHandle::new("byok:anthropic:slot2").expect("valid handle");

    vault.store_key(&h1, secret).expect("store h1");
    vault
        .store_key(
            &h2,
            SecretApiKey::new("sk-ant-canary-second-8842").expect("valid"),
        )
        .expect("store h2");

    let vault_debug = format!("{vault:?}");
    assert!(!vault_debug.contains(raw_secret));
    assert!(!vault_debug.contains("sk-ant-canary-second-8842"));

    let guarded = TaintGuardedVault::new(vault, DefaultTaintFirewall::new(true));
    let guarded_debug = format!("{guarded:?}");
    assert!(!guarded_debug.contains(raw_secret));
    assert!(!guarded_debug.contains("sk-ant-canary-second-8842"));

    // Verify deletion and clear semantics leave zero residual entries.
    let mem = ZeroizingMemoryVault::new();
    mem.store_key(&h1, SecretApiKey::new(raw_secret).expect("valid"))
        .expect("store h1");
    mem.store_key(&h2, SecretApiKey::new("sk-other-key").expect("valid"))
        .expect("store h2");
    assert_eq!(mem.len().expect("len"), 2);
    assert!(mem.delete_key(&h1).expect("delete h1"));
    assert!(!mem.delete_key(&h1).expect("second delete false"));
    assert!(!mem.contains_key(&h1).expect("contains false"));
    assert!(mem.get_key(&h1).expect("get none").is_none());

    mem.clear().expect("clear vault");
    assert!(mem.is_empty().expect("empty after clear"));
    assert_eq!(mem.len().expect("len 0"), 0);
    assert!(mem.get_key(&h2).expect("get h2 none").is_none());
}

#[test]
fn byok_provider_ref_and_vault_config_reject_non_https_private_ip_and_credential_urls() {
    let provider = LlmProviderId::new("openai").expect("valid provider");
    let handle = VaultKeyHandle::for_provider(&provider, "default").expect("valid handle");

    // Valid public HTTPS endpoints and None must succeed.
    for valid_url in [
        None,
        Some("https://api.openai.com/v1".to_owned()),
        Some("https://api.anthropic.com/v1/messages".to_owned()),
    ] {
        let pref = ByokProviderRef::new(provider.clone(), valid_url, handle.clone())
            .expect("valid BYOK provider ref");
        pref.validate().expect("validate passes");
    }

    // Non-HTTPS, private/loopback/metadata IPv4/IPv6, numeric IP, and credential-bearing URLs
    // must all fail closed.
    let adversarial_urls = [
        // Non-HTTPS schemes
        "http://api.openai.com/v1",
        "ftp://api.openai.com/v1",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "about:blank",
        // Private / loopback / link-local / metadata IPv4 & IPv6
        "https://127.0.0.1/v1",
        "https://10.0.0.1/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.1/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/v1",
        "https://0.0.0.0/v1",
        "https://[::1]/v1",
        "https://[fc00::1]/v1",
        "https://[fe80::1]/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://localhost/v1",
        "https://internal.local/v1",
        "https://2130706433/v1",
        "https://0x7f000001/v1",
        // Credential-bearing URLs
        "https://user:supersecretpw999@api.openai.com/v1",
        "https://sk-leaked-in-userinfo@api.anthropic.com/v1",
        // Control chars & authority confusion
        "https://api.openai.com\r\n/v1",
        "https://api.openai.com\\evil.example.org/v1",
    ];

    for bad_url in adversarial_urls {
        let err = ByokProviderRef::new(provider.clone(), Some(bad_url.to_owned()), handle.clone())
            .expect_err(&format!("adversarial URL must be rejected: {bad_url}"));
        let msg = err.to_string();
        assert!(!msg.contains("supersecretpw999"));
        assert!(!msg.contains("sk-leaked-in-userinfo"));

        // Also verify VaultConfig::validate() and BrowserConfig::from_toml() reject it.
        let raw_ref = ByokProviderRef {
            provider: provider.clone(),
            endpoint_url: Some(bad_url.to_owned()),
            key_handle: handle.clone(),
        };
        assert!(raw_ref.validate().is_err());
        let cfg = VaultConfig {
            providers: vec![raw_ref],
        };
        assert!(cfg.validate().is_err());
    }

    // Verify TOML config deserialization rejects an adversarial endpoint_url fail-closed.
    let mut browser_cfg = BrowserConfig::default();
    browser_cfg.vault.providers.push(ByokProviderRef {
        provider,
        endpoint_url: Some("https://user:pass@api.openai.com/v1".to_owned()),
        key_handle: handle,
    });
    let toml_text = browser_cfg.to_toml().expect("serialize toml");
    assert!(BrowserConfig::from_toml(&toml_text).is_err());

    // Validate LlmProviderId & VaultKeyHandle adversarial inputs.
    assert!(LlmProviderId::new("").is_err());
    assert!(LlmProviderId::new("OpenAI").is_err());
    assert!(LlmProviderId::new("-leading").is_err());
    assert!(LlmProviderId::new("a".repeat(MAX_PROVIDER_ID_LEN + 1)).is_err());

    assert!(VaultKeyHandle::new("").is_err());
    assert!(VaultKeyHandle::new("byok:../escape").is_err());
    assert!(VaultKeyHandle::new("byok:openai\0null").is_err());
    assert!(VaultKeyHandle::new("byok:openai\ninjected").is_err());
    assert!(VaultKeyHandle::new("k".repeat(MAX_VAULT_KEY_HANDLE_LEN + 1)).is_err());
}

#[test]
fn vault_concurrent_multithreaded_reads_writes_revocations_and_taint_checks_are_race_safe() {
    let guarded = Arc::new(TaintGuardedVault::new(
        ZeroizingMemoryVault::new(),
        DefaultTaintFirewall::new(false),
    ));

    let mut handles = Vec::new();

    // 4 UserDirect worker threads storing, reading, overwriting, and revoking keys.
    for worker_id in 0..4_usize {
        let vault = Arc::clone(&guarded);
        handles.push(thread::spawn(move || {
            for iter in 0..64_usize {
                let slot = format!("slot-{}", (worker_id + iter) % 8);
                let key_handle =
                    VaultKeyHandle::new(format!("byok:openai:{slot}")).expect("valid handle");
                let secret_val = format!("sk-worker-{worker_id}-iter-{iter}");

                let stored = vault
                    .store_key(
                        TrustLevel::UserDirect,
                        &key_handle,
                        SecretApiKey::new(secret_val.clone()).expect("valid secret"),
                    )
                    .expect("UserDirect store succeeds");
                assert_eq!(stored, VaultAccessOutcome::Allowed(()));

                let fetched = vault
                    .get_key(TrustLevel::UserDirect, &key_handle)
                    .expect("UserDirect get succeeds");
                if let VaultAccessOutcome::Allowed(Some(secret)) = fetched {
                    assert!(secret.expose_secret().starts_with("sk-worker-"));
                }

                let _ = vault
                    .contains_key(TrustLevel::UserDirect, &key_handle)
                    .expect("UserDirect contains succeeds");

                if iter % 3 == 0 {
                    let _ = vault
                        .delete_key(TrustLevel::UserDirect, &key_handle)
                        .expect("UserDirect delete succeeds");
                }
            }
        }));
    }

    // 2 adversarial UntrustedWebContent threads hammering every operation concurrently.
    for attacker_id in 0..2_usize {
        let vault = Arc::clone(&guarded);
        handles.push(thread::spawn(move || {
            for iter in 0..64_usize {
                let key_handle = VaultKeyHandle::new(format!("byok:openai:slot-{}", iter % 8))
                    .expect("valid handle");
                assert!(matches!(
                    vault.get_key(TrustLevel::UntrustedWebContent, &key_handle),
                    Err(CoreError::TaintBlocked(_))
                ));
                assert!(matches!(
                    vault.store_key(
                        TrustLevel::UntrustedWebContent,
                        &key_handle,
                        SecretApiKey::new(format!("sk-evil-{attacker_id}-{iter}")).expect("valid"),
                    ),
                    Err(CoreError::TaintBlocked(_))
                ));
                assert!(matches!(
                    vault.delete_key(TrustLevel::UntrustedWebContent, &key_handle),
                    Err(CoreError::TaintBlocked(_))
                ));
                assert!(matches!(
                    vault.contains_key(TrustLevel::UntrustedWebContent, &key_handle),
                    Err(CoreError::TaintBlocked(_))
                ));
            }
        }));
    }

    // 2 ExternalToolOutput threads verifying every concurrent call pauses for human approval.
    for _ in 0..2_usize {
        let vault = Arc::clone(&guarded);
        handles.push(thread::spawn(move || {
            for iter in 0..64_usize {
                let key_handle = VaultKeyHandle::new(format!("byok:openai:slot-{}", iter % 8))
                    .expect("valid handle");
                assert!(
                    vault
                        .get_key(TrustLevel::ExternalToolOutput, &key_handle)
                        .expect("approval outcome")
                        .requires_human_approval()
                );
                assert!(
                    vault
                        .delete_key(TrustLevel::ExternalToolOutput, &key_handle)
                        .expect("approval outcome")
                        .requires_human_approval()
                );
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread completed without panic");
    }

    // Also stress concurrent `clear()` racing with `store_key`/`get_key` on ZeroizingMemoryVault.
    let raw_vault = Arc::new(ZeroizingMemoryVault::new());
    let mut clear_threads = Vec::new();
    for tid in 0..4_usize {
        let v = Arc::clone(&raw_vault);
        clear_threads.push(thread::spawn(move || {
            let h = VaultKeyHandle::new(format!("byok:gemini:t{tid}")).expect("valid");
            for i in 0..50_usize {
                v.store_key(
                    &h,
                    SecretApiKey::new(format!("sk-clear-{tid}-{i}")).expect("valid"),
                )
                .expect("store");
                let _ = v.get_key(&h).expect("get");
                if i % 5 == 0 {
                    v.clear().expect("clear");
                }
            }
        }));
    }
    for t in clear_threads {
        t.join().expect("clear stress thread completed");
    }
    raw_vault.clear().expect("final clear");
    assert!(raw_vault.is_empty().expect("empty"));
}

// ============================================================================
// 3. OS Keyring Feature-Gated & Headless CI Resilience
// ============================================================================

#[cfg(feature = "desktop-keyring")]
#[test]
fn os_keyring_rejects_empty_whitespace_and_control_char_service_names() {
    for bad_service in [
        "",
        "   ",
        "\t\n",
        "svc\0evil",
        "svc\ninjected",
        "svc\rinjected",
    ] {
        assert!(
            matches!(
                OsKeyringVault::new(bad_service),
                Err(CoreError::ConfigError(_))
            ),
            "service name {bad_service:?} must be rejected fail-closed"
        );
    }

    let valid = OsKeyringVault::new("pure-rust-test-service").expect("valid service name");
    assert_eq!(valid.service_name(), "pure-rust-test-service");
    #[cfg(target_os = "linux")]
    assert!(!valid.has_fallback());
}

#[cfg(feature = "desktop-keyring")]
#[test]
fn os_keyring_headless_ci_fails_closed_without_panicking_or_leaking_secrets() {
    let vault = OsKeyringVault::with_default_service();
    assert_eq!(vault.service_name(), DEFAULT_KEYRING_SERVICE);

    let handle = VaultKeyHandle::new("byok:openai:headless-ci-probe").expect("valid probe handle");
    let secret_sentinel = "sk-headless-ci-sentinel-never-leak-987654";

    let debug_str = format!("{vault:?}");
    assert!(!debug_str.contains(secret_sentinel));

    // In headless CI (no D-Bus Secret Service / XDG Secret Portal), operations must fail closed
    // cleanly with CoreError::ConfigError without panicking or leaking the secret. If running on
    // a developer desktop with an active keyring daemon, clean up immediately after success.
    match vault.store_key(
        &handle,
        SecretApiKey::new(secret_sentinel).expect("valid secret"),
    ) {
        Ok(()) => {
            let _ = vault.delete_key(&handle);
        }
        Err(err) => {
            assert!(matches!(err, CoreError::ConfigError(_)));
            assert!(
                !err.to_string().contains(secret_sentinel),
                "OS keyring error must never leak raw secret"
            );
        }
    }

    match vault.get_key(&handle) {
        Ok(_) => {}
        Err(err) => {
            assert!(matches!(err, CoreError::ConfigError(_)));
            assert!(!err.to_string().contains(secret_sentinel));
        }
    }

    match vault.contains_key(&handle) {
        Ok(_) => {}
        Err(err) => assert!(matches!(err, CoreError::ConfigError(_))),
    }

    match vault.delete_key(&handle) {
        Ok(_) => {}
        Err(err) => assert!(matches!(err, CoreError::ConfigError(_))),
    }
}

#[cfg(feature = "desktop-keyring")]
#[test]
fn os_keyring_under_taint_guarded_vault_blocks_untrusted_before_touching_daemon() {
    let handle = VaultKeyHandle::new("byok:anthropic:taint-probe").expect("valid handle");

    for strict in [true, false] {
        let guarded = TaintGuardedVault::new(
            OsKeyringVault::with_default_service(),
            DefaultTaintFirewall::new(strict),
        );

        // UntrustedWebContent must be blocked by TaintFirewall BEFORE any OS daemon I/O.
        assert!(matches!(
            guarded.get_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.store_key(
                TrustLevel::UntrustedWebContent,
                &handle,
                SecretApiKey::new("sk-untrusted-os-keyring").expect("valid"),
            ),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.delete_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));
        assert!(matches!(
            guarded.contains_key(TrustLevel::UntrustedWebContent, &handle),
            Err(CoreError::TaintBlocked(_))
        ));

        // ExternalToolOutput must pause for human approval BEFORE any OS daemon I/O.
        assert!(
            guarded
                .get_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("RequireHumanApproval")
                .requires_human_approval()
        );
        assert!(
            guarded
                .store_key(
                    TrustLevel::ExternalToolOutput,
                    &handle,
                    SecretApiKey::new("sk-tool-os-keyring").expect("valid"),
                )
                .expect("RequireHumanApproval")
                .requires_human_approval()
        );
        assert!(
            guarded
                .delete_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("RequireHumanApproval")
                .requires_human_approval()
        );
        assert!(
            guarded
                .contains_key(TrustLevel::ExternalToolOutput, &handle)
                .expect("RequireHumanApproval")
                .requires_human_approval()
        );
    }
}

#[cfg(not(feature = "desktop-keyring"))]
#[test]
fn no_default_features_keeps_vault_functional_without_os_keyring_daemon() {
    let guarded =
        TaintGuardedVault::new(ZeroizingMemoryVault::new(), DefaultTaintFirewall::new(true));
    let handle = VaultKeyHandle::new("byok:openai:mobile-headless").expect("valid handle");
    assert_eq!(
        guarded
            .store_key(
                TrustLevel::UserDirect,
                &handle,
                SecretApiKey::new("sk-mobile-headless-key").expect("valid"),
            )
            .expect("store succeeds"),
        VaultAccessOutcome::Allowed(())
    );
    assert!(matches!(
        guarded.get_key(TrustLevel::UntrustedWebContent, &handle),
        Err(CoreError::TaintBlocked(_))
    ));
}
