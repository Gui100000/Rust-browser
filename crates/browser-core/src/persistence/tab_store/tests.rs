use super::codec::{PersistedHistoryStack, TabStoreDelta};
use super::*;
use crate::persistence::MAX_PERSISTED_JSON_BYTES;
use redb::{ReadableTable, ReadableTableMetadata};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_db_path(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-redb-tab-{label}-{}-{seq}.redb",
        std::process::id()
    ))
}

#[test]
fn redb_tab_manager_persists_tabs_hierarchy_history_and_reopen() {
    let path = temp_db_path("reopen");
    let _ = std::fs::remove_file(&path);

    let (root_id, child_id) = {
        let mut mgr = RedbTabManager::open(&path, "sess-durable")
            .expect("open redb tab manager")
            .with_max_history_per_tab(3)
            .expect("set history cap");

        let root = mgr
            .create_tab("https://example.org/start")
            .expect("create root tab");
        mgr.navigate_tab(root, "https://example.org/step1")
            .expect("nav step1");
        mgr.navigate_tab(root, "https://example.org/step2")
            .expect("nav step2");
        mgr.navigate_tab(root, "https://example.org/step3")
            .expect("nav step3");
        assert_eq!(
            mgr.go_back(root).expect("go back"),
            Some("https://example.org/step2".to_owned())
        );
        mgr.set_tab_expanded(root, false).expect("collapse root");

        let child = mgr
            .create_child_tab(root, "https://example.org/child")
            .expect("create child tab");
        mgr.set_tab_state(child, TabState::WaitingForHuman)
            .expect("set state");
        (root, child)
    };

    // Reopen from disk and verify exact state survived restart.
    let mut reopened =
        RedbTabManager::open(&path, "ignored-default").expect("reopen redb tab manager");
    assert_eq!(reopened.session_id(), &SessionId("sess-durable".to_owned()));
    assert_eq!(reopened.list_tabs().len(), 2);
    assert_eq!(reopened.active_tab().map(|t| t.id), Some(child_id));

    let root_tab = reopened.get_tab(root_id).expect("root tab restored");
    assert_eq!(root_tab.url, "https://example.org/step2");
    assert!(!root_tab.expanded);
    assert_eq!(root_tab.parent_id, None);
    assert_eq!(
        root_tab.storage_partition,
        StoragePartitionId("sess-durable:tab-1".to_owned())
    );

    let snap = reopened
        .tab_history_snapshot(root_id)
        .expect("history restored");
    assert_eq!(snap.entries.len(), 3);
    assert_eq!(snap.current_index, 1);
    assert!(snap.can_go_back);
    assert!(snap.can_go_forward);
    assert_eq!(
        reopened.go_forward(root_id).expect("go forward"),
        Some("https://example.org/step3".to_owned())
    );

    let child_tab = reopened.get_tab(child_id).expect("child tab restored");
    assert_eq!(child_tab.parent_id, Some(root_id));
    assert_eq!(child_tab.state, TabState::WaitingForHuman);

    // Close root tab and verify reparenting persists across another reopen.
    reopened.close_tab(root_id).expect("close root");
    drop(reopened);

    let reopened2 = RedbTabManager::open(&path, "ignored").expect("reopen after close");
    assert_eq!(reopened2.list_tabs().len(), 1);
    let child_after = reopened2.get_tab(child_id).expect("child still present");
    assert_eq!(child_after.parent_id, None);
    assert!(child_after.active);

    drop(reopened2);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn redb_tab_manager_persists_clear_session_data_and_rotation() {
    let path = temp_db_path("clear");
    let _ = std::fs::remove_file(&path);

    let t1 = {
        let mut mgr = RedbTabManager::open(&path, "sess-clear").expect("open");
        let id = mgr.create_tab("https://example.org/a").expect("create");
        mgr.navigate_tab(id, "https://example.org/b").expect("nav");

        let receipt = mgr.clear_session_data(ClearBrowsingDataScope::session_only());
        assert_eq!(receipt.tabs_closed, 0);
        assert_eq!(receipt.partitions_reset, 1);
        assert!(receipt.session_rotated);
        assert_eq!(
            receipt.new_session_id,
            Some(SessionId("sess-clear-r1".to_owned()))
        );
        id
    };

    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
    assert_eq!(
        reopened.session_id(),
        &SessionId("sess-clear-r1".to_owned())
    );
    let tab = reopened.get_tab(t1).expect("tab kept");
    assert_eq!(
        tab.storage_partition,
        StoragePartitionId("sess-clear-r1:tab-1".to_owned())
    );
    let snap = reopened.tab_history_snapshot(t1).expect("history reset");
    assert_eq!(snap.entries.len(), 1);
    assert!(!snap.can_go_back);

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn legacy_unversioned_tab_store_backs_up_and_migrates_to_v1() {
    let path = temp_db_path("legacy-v0");
    let backup = crate::config_store::versioned_backup_path_for(&path, 0);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);

    // Seed a legacy v0 redb database (no schema_version key in META_TABLE, no schema_version in JSON).
    {
        let db = Database::create(&path).expect("create legacy db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
            let legacy_meta = r#"{"base_session_id":"legacy-sess","session_generation":0,"session_id":"legacy-sess","next_id":2,"active_tab_id":1,"max_history_per_tab":64}"#;
            meta.insert(META_STATE_KEY, legacy_meta)
                .expect("insert meta");

            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs table");
            let legacy_tab = r#"{"id":1,"url":"https://example.org","title":"Example","state":"ready","active":true}"#;
            tabs.insert(1_u64, legacy_tab).expect("insert tab");

            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history table");
            let legacy_history = r#"{"entries":[{"url":"https://example.org","title":"Example","visited_at_ms":1000}],"current_index":0}"#;
            history
                .insert(1_u64, legacy_history)
                .expect("insert history");
        }
        write_txn.commit().expect("commit legacy db");
    }

    let reopened = RedbTabManager::open(&path, "ignored").expect("legacy tab store should migrate");
    assert!(backup.exists(), "pre-upgrade .bak snapshot must be written");
    assert_eq!(
        reopened.schema_version().expect("schema version"),
        TAB_STORE_SCHEMA_VERSION
    );
    assert_eq!(reopened.session_id(), &SessionId("legacy-sess".to_owned()));
    assert_eq!(reopened.list_tabs().len(), 1);
    assert_eq!(
        reopened.get_tab(TabId(1)).map(|t| t.url.as_str()),
        Some("https://example.org")
    );

    drop(reopened);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);
}

#[test]
fn future_tab_store_schema_version_fails_closed_without_modifying_disk() {
    let path = temp_db_path("future-v99");
    let backup = crate::config_store::backup_path_for(&path);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&backup);

    {
        let db = Database::create(&path).expect("create future db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
            meta.insert(SCHEMA_VERSION_KEY, "99")
                .expect("insert future version");
        }
        write_txn.commit().expect("commit");
    }

    let before = std::fs::read(&path).expect("read bytes before");
    let err =
        RedbTabManager::open(&path, "ignored").expect_err("future schema_version must fail closed");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("99"));
    assert!(err.to_string().contains(".bak"));
    assert!(!backup.exists(), "future rejection must not create .bak");
    assert_eq!(std::fs::read(&path).expect("read bytes after"), before);

    let _ = std::fs::remove_file(&path);
}

type RawTableRows = Vec<(u64, String)>;

fn dump_raw_table_json(path: &Path) -> (RawTableRows, RawTableRows) {
    let ro_db = redb::ReadOnlyDatabase::open(path).expect("open read-only db");
    let read_txn = ro_db.begin_read().expect("begin read");
    let tabs = read_txn
        .open_table(TABS_TABLE)
        .expect("open tabs table")
        .iter()
        .expect("iter tabs")
        .map(|entry| {
            let (k, v) = entry.expect("tab row");
            (k.value(), v.value().to_owned())
        })
        .collect();
    let history = read_txn
        .open_table(HISTORY_TABLE)
        .expect("open history table")
        .iter()
        .expect("iter history")
        .map(|entry| {
            let (k, v) = entry.expect("history row");
            (k.value(), v.value().to_owned())
        })
        .collect();
    drop(read_txn);
    let _ = ro_db.close();
    (tabs, history)
}

#[test]
fn persisted_tabs_and_history_redact_url_and_error_secrets_while_keeping_session_live() {
    let path = temp_db_path("redact-secrets");
    let _ = std::fs::remove_file(&path);

    let oauth_url =
        "https://app.example.org/oauth/callback?code=oauth_code_9f8e7d&page=2&lang=en#section-1";
    let magic_link_url = "https://app.example.org/login?token=magic_tok_abc123&next=/dashboard";
    let signed_url = "https://cdn.example.org/report.pdf?sig=signed_val_111&signature=sig_val_222&expires=1900000000";
    let fragment_bearer_url = "https://app.example.org/session#access_token=frag_access_555&bearer=frag_bearer_666&view=compact";
    let error_msg = "Navigation failed for https://app.example.org/cb?code=err_oauth_777&page=4 (Authorization: Bearer err_jwt_888)";

    let (t1, t2) = {
        let mut mgr = RedbTabManager::open(&path, "sess-redact").expect("open tab manager");
        let t1 = mgr.create_tab(oauth_url).expect("create oauth tab");
        mgr.navigate_tab(t1, magic_link_url)
            .expect("navigate magic link");
        mgr.navigate_tab(t1, signed_url)
            .expect("navigate signed url");
        mgr.set_tab_state(t1, TabState::Error(error_msg.to_owned()))
            .expect("set error state");

        let t2 = mgr
            .create_tab(fragment_bearer_url)
            .expect("create fragment bearer tab");

        // Active in-memory session preserves full URLs (matching InMemoryTabManager).
        assert_eq!(mgr.get_tab(t1).map(|t| t.url.as_str()), Some(signed_url));
        assert_eq!(
            mgr.get_tab(t2).map(|t| t.url.as_str()),
            Some(fragment_bearer_url)
        );
        assert_eq!(
            mgr.go_back(t1).expect("go back in active session"),
            Some(magic_link_url.to_owned())
        );
        assert_eq!(
            mgr.go_forward(t1).expect("go forward in active session"),
            Some(signed_url.to_owned())
        );

        (t1, t2)
    };

    // Raw persisted tables on disk must never contain plaintext secrets.
    let (raw_tabs, raw_history) = dump_raw_table_json(&path);
    let all_persisted: String = raw_tabs
        .iter()
        .chain(raw_history.iter())
        .map(|(_, json)| json.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    for (idx, fixture) in [
        "oauth_code_9f8e7d",
        "magic_tok_abc123",
        "signed_val_111",
        "sig_val_222",
        "frag_access_555",
        "frag_bearer_666",
        "err_oauth_777",
        "err_jwt_888",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !all_persisted.contains(fixture),
            "test fixture #{idx} leaked into persisted redb tables"
        );
    }
    assert!(all_persisted.contains("[REDACTED]"));
    assert!(!all_persisted.contains("[REDACTED]]"));

    // Non-sensitive query parameters and plain anchors remain intact on disk.
    assert!(all_persisted.contains("page=2&lang=en#section-1"));
    assert!(all_persisted.contains("next=/dashboard"));
    assert!(all_persisted.contains("expires=1900000000"));
    assert!(all_persisted.contains("view=compact"));

    // Reopened session restores redacted URLs, titles, history, and error state.
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen redacted store");
    let restored_t1 = reopened.get_tab(t1).expect("tab 1 restored");
    assert_eq!(
        restored_t1.url,
        "https://cdn.example.org/report.pdf?sig=[REDACTED]&signature=[REDACTED]&expires=1900000000"
    );
    assert_eq!(restored_t1.title, restored_t1.url);
    assert_eq!(
        restored_t1.state,
        TabState::Error(
            "Navigation failed for https://app.example.org/cb?code=[REDACTED]&page=4 (Authorization: [REDACTED]"
                .to_owned()
        )
    );

    let snap_t1 = reopened
        .tab_history_snapshot(t1)
        .expect("tab 1 history restored");
    assert_eq!(snap_t1.entries.len(), 3);
    assert_eq!(
        snap_t1.entries[0].url,
        "https://app.example.org/oauth/callback?code=[REDACTED]&page=2&lang=en#section-1"
    );
    assert_eq!(snap_t1.entries[0].title, snap_t1.entries[0].url);
    assert_eq!(
        snap_t1.entries[1].url,
        "https://app.example.org/login?token=[REDACTED]&next=/dashboard"
    );
    assert_eq!(snap_t1.entries[2].url, restored_t1.url);

    let restored_t2 = reopened.get_tab(t2).expect("tab 2 restored");
    assert_eq!(
        restored_t2.url,
        "https://app.example.org/session#access_token=[REDACTED]&bearer=[REDACTED]&view=compact"
    );

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn legacy_unredacted_tab_store_is_scrubbed_on_open_without_bumping_schema_version() {
    let path = temp_db_path("legacy-scrub");
    let _ = std::fs::remove_file(&path);

    // Seed a v1 tabs.redb directly with unredacted secrets in TABS_TABLE and HISTORY_TABLE.
    {
        let db = Database::create(&path).expect("create seeded db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta table");
            let version = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, version.as_str())
                .expect("insert schema version");
            let meta_json = r#"{"schema_version":1,"base_session_id":"legacy-secret-sess","session_generation":0,"session_id":"legacy-secret-sess","next_id":2,"active_tab_id":1,"max_history_per_tab":64}"#;
            meta.insert(META_STATE_KEY, meta_json).expect("insert meta");

            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs table");
            let legacy_tab = r#"{"id":1,"url":"https://alice:hunter2@example.org/callback?code=legacy_oauth_111&page=3","title":"Callback https://example.org/login?token=legacy_title_tok_222","state":{"error":"Failed with Bearer legacy_err_jwt_333"},"active":true}"#;
            tabs.insert(1_u64, legacy_tab).expect("insert legacy tab");

            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history table");
            let legacy_history = r#"{"schema_version":1,"entries":[{"url":"https://cdn.example.org/doc?sig=legacy_sig_444&dl=1#access_token=legacy_frag_555","title":"https://cdn.example.org/doc?sig=legacy_sig_444&dl=1#access_token=legacy_frag_555","visited_at_ms":1000}],"current_index":0}"#;
            history
                .insert(1_u64, legacy_history)
                .expect("insert legacy history");
        }
        write_txn.commit().expect("commit seeded db");
    }

    // Opening the legacy store must sanitize restored rows AND rewrite scrubbed rows to disk.
    let reopened = RedbTabManager::open(&path, "ignored").expect("open and scrub legacy store");
    assert_eq!(
        reopened.schema_version().expect("schema version"),
        TAB_STORE_SCHEMA_VERSION
    );
    let tab = reopened.get_tab(TabId(1)).expect("tab 1 restored");
    assert_eq!(
        tab.url,
        "https://[REDACTED]@example.org/callback?code=[REDACTED]&page=3"
    );
    assert_eq!(
        tab.title,
        "Callback https://example.org/login?token=[REDACTED]"
    );
    assert_eq!(
        tab.state,
        TabState::Error("Failed with Bearer [REDACTED]".to_owned())
    );

    let snap = reopened
        .tab_history_snapshot(TabId(1))
        .expect("history restored");
    assert_eq!(
        snap.entries[0].url,
        "https://cdn.example.org/doc?sig=[REDACTED]&dl=1#access_token=[REDACTED]"
    );
    assert_eq!(snap.entries[0].title, snap.entries[0].url);
    drop(reopened);

    // Inspect raw persisted tables directly after open to confirm disk was scrubbed.
    let (raw_tabs, raw_history) = dump_raw_table_json(&path);
    let all_persisted: String = raw_tabs
        .iter()
        .chain(raw_history.iter())
        .map(|(_, json)| json.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for (idx, fixture) in [
        "hunter2",
        "legacy_oauth_111",
        "legacy_title_tok_222",
        "legacy_err_jwt_333",
        "legacy_sig_444",
        "legacy_frag_555",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !all_persisted.contains(fixture),
            "legacy test fixture #{idx} remained on disk after open"
        );
    }
    assert!(all_persisted.contains("page=3"));
    assert!(all_persisted.contains("dl=1"));
    assert!(!all_persisted.contains("[REDACTED]]"));

    // Reopening a second time must be idempotent (no double-bracket corruption).
    let reopened_again = RedbTabManager::open(&path, "ignored").expect("reopen scrubbed store");
    let tab_again = reopened_again.get_tab(TabId(1)).expect("tab 1 restored");
    assert_eq!(
        tab_again.url,
        "https://[REDACTED]@example.org/callback?code=[REDACTED]&page=3"
    );
    assert_eq!(
        tab_again.state,
        TabState::Error("Failed with Bearer [REDACTED]".to_owned())
    );
    drop(reopened_again);

    let _ = std::fs::remove_file(&path);
}

#[cfg(unix)]
#[test]
fn redb_tab_store_creates_and_tightens_database_to_owner_only_0600_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let path = temp_db_path("unix-perm-0600");
    let _ = std::fs::remove_file(&path);

    let manager = RedbTabManager::open(&path, "perm-session").expect("open new tab store");
    let created_mode = std::fs::symlink_metadata(&path)
        .expect("stat created tabs.redb")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        created_mode, 0o600,
        "new tabs.redb must be created with mode 0600, got {created_mode:o}"
    );
    drop(manager);

    // Relax permissions to 0644 and verify reopening tightens them back to 0600.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
        .expect("relax permissions to 0644");
    let reopened = RedbTabManager::open(&path, "perm-session").expect("reopen tab store");
    let tightened_mode = std::fs::symlink_metadata(&path)
        .expect("stat reopened tabs.redb")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        tightened_mode, 0o600,
        "reopening tabs.redb must tighten mode to 0600, got {tightened_mode:o}"
    );
    drop(reopened);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn tab_store_enforces_max_persisted_tab_rows_on_open_migration_and_insert() {
    let over_cap = (MAX_PERSISTED_TAB_ROWS + 1) as u64;

    // 1. Over-cap TABS_TABLE fails closed on open.
    let tabs_cap_path = temp_db_path("tabs-row-cap");
    let _ = std::fs::remove_file(&tabs_cap_path);
    {
        let db = Database::create(&tabs_cap_path).expect("create db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let ver = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
            let meta_json = format!(
                r#"{{"schema_version":1,"base_session_id":"cap-sess","session_generation":0,"session_id":"cap-sess","next_id":{},"active_tab_id":1,"max_history_per_tab":64}}"#,
                over_cap + 1
            );
            meta.insert(META_STATE_KEY, meta_json.as_str())
                .expect("meta");
            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
            for id in 1..=over_cap {
                let row = format!(
                    r#"{{"id":{id},"url":"https://example.org/{id}","title":"T{id}","state":"ready","active":false}}"#
                );
                tabs.insert(id, row.as_str()).expect("insert tab");
            }
        }
        write_txn.commit().expect("commit");
    }
    let err = RedbTabManager::open(&tabs_cap_path, "ignored")
        .expect_err("open must fail closed above MAX_PERSISTED_TAB_ROWS tabs");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("maximum allowed rows"));
    let _ = std::fs::remove_file(&tabs_cap_path);

    // 2. Over-cap HISTORY_TABLE fails closed on open.
    let hist_cap_path = temp_db_path("hist-row-cap");
    let _ = std::fs::remove_file(&hist_cap_path);
    {
        let db = Database::create(&hist_cap_path).expect("create db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let ver = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
            let meta_json = format!(
                r#"{{"schema_version":1,"base_session_id":"cap-sess","session_generation":0,"session_id":"cap-sess","next_id":{},"active_tab_id":null,"max_history_per_tab":64}}"#,
                over_cap + 1
            );
            meta.insert(META_STATE_KEY, meta_json.as_str())
                .expect("meta");
            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
            for id in 1..=over_cap {
                let row = r#"{"schema_version":1,"entries":[],"current_index":0}"#;
                history.insert(id, row).expect("insert history");
            }
        }
        write_txn.commit().expect("commit");
    }
    let err = RedbTabManager::open(&hist_cap_path, "ignored")
        .expect_err("open must fail closed above MAX_PERSISTED_TAB_ROWS history rows");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("maximum allowed rows"));
    let _ = std::fs::remove_file(&hist_cap_path);

    // 3. Over-cap v0 migration fails closed.
    let v0_cap_path = temp_db_path("v0-row-cap");
    let v0_backup = crate::config_store::versioned_backup_path_for(&v0_cap_path, 0);
    let _ = std::fs::remove_file(&v0_cap_path);
    let _ = std::fs::remove_file(&v0_backup);
    {
        let db = Database::create(&v0_cap_path).expect("create v0 db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let meta_json = format!(
                r#"{{"base_session_id":"v0-cap","session_generation":0,"session_id":"v0-cap","next_id":{},"active_tab_id":null,"max_history_per_tab":64}}"#,
                over_cap + 1
            );
            meta.insert(META_STATE_KEY, meta_json.as_str())
                .expect("meta");
            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
            for id in 1..=over_cap {
                let row = r#"{"entries":[],"current_index":0}"#;
                history.insert(id, row).expect("insert v0 history");
            }
        }
        write_txn.commit().expect("commit v0");
    }
    let err = RedbTabManager::open(&v0_cap_path, "ignored")
        .expect_err("v0 migration must fail closed above MAX_PERSISTED_TAB_ROWS");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("maximum allowed rows"));
    let _ = std::fs::remove_file(&v0_cap_path);
    let _ = std::fs::remove_file(&v0_backup);

    // 4. At-cap store opens cleanly, rejects insert_tab, and allows insert after closing one tab.
    let at_cap_path = temp_db_path("at-cap-insert");
    let _ = std::fs::remove_file(&at_cap_path);
    let cap = MAX_PERSISTED_TAB_ROWS as u64;
    {
        let db = Database::create(&at_cap_path).expect("create at-cap db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let ver = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
            let meta_json = format!(
                r#"{{"schema_version":1,"base_session_id":"at-cap","session_generation":0,"session_id":"at-cap","next_id":{},"active_tab_id":1,"max_history_per_tab":64}}"#,
                cap + 1
            );
            meta.insert(META_STATE_KEY, meta_json.as_str())
                .expect("meta");
            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
            for id in 1..=cap {
                let tab_row = format!(
                    r#"{{"id":{id},"url":"https://example.org/{id}","title":"T{id}","state":"ready","active":{}}}"#,
                    id == 1
                );
                tabs.insert(id, tab_row.as_str()).expect("insert tab");
                let hist_row = r#"{"schema_version":1,"entries":[],"current_index":0}"#;
                history.insert(id, hist_row).expect("insert history");
            }
        }
        write_txn.commit().expect("commit at-cap");
    }

    let mut mgr = RedbTabManager::open(&at_cap_path, "ignored").expect("open at-cap store");
    assert_eq!(mgr.list_tabs().len(), MAX_PERSISTED_TAB_ROWS);
    let err = mgr
        .create_tab("https://example.org/overflow")
        .expect_err("create_tab must fail closed at MAX_PERSISTED_TAB_ROWS");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("maximum allowed limit"));

    mgr.close_tab(TabId(1)).expect("close one tab");
    let new_id = mgr
        .create_tab("https://example.org/replacement")
        .expect("create_tab succeeds below cap");
    assert_eq!(new_id, TabId(cap + 1));
    assert_eq!(mgr.list_tabs().len(), MAX_PERSISTED_TAB_ROWS);

    drop(mgr);
    let _ = std::fs::remove_file(&at_cap_path);
}

#[test]
fn incremental_delta_reopen_parity_across_all_single_tab_mutations() {
    let path = temp_db_path("delta-all-mutations");
    let _ = std::fs::remove_file(&path);

    let (t1, t2, t3, t4) = {
        let mut mgr = RedbTabManager::open(&path, "sess-delta")
            .expect("open")
            .with_max_history_per_tab(8)
            .expect("set history cap");

        let t1 = mgr
            .create_tab("https://example.org/one")
            .expect("create t1");
        let t2 = mgr
            .create_child_tab(t1, "https://example.org/child-two")
            .expect("create child t2");
        let t3 = mgr
            .create_child_tab(t2, "https://example.org/grandchild-three")
            .expect("create grandchild t3");
        let t4 = mgr
            .create_tab("https://example.org/four")
            .expect("create t4");

        // No-op activate_tab on already-active tab t4 must skip persist_delta entirely.
        let commits_before_noop = mgr.delta_write_txns.load(Ordering::Relaxed);
        assert!(
            commits_before_noop > 0,
            "prior tab mutations must have committed via persist_delta"
        );
        mgr.activate_tab(t4).expect("noop activate t4");
        assert_eq!(
            mgr.delta_write_txns.load(Ordering::Relaxed),
            commits_before_noop,
            "activating already-active tab must skip persist_delta write transaction"
        );

        // Switch active tab to t1, update URL, navigate, go_back, go_forward, expand, state.
        mgr.activate_tab(t1).expect("activate t1");
        assert_eq!(
            mgr.delta_write_txns.load(Ordering::Relaxed),
            commits_before_noop + 1,
            "switching active tab must commit a single persist_delta write transaction"
        );
        mgr.update_tab_url(t1, "https://example.org/one-updated")
            .expect("update_tab_url t1");
        mgr.navigate_tab(t1, "https://example.org/one-step2")
            .expect("navigate t1 step2");
        mgr.navigate_tab(t1, "https://example.org/one-step3")
            .expect("navigate t1 step3");
        assert_eq!(
            mgr.go_back(t1).expect("go_back t1"),
            Some("https://example.org/one-step2".to_owned())
        );
        assert_eq!(
            mgr.go_forward(t1).expect("go_forward t1"),
            Some("https://example.org/one-step3".to_owned())
        );
        assert_eq!(mgr.go_forward(t1).expect("go_forward at tip"), None);
        assert_eq!(
            mgr.go_back(t1).expect("go_back again"),
            Some("https://example.org/one-step2".to_owned())
        );
        mgr.set_tab_expanded(t1, false).expect("collapse t1");
        mgr.set_tab_state(t2, TabState::Suspended)
            .expect("suspend t2");
        mgr.set_tab_state(t4, TabState::Loading)
            .expect("set t4 loading");

        (t1, t2, t3, t4)
    };

    // Reopen and verify all mutations survived delta commits.
    let mut reopened = RedbTabManager::open(&path, "ignored").expect("reopen phase 1");
    assert_eq!(reopened.list_tabs().len(), 4);
    assert_eq!(reopened.active_tab().map(|t| t.id), Some(t1));
    assert!(reopened.get_tab(t1).expect("t1").active);
    assert!(!reopened.get_tab(t2).expect("t2").active);
    assert!(!reopened.get_tab(t3).expect("t3").active);
    assert!(!reopened.get_tab(t4).expect("t4").active);
    assert!(!reopened.get_tab(t1).expect("t1").expanded);
    assert_eq!(
        reopened.get_tab(t1).expect("t1").url,
        "https://example.org/one-step2"
    );
    assert_eq!(reopened.get_tab(t2).expect("t2").state, TabState::Suspended);
    assert_eq!(reopened.get_tab(t4).expect("t4").state, TabState::Loading);

    let snap = reopened.tab_history_snapshot(t1).expect("t1 history");
    assert_eq!(snap.entries.len(), 3);
    assert_eq!(snap.entries[0].url, "https://example.org/one-updated");
    assert_eq!(snap.entries[1].url, "https://example.org/one-step2");
    assert_eq!(snap.entries[2].url, "https://example.org/one-step3");
    assert_eq!(snap.current_index, 1);

    // Close active root t1: child t2 is BOTH reparented (parent_id: None) AND selected as
    // the newly active fallback tab (deduplicated single upsert in close_tab).
    reopened.close_tab(t1).expect("close active root t1");
    // Also close non-active t4 (meta should remain active_tab_id = t2).
    reopened.close_tab(t4).expect("close non-active t4");
    drop(reopened);

    let reopened2 = RedbTabManager::open(&path, "ignored").expect("reopen phase 2");
    assert_eq!(reopened2.list_tabs().len(), 2);
    assert!(reopened2.get_tab(t1).is_none());
    assert!(reopened2.get_tab(t4).is_none());
    assert_eq!(reopened2.active_tab().map(|t| t.id), Some(t2));
    let t2_after = reopened2.get_tab(t2).expect("t2 present");
    assert_eq!(t2_after.parent_id, None);
    assert!(t2_after.active);
    assert_eq!(t2_after.state, TabState::Suspended);
    let t3_after = reopened2.get_tab(t3).expect("t3 present");
    assert_eq!(t3_after.parent_id, Some(t2));
    assert!(!t3_after.active);
    drop(reopened2);

    // Confirm deleted tabs were removed from both raw TABS_TABLE and HISTORY_TABLE.
    let (raw_tabs, raw_history) = dump_raw_table_json(&path);
    let tab_keys: Vec<u64> = raw_tabs.iter().map(|(k, _)| *k).collect();
    let hist_keys: Vec<u64> = raw_history.iter().map(|(k, _)| *k).collect();
    assert_eq!(tab_keys, vec![t2.0, t3.0]);
    assert_eq!(hist_keys, vec![t2.0, t3.0]);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn activate_tab_self_heals_inconsistent_restored_active_flags() {
    let path = temp_db_path("self-heal-active");
    let _ = std::fs::remove_file(&path);

    // Seed a v1 database where both tab 1 and tab 2 are marked active=true.
    {
        let db = Database::create(&path).expect("create db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let ver = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
            meta.insert(
                META_STATE_KEY,
                r#"{"schema_version":1,"base_session_id":"heal","session_generation":0,"session_id":"heal","next_id":3,"active_tab_id":1,"max_history_per_tab":64}"#,
            )
            .expect("meta");
            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
            tabs.insert(
                1_u64,
                r#"{"id":1,"url":"https://example.org/1","title":"1","state":"ready","active":true}"#,
            )
            .expect("tab 1");
            tabs.insert(
                2_u64,
                r#"{"id":2,"url":"https://example.org/2","title":"2","state":"ready","active":true}"#,
            )
            .expect("tab 2");
        }
        write_txn.commit().expect("commit");
    }

    let mut mgr = RedbTabManager::open(&path, "ignored").expect("open inconsistent store");
    // Activating tab 1 must detect tab 2 is also active and self-heal instead of no-oping.
    mgr.activate_tab(TabId(1))
        .expect("activate tab 1 should self-heal");
    assert!(mgr.get_tab(TabId(1)).expect("t1").active);
    assert!(!mgr.get_tab(TabId(2)).expect("t2").active);
    drop(mgr);

    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen healed store");
    assert!(reopened.get_tab(TabId(1)).expect("t1").active);
    assert!(!reopened.get_tab(TabId(2)).expect("t2").active);
    drop(reopened);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_commit_enforces_max_json_bytes_and_preserves_consistency_on_failure() {
    let path = temp_db_path("delta-json-cap");
    let _ = std::fs::remove_file(&path);

    let t1 = {
        let mut mgr = RedbTabManager::open(&path, "sess-json-cap").expect("open");
        let t1 = mgr.create_tab("https://example.org/safe").expect("create");
        let oversized_err = "e".repeat(MAX_PERSISTED_JSON_BYTES + 64);

        let err = mgr
            .set_tab_state(t1, TabState::Error(oversized_err))
            .expect_err("oversized tab state must fail closed");
        assert!(matches!(err, CoreError::ConfigError(_)));
        assert!(err.to_string().contains("maximum allowed size"));

        // In-memory state must remain untouched after failed delta commit.
        assert_eq!(mgr.get_tab(t1).expect("t1").state, TabState::Ready);

        // Direct persist_delta with oversized metadata and history must also fail closed.
        let mut huge_meta = mgr.current_meta();
        huge_meta.base_session_id = "m".repeat(MAX_PERSISTED_JSON_BYTES + 64);
        let meta_err = mgr
            .persist_delta(&TabStoreDelta {
                meta: Some(huge_meta),
                ..TabStoreDelta::default()
            })
            .expect_err("oversized meta delta must fail closed");
        assert!(matches!(meta_err, CoreError::ConfigError(_)));

        let huge_stack = PersistedHistoryStack::new(
            "https://example.org/safe".to_owned(),
            "t".repeat(MAX_PERSISTED_JSON_BYTES + 64),
        );
        let hist_err = mgr
            .persist_delta(&TabStoreDelta {
                upsert_history: vec![(t1, huge_stack)],
                ..TabStoreDelta::default()
            })
            .expect_err("oversized history delta must fail closed");
        assert!(matches!(hist_err, CoreError::ConfigError(_)));

        t1
    };

    // Reopened on-disk state must also remain completely unchanged.
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
    assert_eq!(
        reopened.session_id(),
        &SessionId("sess-json-cap".to_owned())
    );
    let tab = reopened.get_tab(t1).expect("t1 intact");
    assert_eq!(tab.state, TabState::Ready);
    assert_eq!(tab.url, "https://example.org/safe");
    drop(reopened);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_commit_enforces_max_persisted_tab_rows_and_aborts_transaction() {
    let path = temp_db_path("delta-row-cap");
    let _ = std::fs::remove_file(&path);
    let cap = MAX_PERSISTED_TAB_ROWS as u64;

    {
        let db = Database::create(&path).expect("create at-cap db");
        let write_txn = db.begin_write().expect("begin write");
        {
            let mut meta = write_txn.open_table(META_TABLE).expect("meta");
            let ver = TAB_STORE_SCHEMA_VERSION.to_string();
            meta.insert(SCHEMA_VERSION_KEY, ver.as_str()).expect("ver");
            let meta_json = format!(
                r#"{{"schema_version":1,"base_session_id":"delta-cap","session_generation":0,"session_id":"delta-cap","next_id":{},"active_tab_id":1,"max_history_per_tab":64}}"#,
                cap + 1
            );
            meta.insert(META_STATE_KEY, meta_json.as_str())
                .expect("meta");
            let mut tabs = write_txn.open_table(TABS_TABLE).expect("tabs");
            let mut history = write_txn.open_table(HISTORY_TABLE).expect("history");
            for id in 1..=cap {
                let tab_row = format!(
                    r#"{{"id":{id},"url":"https://example.org/{id}","title":"T{id}","state":"ready","active":{}}}"#,
                    id == 1
                );
                tabs.insert(id, tab_row.as_str()).expect("insert tab");
                let hist_row = r#"{"schema_version":1,"entries":[],"current_index":0}"#;
                history.insert(id, hist_row).expect("insert history");
            }
        }
        write_txn.commit().expect("commit at-cap");
    }

    let mgr = RedbTabManager::open(&path, "ignored").expect("open at-cap");
    let overflow_id = TabId(cap + 1);
    let mut bumped_meta = mgr.current_meta();
    bumped_meta.next_id = cap + 2;
    bumped_meta.active_tab_id = Some(overflow_id);

    let overflow_tab = TabSummary {
        id: overflow_id,
        url: "https://example.org/overflow".to_owned(),
        title: "Overflow".to_owned(),
        state: TabState::Ready,
        active: true,
        parent_id: None,
        expanded: true,
        storage_partition: StoragePartitionId("delta-cap:overflow".to_owned()),
    };

    // Attempting to commit an over-cap tab row alongside a meta change must fail closed
    // and roll back the entire write transaction (including META_TABLE).
    let tab_err = mgr
        .persist_delta(&TabStoreDelta {
            meta: Some(bumped_meta.clone()),
            upsert_tabs: vec![overflow_tab],
            ..TabStoreDelta::default()
        })
        .expect_err("over-cap tab delta must fail closed");
    assert!(matches!(tab_err, CoreError::ConfigError(_)));
    assert!(tab_err.to_string().contains("maximum allowed rows"));

    // Same for an over-cap history row.
    let hist_err = mgr
        .persist_delta(&TabStoreDelta {
            meta: Some(bumped_meta),
            upsert_history: vec![(
                overflow_id,
                PersistedHistoryStack::new(
                    "https://example.org/overflow".to_owned(),
                    "Overflow".to_owned(),
                ),
            )],
            ..TabStoreDelta::default()
        })
        .expect_err("over-cap history delta must fail closed");
    assert!(matches!(hist_err, CoreError::ConfigError(_)));
    assert!(hist_err.to_string().contains("maximum allowed rows"));
    drop(mgr);

    // Reopen and confirm atomic rollback left disk untouched at exact cap.
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen after rollback");
    assert_eq!(reopened.list_tabs().len(), MAX_PERSISTED_TAB_ROWS);
    assert_eq!(reopened.active_tab().map(|t| t.id), Some(TabId(1)));
    assert!(reopened.get_tab(overflow_id).is_none());
    drop(reopened);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_commit_preserves_untouched_rows_across_10_vs_100_populated_tabs() {
    for tab_count in [10_usize, 100_usize] {
        let path = temp_db_path(&format!("delta-scale-{tab_count}"));
        let _ = std::fs::remove_file(&path);

        let (first_id, last_id) = {
            let mut mgr = RedbTabManager::open(&path, format!("sess-scale-{tab_count}"))
                .expect("open")
                .with_max_history_per_tab(32)
                .expect("set history cap");

            let mut ids = Vec::with_capacity(tab_count);
            for idx in 0..tab_count {
                let id = mgr
                    .create_tab(format!("https://example.org/tab-{idx}/0"))
                    .expect("create tab");
                for step in 1..8 {
                    mgr.navigate_tab(id, format!("https://example.org/tab-{idx}/{step}"))
                        .expect("navigate");
                }
                ids.push(id);
            }

            let first_id = ids[0];
            let last_id = ids[tab_count - 1];

            // Perform single-tab delta mutations on first_id while all other tabs stay untouched.
            mgr.activate_tab(first_id).expect("activate first");
            mgr.set_tab_state(first_id, TabState::WaitingForHuman)
                .expect("set state");
            mgr.navigate_tab(first_id, "https://example.org/tab-0/final")
                .expect("navigate first");
            assert_eq!(
                mgr.go_back(first_id).expect("go back first"),
                Some("https://example.org/tab-0/7".to_owned())
            );
            assert_eq!(
                mgr.go_forward(first_id).expect("go forward first"),
                Some("https://example.org/tab-0/final".to_owned())
            );

            (first_id, last_id)
        };

        let reopened = RedbTabManager::open(&path, "ignored").expect("reopen scale store");
        assert_eq!(reopened.list_tabs().len(), tab_count);
        assert_eq!(reopened.active_tab().map(|t| t.id), Some(first_id));
        let first = reopened.get_tab(first_id).expect("first tab");
        assert_eq!(first.state, TabState::WaitingForHuman);
        assert_eq!(first.url, "https://example.org/tab-0/final");
        let first_hist = reopened.tab_history_snapshot(first_id).expect("first hist");
        assert_eq!(first_hist.entries.len(), 9);

        let last = reopened.get_tab(last_id).expect("last tab intact");
        assert!(!last.active);
        assert_eq!(
            last.url,
            format!("https://example.org/tab-{}/7", tab_count - 1)
        );
        let last_hist = reopened.tab_history_snapshot(last_id).expect("last hist");
        assert_eq!(last_hist.entries.len(), 8);
        drop(reopened);

        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn try_clear_session_data_returns_err_and_leaves_state_intact_on_write_failure() {
    let path = temp_db_path("fallible-clear-err");
    let _ = std::fs::remove_file(&path);

    let (t1, original_session) = {
        let mut mgr = RedbTabManager::open(&path, "sess-err").expect("open");
        let id = mgr.create_tab("https://example.org/a").expect("create");
        mgr.navigate_tab(id, "https://example.org/b").expect("nav");
        let original_session = mgr.session_id().clone();

        mgr.fail_writes_for_test
            .store(true, std::sync::atomic::Ordering::Relaxed);

        let err = mgr
            .try_clear_session_data(ClearBrowsingDataScope::all())
            .expect_err("write failure must propagate Err from try_clear_session_data");
        assert!(matches!(err, CoreError::ConfigError(_)));

        // In-memory tabs, history, and SessionId must remain completely unchanged.
        assert_eq!(mgr.session_id(), &original_session);
        assert_eq!(mgr.list_tabs().len(), 1);
        assert_eq!(
            mgr.get_tab(id).expect("tab still present").url,
            "https://example.org/b"
        );
        assert!(mgr.can_go_back(id));

        // Backward-compatible wrapper must return an honest zeroed receipt on failure.
        let wrapper_receipt = mgr.clear_session_data(ClearBrowsingDataScope::all());
        assert_eq!(
            wrapper_receipt,
            ErasureReceipt::zeroed(ClearBrowsingDataScope::all())
        );
        assert_eq!(mgr.session_id(), &original_session);
        assert_eq!(mgr.list_tabs().len(), 1);

        (id, original_session)
    };

    // Reopen from disk and confirm persisted tabs and history were untouched.
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
    assert_eq!(reopened.session_id(), &original_session);
    assert_eq!(reopened.list_tabs().len(), 1);
    assert_eq!(
        reopened.get_tab(t1).expect("tab persisted").url,
        "https://example.org/b"
    );
    assert!(reopened.can_go_back(t1));

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn try_rotate_session_returns_err_and_preserves_session_on_write_failure() {
    let path = temp_db_path("fallible-rotate-err");
    let _ = std::fs::remove_file(&path);

    let mut mgr = RedbTabManager::open(&path, "sess-rot").expect("open");
    let original = mgr.session_id().clone();
    mgr.fail_writes_for_test
        .store(true, std::sync::atomic::Ordering::Relaxed);

    let err = mgr
        .try_rotate_session()
        .expect_err("write failure must propagate Err from try_rotate_session");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert_eq!(mgr.session_id(), &original);

    // Backward-compatible wrapper returns unchanged SessionId on write failure.
    assert_eq!(mgr.rotate_session(), original);

    drop(mgr);
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
    assert_eq!(reopened.session_id(), &original);

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn history_only_clear_truly_removes_history_table_rows_without_reinsertion() {
    let path = temp_db_path("history-only-remove");
    let _ = std::fs::remove_file(&path);

    let t1 = {
        let mut mgr = RedbTabManager::open(&path, "sess-hist").expect("open");
        let id = mgr
            .create_tab("https://example.org/first")
            .expect("create tab");
        mgr.navigate_tab(id, "https://example.org/second")
            .expect("navigate tab");
        assert!(mgr.can_go_back(id));

        let scope = ClearBrowsingDataScope {
            history: true,
            ..ClearBrowsingDataScope::default()
        };
        let receipt = mgr
            .try_clear_session_data(scope)
            .expect("history-only clear should succeed");
        assert_eq!(receipt.tabs_closed, 0);
        assert_eq!(receipt.partitions_reset, 0);
        assert!(!receipt.session_rotated);
        assert!(!mgr.can_go_back(id));
        assert!(!mgr.can_go_forward(id));

        // Open tab remains intact and snapshot synthesizes current URL without HISTORY_TABLE rows.
        let snap = mgr.tab_history_snapshot(id).expect("snapshot available");
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].url, "https://example.org/second");
        assert!(!snap.can_go_back);
        id
    };

    // Inspect raw HISTORY_TABLE directly on disk: must have 0 rows (no re-insertion).
    {
        let ro = redb::ReadOnlyDatabase::open(&path).expect("open read-only");
        let read_txn = ro.begin_read().expect("begin read");
        let history_table = read_txn
            .open_table(HISTORY_TABLE)
            .expect("history table exists");
        assert_eq!(
            history_table.len().expect("count history rows"),
            0,
            "history-only clear must truly remove HISTORY_TABLE rows without re-inserting them"
        );
    }

    // Reopen and verify tab still exists while back/forward history remains empty.
    let reopened = RedbTabManager::open(&path, "ignored").expect("reopen");
    assert_eq!(
        reopened.get_tab(t1).expect("tab kept").url,
        "https://example.org/second"
    );
    assert!(!reopened.can_go_back(t1));
    let snap = reopened
        .tab_history_snapshot(t1)
        .expect("synthesized snapshot on reopen");
    assert_eq!(snap.entries.len(), 1);
    assert_eq!(snap.entries[0].url, "https://example.org/second");

    drop(reopened);
    let _ = std::fs::remove_file(&path);
}
