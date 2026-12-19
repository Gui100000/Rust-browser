use super::*;
use crate::browsing::DownloadState;
use crate::persistence::open_or_create_redb_database;
use crate::tab::TabId;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static PROFILE_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_profile_path(label: &str) -> PathBuf {
    let seq = PROFILE_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-profile-store-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile dir");
    dir.join("profile.redb")
}

#[test]
fn profile_store_persists_bookmarks_history_and_downloads_across_reopen() {
    let path = temp_profile_path("roundtrip");
    let store = RedbProfileStore::open(&path).expect("open fresh profile.redb");
    assert_eq!(
        store.schema_version().expect("schema_version"),
        PROFILE_STORE_SCHEMA_VERSION
    );

    let bm = store
        .upsert_bookmark(
            "https://www.rust-lang.org/learn?access_token=abc123&page=1",
            "Rust Learn",
            "Dev",
        )
        .expect("upsert bookmark");
    assert!(bm.url.contains("access_token=[REDACTED]"));
    assert!(bm.url.contains("page=1"));

    let hist = store
        .record_history_visit(
            "https://docs.rs/redb?api_key=xyz999&q=table",
            "redb docs",
            Some(TabId(2)),
        )
        .expect("record history");
    assert!(hist.url.contains("api_key=[REDACTED]"));
    assert!(hist.url.contains("q=table"));

    let mut dl = store
        .register_download(
            "https://example.org/files/report.pdf?token=val42",
            "report_\u{202E}fdp.pdf",
            Some("application/pdf".to_owned()),
        )
        .expect("register download");
    assert!(dl.url.contains("token=[REDACTED]"));
    assert_eq!(dl.filename, "report_fdp.pdf");
    dl.state = DownloadState::Completed { total_bytes: 4096 };
    store.put_download_item(&dl).expect("update download");

    drop(store);

    let reopened = RedbProfileStore::open(&path).expect("reopen profile.redb");
    let snap = reopened.load_snapshot().expect("load snapshot");
    assert_eq!(snap.bookmarks.len(), 1);
    assert_eq!(snap.bookmarks[0].title, "Rust Learn");
    assert_eq!(snap.bookmarks[0].folder, "Dev");
    assert_eq!(snap.history.len(), 1);
    assert_eq!(snap.history[0].tab_id, Some(TabId(2)));
    assert_eq!(snap.downloads.len(), 1);
    assert_eq!(
        snap.downloads[0].state,
        DownloadState::Completed { total_bytes: 4096 }
    );
    assert_eq!(snap.next_bookmark_id, 2);
    assert_eq!(snap.next_history_id, 2);
    assert_eq!(snap.next_download_id, 2);

    let _ = fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn profile_store_enforces_navigation_policy_and_download_filename_sanitization() {
    let path = temp_profile_path("policy");
    let store = RedbProfileStore::open(&path).expect("open profile.redb");

    assert!(matches!(
        store.upsert_bookmark("http://127.0.0.1/admin", "Local", ""),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert!(matches!(
        store.record_history_visit("javascript:alert(1)", "XSS", None),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert!(matches!(
        store.register_download("https://example.org/f.bin", "../etc/passwd", None),
        Err(CoreError::ConfigError(_))
    ));

    let _ = fs::remove_dir_all(path.parent().expect("parent"));
}

#[test]
fn profile_store_migrates_legacy_v0_with_versioned_backup_and_rejects_future_schema() {
    let path = temp_profile_path("migrate-v0");
    let v0_backup = crate::config_store::versioned_backup_path_for(&path, 0);

    {
        let db = open_or_create_redb_database(&path, "seed v0 profile").expect("create v0 db");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(PROFILE_META_TABLE).expect("meta");
            meta.insert(NEXT_BOOKMARK_ID_KEY, 2_u64).expect("bm seq");
            let mut bms = txn.open_table(BOOKMARKS_TABLE).expect("bms");
            let bm_json = r#"{"id":1,"url":"https://example.org","title":"Example","folder":"","created_at_ms":1000,"updated_at_ms":1000}"#;
            bms.insert(1_u64, bm_json).expect("insert bm");
        }
        txn.commit().expect("commit v0");
    }

    let (migrated, bak) =
        RedbProfileStore::open_with_migration_backup(&path).expect("migrate v0 profile");
    assert_eq!(bak, Some(v0_backup.clone()));
    assert!(v0_backup.exists());
    assert_eq!(
        migrated.schema_version().expect("schema_version"),
        PROFILE_STORE_SCHEMA_VERSION
    );
    assert_eq!(migrated.list_bookmarks().expect("list").len(), 1);
    drop(migrated);

    // Future schema version fails closed without touching disk.
    let future_path = temp_profile_path("future-v99");
    {
        let db =
            open_or_create_redb_database(&future_path, "seed future profile").expect("create db");
        let txn = db.begin_write().expect("begin write");
        {
            let mut meta = txn.open_table(PROFILE_META_TABLE).expect("meta");
            meta.insert(SCHEMA_VERSION_KEY, 99_u64).expect("future ver");
        }
        txn.commit().expect("commit future");
    }
    let err =
        RedbProfileStore::open(&future_path).expect_err("future schema_version must fail closed");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert!(err.to_string().contains("99"));

    let _ = fs::remove_dir_all(path.parent().expect("parent"));
    let _ = fs::remove_dir_all(future_path.parent().expect("parent"));
}

#[test]
fn profile_store_concurrent_mutations_prevent_lost_updates_and_duplicate_bookmarks() {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Barrier};
    use std::thread;

    const THREADS: usize = 6;
    const OPS_PER_THREAD: usize = 8;

    let path = temp_profile_path("concurrent");
    let store = Arc::new(RedbProfileStore::open(&path).expect("open concurrent profile.redb"));
    let barrier = Arc::new(Barrier::new(THREADS));

    let mut handles = Vec::with_capacity(THREADS);
    for tid in 0..THREADS {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for op in 0..OPS_PER_THREAD {
                // Concurrent upserts of the same URL must deduplicate into one bookmark row.
                let shared = store
                    .upsert_bookmark(
                        "https://www.rust-lang.org/shared",
                        format!("Shared {tid}-{op}"),
                        "Shared",
                    )
                    .expect("shared upsert_bookmark");
                assert_eq!(shared.url, "https://www.rust-lang.org/shared");

                // Concurrent unique bookmarks, history visits, and downloads must never lose updates.
                store
                    .upsert_bookmark(
                        format!("https://example.org/bm/{tid}/{op}"),
                        format!("Bookmark {tid}-{op}"),
                        "Unique",
                    )
                    .expect("unique upsert_bookmark");
                store
                    .record_history_visit(
                        format!("https://example.org/history/{tid}/{op}"),
                        format!("Visit {tid}-{op}"),
                        Some(TabId((tid + 1) as u64)),
                    )
                    .expect("record_history_visit");
                store
                    .register_download(
                        format!("https://example.org/dl/{tid}/{op}.bin"),
                        format!("file-{tid}-{op}.bin"),
                        Some("application/octet-stream".to_owned()),
                    )
                    .expect("register_download");
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread should not panic");
    }

    let snap = store.load_snapshot().expect("load concurrent snapshot");
    let expected_unique = THREADS * OPS_PER_THREAD;

    let shared_count = snap
        .bookmarks
        .iter()
        .filter(|b| b.url == "https://www.rust-lang.org/shared")
        .count();
    assert_eq!(
        shared_count, 1,
        "concurrent upserts of the same URL must produce exactly one bookmark"
    );
    assert_eq!(snap.bookmarks.len(), expected_unique + 1);
    let bookmark_ids: BTreeSet<u64> = snap.bookmarks.iter().map(|b| b.id.0).collect();
    assert_eq!(bookmark_ids.len(), expected_unique + 1);
    assert_eq!(snap.next_bookmark_id, (expected_unique + 2) as u64);

    assert_eq!(snap.history.len(), expected_unique);
    let history_ids: BTreeSet<u64> = snap.history.iter().map(|h| h.id.0).collect();
    assert_eq!(history_ids.len(), expected_unique);
    assert_eq!(snap.next_history_id, (expected_unique + 1) as u64);

    assert_eq!(snap.downloads.len(), expected_unique);
    let download_ids: BTreeSet<u64> = snap.downloads.iter().map(|d| d.id.0).collect();
    assert_eq!(download_ids.len(), expected_unique);
    assert_eq!(snap.next_download_id, (expected_unique + 1) as u64);

    drop(store);
    let _ = fs::remove_dir_all(path.parent().expect("parent"));
}
