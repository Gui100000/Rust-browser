//! Integration tests for unified `BrowserApp::open_with_profile` persistence across restarts.

#![cfg(feature = "persistence")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use browser_app::{AppHostTarget, BrowserApp, ProfileBootstrapOptions};
use browser_core::{DownloadState, ViewportSize};

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_profile_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-app-profile-persist-{tag}-{}-{n}",
        std::process::id()
    ))
}

#[test]
fn open_with_profile_persists_bookmarks_history_downloads_and_clears_across_restart() {
    let dir = temp_profile_dir("roundtrip");
    let _ = fs::remove_dir_all(&dir);

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: true,
        require_persistence: true,
        offline: true,
        session_id: "profile-roundtrip".to_owned(),
        ensure_initial_tab: true,
        ..ProfileBootstrapOptions::default()
    };

    let (mut app, report) =
        BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
            .expect("first open_with_profile should succeed");
    assert!(report.persistence_attached);
    assert_eq!(report.config_path, dir.join("config.toml"));
    assert!(dir.join("tabs.redb").exists());
    assert!(dir.join("audit.redb").exists());
    assert!(dir.join("profile.redb").exists());

    // Add bookmark, navigate (records history), and register + complete download.
    let bm = app
        .add_bookmark(
            "https://example.org/guide?api_key=redacted-value",
            "Guide",
            "docs",
        )
        .expect("add_bookmark should succeed");
    let _ = app
        .navigate_active_tab("https://example.org/guide?api_key=redacted-value")
        .expect("navigate_active_tab should succeed in offline mode");
    let dl = app
        .register_download("https://example.org/file.txt", "file.txt", None)
        .expect("register_download should succeed");
    app.complete_download(dl.id, 2048)
        .expect("complete_download should succeed");

    // Close app (releases redb file locks).
    drop(app);

    // Reopen against the same profile directory and verify hydration.
    let (mut app2, report2) =
        BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
            .expect("second open_with_profile should succeed");
    assert!(report2.persistence_attached);

    let bookmarks = app2.bookmark_store().list();
    assert_eq!(bookmarks.len(), 1);
    assert_eq!(bookmarks[0].id, bm.id);
    assert_eq!(bookmarks[0].title, "Guide");
    assert!(!bookmarks[0].url.contains("redacted-value"));

    let history = app2.browsing_history_store().list();
    assert!(!history.is_empty());
    assert!(
        history
            .iter()
            .any(|entry| entry.url.starts_with("https://example.org/guide"))
    );
    assert!(
        history
            .iter()
            .all(|entry| !entry.url.contains("redacted-value"))
    );

    let downloads = app2.download_registry().list();
    assert_eq!(downloads.len(), 1);
    assert_eq!(downloads[0].id, dl.id);
    assert_eq!(
        downloads[0].state,
        DownloadState::Completed { total_bytes: 2048 }
    );

    // Next IDs must continue monotonically without collisions.
    let bm2 = app2
        .add_bookmark("https://rust-lang.org/", "Rust", "default")
        .expect("second bookmark should succeed");
    assert!(bm2.id > bm.id);

    // Remove first bookmark and clear history, then restart again.
    assert!(app2.remove_bookmark(bm.id).is_some());
    app2.clear_browsing_history();
    drop(app2);

    let (app3, _) = BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
        .expect("third open_with_profile should succeed");
    assert_eq!(app3.bookmark_store().list().len(), 1);
    assert_eq!(app3.bookmark_store().list()[0].id, bm2.id);
    assert!(app3.browsing_history_store().list().is_empty());
    assert_eq!(app3.download_registry().list().len(), 1);

    drop(app3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_profile_non_strict_falls_back_to_memory_under_lock_contention() {
    let dir = temp_profile_dir("lock-fallback");
    let _ = fs::remove_dir_all(&dir);

    let viewport = ViewportSize::new(1080, 2400, 3.0);
    let opts_first = ProfileBootstrapOptions {
        strict_lock: false,
        require_persistence: true,
        session_id: "ffi-first".to_owned(),
        ensure_initial_tab: false,
        ..ProfileBootstrapOptions::default()
    };

    let (app1, report1) =
        BrowserApp::open_with_profile(AppHostTarget::Android, &dir, viewport, &opts_first)
            .expect("first open should attach redb stores");
    assert!(report1.persistence_attached);

    // Second open against the same directory while app1 holds redb locks should not fail
    // when strict_lock is false, and should emit a warning while falling back to RAM stores.
    let (app2, report2) =
        BrowserApp::open_with_profile(AppHostTarget::Android, &dir, viewport, &opts_first)
            .expect("second non-strict open should fall back to RAM");
    assert!(!report2.persistence_attached);
    assert!(!report2.warnings.is_empty());

    drop(app2);
    drop(app1);
    let _ = fs::remove_dir_all(&dir);
}

fn boundary_session_id_near_meta_cap() -> String {
    // PersistedSessionMeta JSON serializes both `base_session_id` and `session_id`. Choosing
    // each string so the initial metadata fits within `MAX_PERSISTED_JSON_BYTES` (1 MiB) with
    // <= 1 byte of headroom causes any `-r1` rotation suffix (+3 bytes) to deterministically
    // fail persistence with CoreError::ConfigError without test-only hooks.
    let overhead = r#"{"schema_version":1,"base_session_id":"","session_generation":0,"session_id":"","next_id":1,"active_tab_id":null,"max_history_per_tab":128}"#.len();
    let per_id_len = (browser_core::MAX_PERSISTED_JSON_BYTES - overhead) / 2;
    "s".repeat(per_id_len)
}

#[test]
fn try_clear_browsing_data_and_wrapper_record_audit_error_on_persistence_failure() {
    use browser_core::{
        AuditEventKind, AuditOutcome, ClearBrowsingDataScope, CoreError, ErasureReceipt,
        RedbTabManager, TabManager as _,
    };

    let dir = temp_profile_dir("erasure-audit-error");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let tabs_path = dir.join("tabs.redb");

    let boundary_session = boundary_session_id_near_meta_cap();
    let mut mgr = RedbTabManager::open(&tabs_path, &boundary_session)
        .expect("open boundary-sized RedbTabManager");
    let mut last_tab = None;
    for idx in 0..10 {
        last_tab = Some(
            mgr.create_tab(format!("https://example.org/private-{idx}"))
                .expect("create tab within meta cap"),
        );
    }
    let t_active = last_tab.expect("at least one tab created");
    mgr.navigate_tab(t_active, "https://example.org/page2")
        .expect("navigate tab");

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        browser_core::BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    )
    .with_opened_redb_tab_manager(mgr);

    let before_session = app.tabs().session_id().clone();
    let before_tabs = app.tabs().list_tabs();
    assert_eq!(before_tabs.len(), 10);

    // 1. Fallible API returns Err, keeps tabs/orchestrator synchronized, and logs AuditOutcome::Error.
    let err = app
        .try_clear_browsing_data(ClearBrowsingDataScope::all())
        .expect_err("persistence failure must return Err from try_clear_browsing_data");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert_eq!(app.tabs().session_id(), &before_session);
    assert_eq!(app.tabs().list_tabs().len(), 10);
    assert_eq!(app.orchestrator().tab_targets_snapshot().len(), 10);

    let records = app.audit_sink().snapshot();
    let last = records.last().expect("audit record recorded");
    assert_eq!(last.event, AuditEventKind::DataErased);
    assert!(
        matches!(last.outcome, AuditOutcome::Error { .. }),
        "expected AuditOutcome::Error, got {:?}",
        last.outcome
    );
    assert!(
        !records
            .iter()
            .any(|r| r.event == AuditEventKind::DataErased && r.outcome == AuditOutcome::Allowed),
        "must never record AuditOutcome::Allowed when erasure persistence fails"
    );

    // 2. Backward-compatible clear_browsing_data wrapper returns zeroed receipt and logs AuditOutcome::Error.
    let receipt = app.clear_browsing_data(ClearBrowsingDataScope::all());
    assert_eq!(
        receipt,
        ErasureReceipt::zeroed(ClearBrowsingDataScope::all())
    );
    assert_eq!(app.tabs().list_tabs().len(), 10);
    let last_after_wrapper = app
        .audit_sink()
        .snapshot()
        .pop()
        .expect("wrapper audit record");
    assert_eq!(last_after_wrapper.event, AuditEventKind::DataErased);
    assert!(matches!(
        last_after_wrapper.outcome,
        AuditOutcome::Error { .. }
    ));

    // 3. Fallible try_rotate_session returns Err, preserves SessionId, and logs AuditOutcome::Error.
    let rot_err = app
        .try_rotate_session()
        .expect_err("persistence failure must return Err from try_rotate_session");
    assert!(matches!(rot_err, CoreError::ConfigError(_)));
    assert_eq!(app.tabs().session_id(), &before_session);
    let last_after_rotate = app
        .audit_sink()
        .snapshot()
        .pop()
        .expect("rotate audit record");
    assert_eq!(last_after_rotate.event, AuditEventKind::DataErased);
    assert!(matches!(
        last_after_rotate.outcome,
        AuditOutcome::Error { .. }
    ));

    drop(app);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_profile_partial_lock_contention_avoids_split_brain_persistence() {
    let dir = temp_profile_dir("partial-lock-split-brain");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    // Lock ONLY tabs.redb while audit.redb and profile.redb remain unlocked.
    let tabs_lock = browser_core::RedbTabManager::open(dir.join("tabs.redb"), "lock-holder")
        .expect("open tabs.redb lock holder");

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: false,
        require_persistence: false,
        offline: true,
        session_id: "second-instance".to_owned(),
        ensure_initial_tab: false,
        ..ProfileBootstrapOptions::default()
    };

    let (app, report) =
        BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
            .expect("non-strict open should fall back cleanly to in-memory stores");
    assert!(!report.persistence_attached);
    assert!(
        !app.tabs().is_persistent(),
        "tab manager must remain in-memory on lock contention"
    );

    // Crucial anti-split-brain assertion: audit.redb MUST NOT remain held by `app` when
    // tabs.redb failed with lock contention — another caller must be able to open audit.redb
    // immediately while `app` is still alive.
    let audit_probe = browser_core::RedbAuditSink::open(dir.join("audit.redb")).expect(
        "audit.redb lock must have been dropped so app is not in split-brain disk/RAM state",
    );

    drop(audit_probe);
    drop(app);
    drop(tabs_lock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_profile_preserves_earlier_migration_backups_on_mid_bootstrap_failure() {
    let dir = temp_profile_dir("mid-bootstrap-backups");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    // Seed a legacy v0 config.toml so config migration succeeds and writes config.toml.v0.bak.
    let config_path = dir.join("config.toml");
    let config_backup = browser_core::versioned_backup_path_for(&config_path, 0);
    fs::write(
        &config_path,
        "execution_mode = \"headless\"\ndefault_homepage = \"https://example.org\"\n",
    )
    .expect("seed legacy v0 config.toml");

    // Seed a corrupt profile.redb so bootstrap fails mid-way after config.toml has migrated.
    let profile_path = dir.join("profile.redb");
    fs::write(&profile_path, b"not-a-valid-redb-database").expect("seed corrupt profile.redb");

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: true,
        require_persistence: true,
        offline: true,
        session_id: "mid-bootstrap-fail".to_owned(),
        ensure_initial_tab: true,
        ..ProfileBootstrapOptions::default()
    };

    let bootstrap_err =
        match BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts) {
            Ok(_) => panic!("corrupt profile.redb must fail open_with_profile"),
            Err(err) => err,
        };

    assert!(
        config_backup.exists(),
        "pre-migration config.toml.v0.bak must exist on disk"
    );
    assert!(
        bootstrap_err
            .migrated_backups
            .contains(&(config_path.clone(), config_backup.clone())),
        "ProfileBootstrapError must preserve earlier config.toml migration backup, got {:?}",
        bootstrap_err.migrated_backups
    );
    assert!(
        bootstrap_err.to_string().contains("profile"),
        "error message should describe profile store failure: {}",
        bootstrap_err
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_profile_fresh_tabs_and_contended_profile_still_ensures_initial_tab() {
    use browser_core::TabManager as _;

    let dir = temp_profile_dir("fresh-tabs-contended-profile");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");

    // Hold an exclusive lock ONLY on profile.redb while tabs.redb is fresh/uncreated.
    let profile_lock = browser_core::RedbProfileStore::open(dir.join("profile.redb"))
        .expect("open profile.redb lock holder");

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: false,
        require_persistence: false,
        offline: true,
        session_id: "fresh-tabs-contended-profile".to_owned(),
        ensure_initial_tab: true,
        ..ProfileBootstrapOptions::default()
    };

    let (app, report) =
        BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
            .expect("non-strict open should fall back cleanly when profile.redb is locked");
    assert!(!report.persistence_attached);
    assert!(!report.warnings.is_empty());
    assert!(
        !app.tabs().list_tabs().is_empty(),
        "ensure_initial_tab must never leave 0 open tabs when profile.redb is contended"
    );
    assert!(
        app.tabs().active_tab().is_some(),
        "an active initial tab must be present"
    );

    drop(app);
    drop(profile_lock);
    let _ = fs::remove_dir_all(&dir);
}
