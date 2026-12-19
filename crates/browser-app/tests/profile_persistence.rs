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

#[test]
fn open_with_profile_preserves_earlier_migration_backups_on_mid_bootstrap_failure() {
    let dir = temp_profile_dir("mid-bootstrap-fail");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create profile dir");

    // Seed a legacy unversioned (v0) config.toml so config migration runs and creates a v0 backup.
    let config_path = dir.join("config.toml");
    fs::write(
        &config_path,
        "default_homepage = \"https://www.rust-lang.org\"\n",
    )
    .expect("write legacy config.toml");

    // Corrupt profile.redb so opening the final store fails mid-bootstrap after config.toml
    // has already migrated.
    let profile_path = dir.join("profile.redb");
    fs::write(&profile_path, b"not-a-valid-redb-database").expect("write corrupt profile.redb");

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: true,
        require_persistence: true,
        offline: true,
        session_id: "mid-fail".to_owned(),
        ensure_initial_tab: true,
        ..ProfileBootstrapOptions::default()
    };

    let err = match BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts) {
        Ok(_) => panic!("corrupt profile.redb must fail bootstrap"),
        Err(err) => err,
    };
    let expected_backup = browser_core::config_store::versioned_backup_path_for(&config_path, 0);
    assert!(
        expected_backup.exists(),
        "config.toml v0 backup must exist on disk"
    );
    assert!(
        err.migrated_backups
            .contains(&(config_path.clone(), expected_backup)),
        "ProfileBootstrapError must preserve earlier config.toml migration backup for rollback; got {:?}",
        err.migrated_backups
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_with_profile_fresh_tabs_and_contended_profile_still_ensures_initial_tab() {
    use browser_core::{RedbProfileStore, TabManager as _};

    let dir = temp_profile_dir("contended-profile-initial-tab");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create profile dir");

    // Hold a lock ONLY on profile.redb while tabs.redb is fresh/empty.
    let held_profile = RedbProfileStore::open(dir.join("profile.redb")).expect("lock profile.redb");

    let viewport = ViewportSize::new(1280, 720, 1.0);
    let opts = ProfileBootstrapOptions {
        strict_lock: false,
        require_persistence: true,
        offline: true,
        session_id: "contended-profile".to_owned(),
        ensure_initial_tab: true,
        ..ProfileBootstrapOptions::default()
    };

    let (app, report) =
        BrowserApp::open_with_profile(AppHostTarget::Desktop, &dir, viewport, &opts)
            .expect("non-strict open should succeed with in-memory profile fallback");
    assert!(!report.persistence_attached);
    assert!(!report.warnings.is_empty());
    assert_eq!(
        app.tabs().list_tabs().len(),
        1,
        "ensure_initial_tab must still open an initial tab when profile.redb hits lock contention"
    );

    drop(app);
    drop(held_profile);
    let _ = fs::remove_dir_all(&dir);
}
