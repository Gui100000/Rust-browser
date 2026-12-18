use std::ffi::OsString;

use zeroize::ZeroizeOnDrop;

use crate::DESKTOP_PROFILES_ENABLED;
use crate::portable::MigrationError;

#[cfg(unix)]
use super::path_policy::validate_profile_path_in_home;
use super::path_policy::{
    ProfileEnv, anchored_profile_roots_in_env, normalize_lexical_path, validate_profile_path_in_env,
};
use super::scraper::discover_stub_profiles_from_roots;
use super::*;

fn firefox_auth() -> ProfileScrapeAuthorization {
    ProfileScrapeAuthorization::grant_explicit_user_consent(
        DesktopBrowserKind::Firefox,
        false,
        "User confirmed Firefox profile migration in UI",
    )
    .expect("valid consent should create authorization token")
}

#[test]
fn desktop_profile_scraper_compiles_and_runs_when_feature_enabled() {
    const { assert!(DESKTOP_PROFILES_ENABLED) };
    let scraper = StubDesktopProfileScraper;
    let profiles = scraper.discover_profiles();
    assert_eq!(profiles.len(), 1);
    let auth = firefox_auth();
    let bundle = scraper
        .scrape_profile(&profiles[0], Some(&auth))
        .expect("authorized stub scrape within Firefox root should succeed");
    assert_eq!(bundle.schema_version, 1);
}

#[test]
fn scrape_profile_rejects_missing_revoked_and_mismatched_authorization() {
    let scraper = StubDesktopProfileScraper;
    let profile = scraper.discover_profiles().pop().expect("default profile");

    // Missing authorization token
    assert!(matches!(
        scraper.scrape_profile(&profile, None),
        Err(MigrationError::Unauthorized(_))
    ));

    // Empty consent reason rejected at construction
    assert!(matches!(
        ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Firefox,
            true,
            "   "
        ),
        Err(MigrationError::Unauthorized(_))
    ));

    // Revoked authorization token
    let mut revoked = firefox_auth();
    assert!(revoked.is_active());
    revoked.revoke();
    assert!(!revoked.is_active());
    assert!(matches!(
        scraper.scrape_profile(&profile, Some(&revoked)),
        Err(MigrationError::Unauthorized(_))
    ));

    // Browser-mismatched authorization token
    let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
        DesktopBrowserKind::Chrome,
        false,
        "User confirmed Chrome migration",
    )
    .expect("valid Chrome consent");
    assert!(matches!(
        scraper.scrape_profile(&profile, Some(&chrome_auth)),
        Err(MigrationError::Unauthorized(_))
    ));
}

#[test]
fn scrape_profile_rejects_traversal_empty_nul_and_out_of_root_paths() {
    let scraper = StubDesktopProfileScraper;
    let auth = firefox_auth();

    let invalid_paths = [
        "",
        "   ",
        "~/.mozilla/firefox/default\0-release",
        "../../../tmp/marker",
        "~/.mozilla/firefox/../../../tmp/marker",
        "~/.mozilla/firefox/default/../../outside",
        "~/.mozilla/firefox\\..\\..\\outside",
        "/etc/passwd",
        "/tmp/marker",
        "~",
        "~otheruser/.mozilla/firefox/default",
        "~//etc/passwd",
        ".mozilla/firefox/default-release",
        "~/.config/google-chrome/Default",
    ];

    for bad_path in invalid_paths {
        let location = DesktopProfileLocation {
            browser: DesktopBrowserKind::Firefox,
            profile_name: "marker-profile".to_owned(),
            profile_path: bad_path.to_owned(),
        };
        let result = scraper.scrape_profile(&location, Some(&auth));
        assert!(
            matches!(result, Err(MigrationError::InvalidProfilePath(_))),
            "expected path '{bad_path}' to be rejected with InvalidProfilePath, got {result:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn validate_profile_path_rejects_symlink_escapes_and_accepts_contained_profile() {
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[cfg(target_os = "linux")]
    let firefox_rel = ".mozilla/firefox";
    #[cfg(target_os = "macos")]
    let firefox_rel = "Library/Application Support/Firefox/Profiles";

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base_dir = std::env::temp_dir().join(format!(
        "browser_migrator_test_{}_{}",
        std::process::id(),
        unique
    ));
    let fake_home = base_dir.join("home");
    let outside_dir = base_dir.join("outside");
    let firefox_root = fake_home.join(firefox_rel);
    let valid_profile = firefox_root.join("default-release");

    std::fs::create_dir_all(&valid_profile).expect("create valid profile dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let escape_link = firefox_root.join("escape-profile");
    symlink(&outside_dir, &escape_link).expect("create escape symlink");

    let broken_link = firefox_root.join("broken-profile");
    symlink(base_dir.join("does-not-exist"), &broken_link).expect("create broken symlink");

    // Contained profile via tilde succeeds
    let tilde_valid = format!("~/{firefox_rel}/default-release");
    let ok_tilde =
        validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_valid, &fake_home);
    assert!(
        ok_tilde.is_ok(),
        "expected valid tilde path to succeed: {ok_tilde:?}"
    );

    // Contained profile via absolute path succeeds
    let ok_abs = validate_profile_path_in_home(
        DesktopBrowserKind::Firefox,
        valid_profile.to_str().expect("utf8 path"),
        &fake_home,
    );
    assert!(
        ok_abs.is_ok(),
        "expected valid absolute path to succeed: {ok_abs:?}"
    );

    // Symlink pointing outside allowed root is rejected
    let tilde_escape = format!("~/{firefox_rel}/escape-profile");
    let escape_res =
        validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_escape, &fake_home);
    assert!(
        matches!(escape_res, Err(MigrationError::InvalidProfilePath(_))),
        "expected symlink escape to be rejected, got {escape_res:?}"
    );

    // Nested path beneath an escaping symlink is also rejected
    let tilde_nested_escape = format!("~/{firefox_rel}/escape-profile/nested-nonexistent");
    let nested_escape_res = validate_profile_path_in_home(
        DesktopBrowserKind::Firefox,
        &tilde_nested_escape,
        &fake_home,
    );
    assert!(
        matches!(
            nested_escape_res,
            Err(MigrationError::InvalidProfilePath(_))
        ),
        "expected nested symlink escape to be rejected, got {nested_escape_res:?}"
    );

    // Broken symlink inside root is rejected
    let tilde_broken = format!("~/{firefox_rel}/broken-profile");
    let broken_res =
        validate_profile_path_in_home(DesktopBrowserKind::Firefox, &tilde_broken, &fake_home);
    assert!(
        matches!(broken_res, Err(MigrationError::InvalidProfilePath(_))),
        "expected broken symlink to be rejected, got {broken_res:?}"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn profile_env_validates_and_sanitizes_os_directory_overrides() {
    let base = std::env::temp_dir().join("browser_migrator_profile_env_test");
    let home_dir = base.join("home");
    let userprofile_dir = base.join("userprofile");
    let xdg_dir = base.join("xdg");
    let appdata_dir = base.join("appdata");
    let local_appdata_dir = base.join("local_appdata");

    let valid_env = ProfileEnv::from_raw(
        Some(home_dir.as_os_str().to_os_string()),
        Some(userprofile_dir.as_os_str().to_os_string()),
        Some(xdg_dir.as_os_str().to_os_string()),
        Some(appdata_dir.as_os_str().to_os_string()),
        Some(local_appdata_dir.as_os_str().to_os_string()),
    );
    assert_eq!(valid_env.home, Some(normalize_lexical_path(&home_dir)));
    assert_eq!(
        valid_env.xdg_config_home,
        Some(normalize_lexical_path(&xdg_dir))
    );
    assert_eq!(
        valid_env.appdata,
        Some(normalize_lexical_path(&appdata_dir))
    );
    assert_eq!(
        valid_env.local_appdata,
        Some(normalize_lexical_path(&local_appdata_dir))
    );

    // Falls back to USERPROFILE when HOME is empty or invalid
    let fallback_home = ProfileEnv::from_raw(
        Some(OsString::from("")),
        Some(userprofile_dir.as_os_str().to_os_string()),
        None,
        None,
        None,
    );
    assert_eq!(
        fallback_home.home,
        Some(normalize_lexical_path(&userprofile_dir))
    );

    // Rejects relative, empty, NUL-containing, and `..`-containing overrides
    let traversal_path = format!("{}/../escape", base.display());
    let nul_path = format!("{}/bad\0dir", base.display());
    let sanitized = ProfileEnv::from_raw(
        Some(home_dir.as_os_str().to_os_string()),
        None,
        Some(OsString::from("relative/xdg")),
        Some(OsString::from(traversal_path)),
        Some(OsString::from(nul_path)),
    );
    assert_eq!(sanitized.home, Some(normalize_lexical_path(&home_dir)));
    assert_eq!(sanitized.xdg_config_home, None);
    assert_eq!(sanitized.appdata, None);
    assert_eq!(sanitized.local_appdata, None);
}

#[test]
fn discover_stub_profiles_returns_empty_when_no_firefox_root_resolves() {
    assert!(discover_stub_profiles_from_roots(Vec::new()).is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_xdg_config_home_override_and_symlink_containment() {
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base_dir = std::env::temp_dir().join(format!(
        "browser_migrator_xdg_test_{}_{}",
        std::process::id(),
        unique
    ));
    let fake_home = base_dir.join("home");
    let custom_xdg = base_dir.join("custom-xdg");
    let outside_dir = base_dir.join("outside");
    let chrome_root = custom_xdg.join("google-chrome");
    let valid_profile = chrome_root.join("Default");

    std::fs::create_dir_all(&fake_home).expect("create fake home");
    std::fs::create_dir_all(&valid_profile).expect("create valid chrome profile");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let profile_escape = chrome_root.join("EscapeProfile");
    symlink(&outside_dir, &profile_escape).expect("create escaping profile symlink");

    let escaped_chromium_root = custom_xdg.join("chromium");
    symlink(&outside_dir, &escaped_chromium_root).expect("create escaping root symlink");

    // Valid XDG_CONFIG_HOME works even when HOME is unset
    let xdg_only_env = ProfileEnv::from_raw(
        None,
        None,
        Some(custom_xdg.as_os_str().to_os_string()),
        None,
        None,
    );
    let ok = validate_profile_path_in_env(
        DesktopBrowserKind::Chrome,
        valid_profile.to_str().expect("utf8 path"),
        &xdg_only_env,
    );
    assert!(
        ok.is_ok(),
        "expected valid XDG_CONFIG_HOME Chrome profile to succeed without HOME: {ok:?}"
    );

    // Tilde expansion still requires HOME
    let tilde_without_home = validate_profile_path_in_env(
        DesktopBrowserKind::Chrome,
        "~/.config/google-chrome/Default",
        &xdg_only_env,
    );
    assert!(matches!(
        tilde_without_home,
        Err(MigrationError::InvalidProfilePath(_))
    ));

    // Symlink escaping the redirected profile root is rejected
    let escape_res = validate_profile_path_in_env(
        DesktopBrowserKind::Chrome,
        profile_escape.to_str().expect("utf8 path"),
        &xdg_only_env,
    );
    assert!(
        matches!(escape_res, Err(MigrationError::InvalidProfilePath(_))),
        "expected symlink escape under XDG_CONFIG_HOME to be rejected, got {escape_res:?}"
    );

    // Root directory itself escaping the XDG_CONFIG_HOME anchor base via symlink is rejected
    let root_escape_profile = escaped_chromium_root.join("Default");
    let root_escape_res = validate_profile_path_in_env(
        DesktopBrowserKind::Chromium,
        root_escape_profile.to_str().expect("utf8 path"),
        &xdg_only_env,
    );
    assert!(
        matches!(root_escape_res, Err(MigrationError::InvalidProfilePath(_))),
        "expected root symlink escape under XDG_CONFIG_HOME to be rejected, got {root_escape_res:?}"
    );

    // Invalid relative XDG_CONFIG_HOME falls back to HOME/.config
    let fallback_env = ProfileEnv::from_raw(
        Some(fake_home.as_os_str().to_os_string()),
        None,
        Some(OsString::from("relative/xdg")),
        None,
        None,
    );
    let fallback_res = validate_profile_path_in_env(
        DesktopBrowserKind::Chrome,
        "~/.config/google-chrome/Default",
        &fallback_env,
    );
    assert!(
        fallback_res.is_ok(),
        "expected fallback to HOME/.config when XDG_CONFIG_HOME is invalid: {fallback_res:?}"
    );

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_rejects_non_native_os_profile_roots() {
    let fake_home = std::env::temp_dir().join("browser_migrator_linux_non_native");
    let env = ProfileEnv::with_home(&fake_home);

    assert!(anchored_profile_roots_in_env(DesktopBrowserKind::Safari, &env).is_empty());
    assert!(anchored_profile_roots_in_env(DesktopBrowserKind::Arc, &env).is_empty());

    for (browser, bad_path) in [
        (
            DesktopBrowserKind::Firefox,
            "~/Library/Application Support/Firefox/Profiles/default-release",
        ),
        (
            DesktopBrowserKind::Firefox,
            "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
        ),
        (
            DesktopBrowserKind::Chrome,
            "~/Library/Application Support/Google/Chrome/Default",
        ),
        (
            DesktopBrowserKind::Chrome,
            "~/AppData/Local/Google/Chrome/User Data/Default",
        ),
        (DesktopBrowserKind::Safari, "~/Library/Safari/Bookmarks"),
        (
            DesktopBrowserKind::Arc,
            "~/Library/Application Support/Arc/User Data/Default",
        ),
    ] {
        let res = validate_profile_path_in_env(browser, bad_path, &env);
        assert!(
            matches!(res, Err(MigrationError::InvalidProfilePath(_))),
            "expected non-native path '{bad_path}' for {browser:?} to be rejected on Linux, got {res:?}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_scopes_roots_and_rejects_non_native_paths() {
    let fake_home = std::env::temp_dir().join("browser_migrator_macos_non_native");
    let env = ProfileEnv::with_home(&fake_home);

    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Safari,
            "~/Library/Safari/Bookmarks",
            &env
        )
        .is_ok()
    );
    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Firefox,
            "~/Library/Application Support/Firefox/Profiles/default-release",
            &env
        )
        .is_ok()
    );

    for (browser, bad_path) in [
        (
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/default-release",
        ),
        (
            DesktopBrowserKind::Firefox,
            "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
        ),
        (
            DesktopBrowserKind::Chrome,
            "~/.config/google-chrome/Default",
        ),
        (
            DesktopBrowserKind::Chrome,
            "~/AppData/Local/Google/Chrome/User Data/Default",
        ),
    ] {
        let res = validate_profile_path_in_env(browser, bad_path, &env);
        assert!(
            matches!(res, Err(MigrationError::InvalidProfilePath(_))),
            "expected non-native path '{bad_path}' for {browser:?} to be rejected on macOS, got {res:?}"
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn windows_appdata_and_local_appdata_overrides_and_non_native_rejection() {
    let base_dir = std::env::temp_dir().join("browser_migrator_windows_overrides");
    let fake_home = base_dir.join("home");
    let custom_appdata = base_dir.join("custom-roaming");
    let custom_local = base_dir.join("custom-local");

    // Valid APPDATA / LOCALAPPDATA work even when USERPROFILE/HOME are unset
    let overrides_only = ProfileEnv::from_raw(
        None,
        None,
        None,
        Some(custom_appdata.as_os_str().to_os_string()),
        Some(custom_local.as_os_str().to_os_string()),
    );
    let firefox_profile = custom_appdata.join("Mozilla/Firefox/Profiles/default-release");
    let chrome_profile = custom_local.join("Google/Chrome/User Data/Default");

    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Firefox,
            firefox_profile.to_str().expect("utf8 path"),
            &overrides_only,
        )
        .is_ok()
    );
    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            chrome_profile.to_str().expect("utf8 path"),
            &overrides_only,
        )
        .is_ok()
    );

    // Invalid APPDATA / LOCALAPPDATA fall back to USERPROFILE
    let fallback_env = ProfileEnv::from_raw(
        None,
        Some(fake_home.as_os_str().to_os_string()),
        None,
        Some(OsString::from("relative\\roaming")),
        Some(OsString::from("relative\\local")),
    );
    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Firefox,
            "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
            &fallback_env,
        )
        .is_ok()
    );
    assert!(
        validate_profile_path_in_env(
            DesktopBrowserKind::Chrome,
            "~/AppData/Local/Google/Chrome/User Data/Default",
            &fallback_env,
        )
        .is_ok()
    );

    // Non-native OS roots and Safari are rejected
    assert!(anchored_profile_roots_in_env(DesktopBrowserKind::Safari, &fallback_env).is_empty());
    for (browser, bad_path) in [
        (
            DesktopBrowserKind::Firefox,
            "~/.mozilla/firefox/default-release",
        ),
        (
            DesktopBrowserKind::Firefox,
            "~/Library/Application Support/Firefox/Profiles/default-release",
        ),
        (DesktopBrowserKind::Safari, "~/Library/Safari/Bookmarks"),
    ] {
        let res = validate_profile_path_in_env(browser, bad_path, &fallback_env);
        assert!(
            matches!(res, Err(MigrationError::InvalidProfilePath(_))),
            "expected non-native path '{bad_path}' for {browser:?} to be rejected on Windows, got {res:?}"
        );
    }
}

#[test]
fn sensitive_profile_buffer_zeroizes_and_redacts_debug_output() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<SensitiveProfileBuffer>();

    let mut buffer = SensitiveProfileBuffer::new(b"super-secret-keyring-token".to_vec());
    assert_eq!(buffer.len(), 26);
    assert!(!buffer.is_empty());
    assert_eq!(buffer.as_bytes(), b"super-secret-keyring-token");

    let debug_output = format!("{buffer:?}");
    assert!(!debug_output.contains("super-secret-keyring-token"));
    assert!(debug_output.contains("SensitiveProfileBuffer"));

    buffer.clear();
    assert!(buffer.is_empty());
    assert_eq!(buffer.len(), 0);
}

#[test]
fn desktop_profile_location_redacts_profile_path_and_name_in_debug_output() {
    let location = DesktopProfileLocation {
        browser: DesktopBrowserKind::Firefox,
        profile_name: "alice-personal-work".to_owned(),
        profile_path: "/home/alice/.mozilla/firefox/x9y8z7.alice-personal".to_owned(),
    };

    let debug_output = format!("{location:?}");
    assert!(debug_output.contains("DesktopProfileLocation"));
    assert!(debug_output.contains("Firefox"));
    assert!(!debug_output.contains("alice-personal-work"));
    assert!(!debug_output.contains("/home/alice"));
    assert!(!debug_output.contains("x9y8z7"));
}

#[cfg(target_os = "linux")]
#[test]
fn local_desktop_profile_scraper_discovers_real_profiles_enforces_auth_and_extracts_wal() {
    use std::sync::atomic::{AtomicU64, Ordering};

    static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_home = std::env::temp_dir().join(format!(
        "rust-browser-local-scraper-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_home);

    let chrome_default = temp_home.join(".config/google-chrome/Default");
    std::fs::create_dir_all(&chrome_default).expect("create fixture chrome profile");

    let (db_bytes, wal_bytes) =
        crate::sqlite_reader::tests::make_chromium_history_fixture_with_wal();
    std::fs::write(chrome_default.join("History"), &db_bytes).expect("write History");
    std::fs::write(chrome_default.join("History-wal"), &wal_bytes).expect("write History-wal");
    std::fs::write(
        chrome_default.join("Bookmarks"),
        r#"{
            "roots": {
                "bookmark_bar": {
                    "type": "folder",
                    "name": "Bookmarks Bar",
                    "children": [
                        {
                            "type": "url",
                            "name": "Rust Lang",
                            "url": "https://www.rust-lang.org"
                        }
                    ]
                }
            }
        }"#,
    )
    .expect("write Bookmarks");

    let scraper = LocalDesktopProfileScraper::with_env(ProfileEnv::with_home(&temp_home));
    let discovered = scraper.discover_profiles();
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].browser, DesktopBrowserKind::Chrome);
    assert_eq!(discovered[0].profile_name, "Default");

    // Unauthorized scrape fails closed.
    assert!(matches!(
        scraper.scrape_profile(&discovered[0], None),
        Err(MigrationError::Unauthorized(_))
    ));

    // Browser-mismatched authorization fails closed.
    let ff_auth = firefox_auth();
    assert!(matches!(
        scraper.scrape_profile(&discovered[0], Some(&ff_auth)),
        Err(MigrationError::Unauthorized(_))
    ));

    // Authorized Chrome scrape extracts committed WAL history + Bookmarks JSON.
    let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
        DesktopBrowserKind::Chrome,
        true,
        "User confirmed Chrome desktop migration",
    )
    .expect("valid chrome auth");
    let bundle = scraper
        .scrape_profile(&discovered[0], Some(&chrome_auth))
        .expect("authorized scrape succeeds");

    assert_eq!(bundle.history.len(), 2);
    assert_eq!(bundle.history[1].url, "https://wal-committed.example.org");
    assert_eq!(bundle.bookmarks.len(), 1);
    assert_eq!(bundle.bookmarks[0].url, "https://www.rust-lang.org");
    assert_eq!(bundle.bookmarks[0].folder.as_deref(), Some("Bookmarks Bar"));

    // Symlink-escaping -wal file is rejected fail-closed.
    let outside = temp_home.join("outside-wal");
    std::fs::write(&outside, &wal_bytes).expect("write outside wal");
    let _ = std::fs::remove_file(chrome_default.join("History-wal"));
    std::os::unix::fs::symlink(&outside, chrome_default.join("History-wal"))
        .expect("create escaping wal symlink");
    assert!(matches!(
        scraper.scrape_profile(&discovered[0], Some(&chrome_auth)),
        Err(MigrationError::InvalidProfilePath(_))
    ));

    let _ = std::fs::remove_dir_all(&temp_home);
}

#[test]
fn chromium_bookmarks_json_rejects_oversized_folder_title_and_oom_amplification() {
    use crate::bookmark_budget::{
        MAX_EXTRACTED_BOOKMARK_BYTES, MAX_FOLDER_NAME_BYTES, MAX_TITLE_BYTES,
    };

    // 1. Oversized folder name is rejected before cloning into children and does not leak raw name.
    let big_folder = "X".repeat(MAX_FOLDER_NAME_BYTES + 32);
    let oversized_folder_json = format!(
        r#"{{"roots":{{"bookmark_bar":{{"type":"folder","name":"{big_folder}","children":[{{"type":"url","name":"Ok","url":"https://example.org/"}}]}}}}}}"#
    );
    let err =
        LocalDesktopProfileScraper::parse_chromium_bookmarks_json(oversized_folder_json.as_bytes())
            .expect_err("oversized Chromium folder name must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("XXXXXXXX"));

    // 2. Oversized title is rejected without leaking raw title.
    let big_title = "Y".repeat(MAX_TITLE_BYTES + 32);
    let oversized_title_json = format!(
        r#"{{"roots":{{"bookmark_bar":{{"type":"folder","name":"Bar","children":[{{"type":"url","name":"{big_title}","url":"https://example.org/"}}]}}}}}}"#
    );
    let title_err =
        LocalDesktopProfileScraper::parse_chromium_bookmarks_json(oversized_title_json.as_bytes())
            .expect_err("oversized Chromium title must be rejected");
    assert!(matches!(title_err, MigrationError::Validation(_)));
    assert!(!title_err.to_string().contains("YYYYYYYY"));

    // 3. OOM amplification: many small URL entries sharing one MAX_FOLDER_NAME_BYTES folder
    // exceeds MAX_EXTRACTED_BOOKMARK_BYTES and fails fast with PayloadTooLarge.
    let amp_folder = "F".repeat(MAX_FOLDER_NAME_BYTES);
    let count = (MAX_EXTRACTED_BOOKMARK_BYTES / MAX_FOLDER_NAME_BYTES) + 50;
    let mut json = format!(
        r#"{{"roots":{{"bookmark_bar":{{"type":"folder","name":"{amp_folder}","children":["#
    );
    for i in 0..count {
        if i > 0 {
            json.push(',');
        }
        json.push_str(r#"{"type":"url","name":"a","url":"https://e.co/"}"#);
    }
    json.push_str("]}}}");

    let amp_err = LocalDesktopProfileScraper::parse_chromium_bookmarks_json(json.as_bytes())
        .expect_err("amplified Chromium Bookmarks JSON must fail fast");
    assert!(matches!(amp_err, MigrationError::PayloadTooLarge { .. }));
}
