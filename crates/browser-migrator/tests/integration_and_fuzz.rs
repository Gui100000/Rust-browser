use browser_core::{BrowserConfig, ExecutionMode};
use browser_migrator::{
    DESKTOP_PROFILES_ENABLED, ExportSelection, JsonPortableMigrator, MigrationError,
    PortableBookmark, PortableHistoryEntry, PortableMigrationBundle, PortableMigrator,
    PortableSettings,
};

#[cfg(feature = "desktop-profiles")]
use browser_migrator::{
    DesktopBrowserKind, DesktopProfileLocation, DesktopProfileScraper, ProfileScrapeAuthorization,
    SensitiveProfileBuffer, StubDesktopProfileScraper, allowed_profile_roots,
    validate_profile_path, validate_scrape_authorization,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

#[test]
fn desktop_profiles_feature_constant_matches_cfg() {
    assert_eq!(DESKTOP_PROFILES_ENABLED, cfg!(feature = "desktop-profiles"));
}

#[test]
fn portable_migrator_round_trips_rich_bundle() {
    let migrator: &dyn PortableMigrator = &JsonPortableMigrator;
    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        default_homepage: "https://www.rust-lang.org".to_owned(),
        ..BrowserConfig::default()
    };

    let bundle = PortableMigrationBundle {
        schema_version: 1,
        bookmarks: vec![
            PortableBookmark {
                title: "Rust Lang".to_owned(),
                url: "https://www.rust-lang.org".to_owned(),
                folder: Some("Engineering".to_owned()),
            },
            PortableBookmark {
                title: "Docs.rs".to_owned(),
                url: "https://docs.rs/".to_owned(),
                folder: None,
            },
        ],
        history: vec![PortableHistoryEntry {
            url: "https://crates.io/".to_owned(),
            title: "crates.io".to_owned(),
            visit_count: 42,
        }],
        settings: PortableSettings { config: cfg },
    };

    let encoded = migrator
        .export_bundle(&bundle)
        .expect("export should succeed");
    let decoded = migrator
        .import_bundle(&encoded)
        .expect("import should succeed");
    assert_eq!(decoded, bundle);
}

#[test]
fn portable_migrator_rejects_downgrades_unsafe_urls_and_oversized_payloads() {
    let migrator = JsonPortableMigrator;

    let mut downgraded = PortableMigrationBundle::default();
    downgraded.settings.config.privacy.strict_taint_firewall = false;
    let encoded = migrator.export_bundle(&downgraded).expect("export");
    assert!(matches!(
        migrator.import_bundle(&encoded),
        Err(MigrationError::Validation(_))
    ));

    let mut no_sleep = PortableMigrationBundle::default();
    no_sleep.settings.config.agent.zero_token_sleep_enabled = false;
    let encoded = migrator.export_bundle(&no_sleep).expect("export");
    assert!(matches!(
        migrator.import_bundle(&encoded),
        Err(MigrationError::Validation(_))
    ));

    let mut unsafe_bookmark = PortableMigrationBundle::default();
    unsafe_bookmark.bookmarks.push(PortableBookmark {
        title: "SSRF".to_owned(),
        url: "http://169.254.169.254/latest/meta-data/".to_owned(),
        folder: None,
    });
    let encoded = serde_json::to_string_pretty(&unsafe_bookmark).expect("raw fixture");
    assert!(matches!(
        migrator.import_bundle(&encoded),
        Err(MigrationError::Validation(_))
    ));

    let bad_version = PortableMigrationBundle {
        schema_version: 99,
        ..PortableMigrationBundle::default()
    };
    let encoded = migrator.export_bundle(&bad_version).expect("export");
    assert!(matches!(
        migrator.import_bundle(&encoded),
        Err(MigrationError::UnsupportedVersion(99))
    ));

    let oversized = "a".repeat(browser_migrator::portable::MAX_PORTABLE_BUNDLE_BYTES + 1);
    assert!(matches!(
        migrator.import_bundle(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn desktop_profile_scraper_authorization_path_and_zeroize_boundaries() {
    const { assert!(DESKTOP_PROFILES_ENABLED) };
    let scraper = StubDesktopProfileScraper;
    let roots = allowed_profile_roots(DesktopBrowserKind::Firefox);
    let profiles = scraper.discover_profiles();
    assert_eq!(profiles.is_empty(), roots.is_empty());

    // Valid auth succeeds
    let mut auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
        DesktopBrowserKind::Firefox,
        false,
        "Integration test explicit consent",
    )
    .expect("valid consent");
    assert_eq!(auth.browser(), DesktopBrowserKind::Firefox);
    assert!(!auth.allows_keyring_access());
    assert!(auth.is_active());

    // Empty consent reason rejected
    assert!(matches!(
        ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Firefox,
            false,
            "   "
        ),
        Err(MigrationError::Unauthorized(_))
    ));

    if let Some(expected_root) = roots.first() {
        let firefox_profile = &profiles[0];
        assert_eq!(firefox_profile.browser, DesktopBrowserKind::Firefox);
        assert_eq!(
            std::path::Path::new(&firefox_profile.profile_path),
            expected_root.join("default-release")
        );

        // Missing auth fails closed
        assert!(matches!(
            validate_scrape_authorization(firefox_profile, None),
            Err(MigrationError::Unauthorized(_))
        ));
        assert!(matches!(
            scraper.scrape_profile(firefox_profile, None),
            Err(MigrationError::Unauthorized(_))
        ));

        let validated =
            validate_profile_path(firefox_profile.browser, &firefox_profile.profile_path)
                .expect("default firefox profile path should validate");
        assert!(validated.ends_with("default-release"));

        let scraped = scraper
            .scrape_profile(firefox_profile, Some(&auth))
            .expect("authorized scrape should succeed");
        assert_eq!(scraped.schema_version, 1);

        // Target-OS-scoped root assertions
        #[cfg(target_os = "linux")]
        {
            assert!(expected_root.ends_with(".mozilla/firefox"));
            assert!(allowed_profile_roots(DesktopBrowserKind::Safari).is_empty());
            assert!(allowed_profile_roots(DesktopBrowserKind::Arc).is_empty());
        }
        #[cfg(target_os = "macos")]
        {
            assert!(expected_root.ends_with("Library/Application Support/Firefox/Profiles"));
            assert!(!allowed_profile_roots(DesktopBrowserKind::Safari).is_empty());
        }
        #[cfg(target_os = "windows")]
        {
            assert!(expected_root.ends_with("Mozilla/Firefox/Profiles"));
            assert!(allowed_profile_roots(DesktopBrowserKind::Safari).is_empty());
        }
    }

    // Traversal, NUL, and non-native-OS paths are always rejected
    #[cfg(target_os = "linux")]
    let non_native_firefox_paths = [
        "~/Library/Application Support/Firefox/Profiles/default-release",
        "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
    ];
    #[cfg(target_os = "macos")]
    let non_native_firefox_paths = [
        "~/.mozilla/firefox/default-release",
        "~/AppData/Roaming/Mozilla/Firefox/Profiles/default-release",
    ];
    #[cfg(target_os = "windows")]
    let non_native_firefox_paths = [
        "~/.mozilla/firefox/default-release",
        "~/Library/Application Support/Firefox/Profiles/default-release",
    ];
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let non_native_firefox_paths = [
        "~/.mozilla/firefox/default-release",
        "~/Library/Application Support/Firefox/Profiles/default-release",
    ];

    for bad_path in [
        "",
        "~/.mozilla/firefox/../../etc/passwd",
        "/etc/passwd",
        "~/.mozilla/firefox/bad\0name",
    ]
    .into_iter()
    .chain(non_native_firefox_paths)
    {
        let bad_loc = DesktopProfileLocation {
            browser: DesktopBrowserKind::Firefox,
            profile_name: "bad".to_owned(),
            profile_path: bad_path.to_owned(),
        };
        assert!(
            matches!(
                scraper.scrape_profile(&bad_loc, Some(&auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ),
            "expected '{bad_path}' to be rejected with InvalidProfilePath"
        );
    }

    // Revoking authorization immediately blocks further scrapes
    auth.revoke();
    assert!(!auth.is_active());
    if let Some(firefox_profile) = profiles.first() {
        assert!(matches!(
            scraper.scrape_profile(firefox_profile, Some(&auth)),
            Err(MigrationError::Unauthorized(_))
        ));
    }

    // SensitiveProfileBuffer redacts debug output and clears memory
    let mut secret = SensitiveProfileBuffer::new(b"test-secret-payload".to_vec());
    assert_eq!(secret.len(), 19);
    assert!(!format!("{secret:?}").contains("test-secret-payload"));
    secret.clear();
    assert!(secret.is_empty());
}

#[test]
fn fuzz_portable_migrator_import_bundle_never_panics() {
    let mut rng = SplitMix64::new(0x004d_4947_5241_5445);
    let migrator = JsonPortableMigrator;
    let valid_json = migrator
        .export_bundle(&PortableMigrationBundle::default())
        .expect("default bundle exports");

    let tokens = [
        "{",
        "}",
        "[",
        "]",
        "\"schema_version\":",
        "\"bookmarks\":",
        "\"history\":",
        "\"settings\":",
        "\"url\":",
        "\"https://example.com\"",
        "\"file:///etc/passwd\"",
        "\"http://127.0.0.1\"",
        "null",
        "true",
        "false",
        "0",
        "1",
        "99999999999999999999",
        ",",
        ":",
        "\\u0000",
        " ",
        "\n",
    ];

    for iter in 0usize..400 {
        let candidate = if iter.is_multiple_of(3) {
            // Mutate a valid bundle JSON string by truncating or splicing
            let mut mutated = valid_json.clone();
            let cut = rng.next_usize(mutated.len() + 1);
            if iter.is_multiple_of(6) {
                mutated.truncate(cut);
            } else {
                let tok = tokens[rng.next_usize(tokens.len())];
                mutated.insert_str(cut, tok);
            }
            mutated
        } else {
            let count = 1 + rng.next_usize(48);
            let mut s = String::new();
            for _ in 0..count {
                s.push_str(tokens[rng.next_usize(tokens.len())]);
            }
            s
        };

        let result = migrator.import_bundle(&candidate);
        if let Ok(bundle) = result {
            assert_eq!(bundle.schema_version, 1);
            assert!(bundle.settings.config.privacy.strict_taint_firewall);
            assert!(bundle.settings.config.agent.zero_token_sleep_enabled);
        }
    }
}

#[test]
fn encrypted_portable_migrator_integration_round_trip_filtering_and_rejection() {
    let migrator: &dyn PortableMigrator = &JsonPortableMigrator;
    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        default_homepage: "https://www.rust-lang.org".to_owned(),
        ..BrowserConfig::default()
    };

    let bundle = PortableMigrationBundle {
        schema_version: 1,
        bookmarks: vec![PortableBookmark {
            title: "Rust Lang".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: Some("Engineering".to_owned()),
        }],
        history: vec![PortableHistoryEntry {
            url: "https://crates.io/".to_owned(),
            title: "crates.io".to_owned(),
            visit_count: 42,
        }],
        settings: PortableSettings { config: cfg },
    };

    let passphrase = "integration-test-passphrase";
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export should succeed");
    assert!(!encoded.contains("rust-lang.org"));
    assert!(!encoded.contains("crates.io"));

    let decoded = migrator
        .import_encrypted_bundle(&encoded, passphrase)
        .expect("encrypted import should succeed");
    assert_eq!(decoded, bundle);

    // Wrong passphrase and empty passphrase must be rejected.
    assert!(matches!(
        migrator.import_encrypted_bundle(&encoded, "bad-passphrase"),
        Err(MigrationError::Decryption(_))
    ));
    assert!(matches!(
        migrator.import_encrypted_bundle(&encoded, ""),
        Err(MigrationError::Decryption(_))
    ));
    assert!(matches!(
        migrator.export_encrypted_bundle(&bundle, "", ExportSelection::default()),
        Err(MigrationError::Decryption(_))
    ));

    // Tampered envelope must be rejected.
    let tampered = encoded.replacen("\"version\": 1", "\"version\": 2", 1);
    assert!(matches!(
        migrator.import_encrypted_bundle(&tampered, passphrase),
        Err(MigrationError::Decryption(_))
    ));

    // Category filtering: settings only.
    let settings_only = ExportSelection {
        include_bookmarks: false,
        include_history: false,
        include_settings: true,
    };
    let filtered_encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, settings_only)
        .expect("settings-only export should succeed");
    let filtered_decoded = migrator
        .import_encrypted_bundle(&filtered_encoded, passphrase)
        .expect("settings-only import should succeed");
    assert!(filtered_decoded.bookmarks.is_empty());
    assert!(filtered_decoded.history.is_empty());
    assert_eq!(filtered_decoded.settings, bundle.settings);

    // Encrypted bundle containing a disallowed URL must fail validation on export
    // and on import (for externally crafted envelopes) without leaking the URL.
    let mut unsafe_bundle = PortableMigrationBundle::default();
    unsafe_bundle.bookmarks.push(PortableBookmark {
        title: "Secret".to_owned(),
        url: "http://169.254.169.254/latest/meta-data/?secret=xyz".to_owned(),
        folder: None,
    });
    let export_err = migrator
        .export_encrypted_bundle(&unsafe_bundle, passphrase, ExportSelection::default())
        .expect_err("unsafe bookmark must be rejected on encrypted export");
    let export_msg = export_err.to_string();
    assert!(matches!(export_err, MigrationError::Validation(_)));
    assert!(export_msg.contains("index 0"));
    assert!(!export_msg.contains("169.254.169.254") && !export_msg.contains("secret=xyz"));

    struct RawTestMigrator;
    impl PortableMigrator for RawTestMigrator {
        fn export_bundle(
            &self,
            bundle: &PortableMigrationBundle,
        ) -> Result<String, MigrationError> {
            Ok(serde_json::to_string_pretty(bundle)?)
        }
        fn import_bundle(&self, encoded: &str) -> Result<PortableMigrationBundle, MigrationError> {
            JsonPortableMigrator.import_bundle(encoded)
        }
    }
    let unsafe_encoded = RawTestMigrator
        .export_encrypted_bundle(&unsafe_bundle, passphrase, ExportSelection::default())
        .expect("raw encrypted fixture succeeds");
    let err = migrator
        .import_encrypted_bundle(&unsafe_encoded, passphrase)
        .expect_err("unsafe bookmark inside encrypted bundle must be rejected on import");
    let msg = err.to_string();
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(msg.contains("index 0"));
    assert!(!msg.contains("169.254.169.254") && !msg.contains("secret=xyz"));
}

#[test]
fn fuzz_encrypted_bundle_import_rejects_malformed_envelopes_without_panicking() {
    let migrator = JsonPortableMigrator;
    for malformed in [
        "",
        "{}",
        "{not json",
        r#"{"version":1,"kdf":"argon2id","kdf_memory_kib":0,"kdf_iterations":1,"kdf_parallelism":1,"cipher":"xchacha20poly1305","salt_b64":"","nonce_b64":"","ciphertext_b64":""}"#,
        r#"{"version":1,"kdf":"pbkdf2","kdf_memory_kib":19456,"kdf_iterations":2,"kdf_parallelism":1,"cipher":"xchacha20poly1305","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
        r#"{"version":1,"kdf":"argon2id","kdf_memory_kib":19456,"kdf_iterations":2,"kdf_parallelism":1,"cipher":"aes-gcm","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
        r#"{"version":1,"kdf":"argon2id","kdf_memory_kib":19456,"kdf_iterations":2,"kdf_parallelism":1,"cipher":"xchacha20poly1305","salt_b64":"!!!","nonce_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
        r#"{"version":1,"kdf":"argon2id","kdf_memory_kib":19456,"kdf_iterations":2,"kdf_parallelism":1,"cipher":"xchacha20poly1305","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AA==","ciphertext_b64":"AAAAAAAAAAAAAAAAAAAAAA=="}"#,
        r#"{"version":1,"kdf":"argon2id","kdf_memory_kib":19456,"kdf_iterations":2,"kdf_parallelism":1,"cipher":"xchacha20poly1305","salt_b64":"AAAAAAAAAAAAAAAAAAAAAA==","nonce_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","ciphertext_b64":"AA=="}"#,
    ] {
        assert!(
            matches!(
                migrator.import_encrypted_bundle(malformed, "passphrase"),
                Err(MigrationError::Decryption(_))
            ),
            "expected malformed envelope to fail with Decryption error: {malformed}"
        );
    }
}
