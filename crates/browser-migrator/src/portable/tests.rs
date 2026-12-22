use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use browser_core::BrowserConfig;

use super::*;

#[test]
fn portable_bundle_round_trips_without_desktop_assumptions() {
    let migrator = JsonPortableMigrator;
    let mut bundle = PortableMigrationBundle::default();
    bundle.bookmarks.push(PortableBookmark {
        title: "Rust".to_owned(),
        url: "https://www.rust-lang.org".to_owned(),
        folder: Some("Dev".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://docs.rs".to_owned(),
        title: "Docs.rs".to_owned(),
        visit_count: 5,
    });

    let encoded = migrator
        .export_bundle(&bundle)
        .expect("portable export should succeed");
    let decoded = migrator
        .import_bundle(&encoded)
        .expect("portable import should succeed");
    assert_eq!(decoded, bundle);
}

#[test]
fn import_bundle_rejects_security_downgrades_and_unbounded_circuit_breaker() {
    let migrator = JsonPortableMigrator;

    let mut no_taint = PortableMigrationBundle::default();
    no_taint.settings.config.privacy.strict_taint_firewall = false;
    let encoded = migrator.export_bundle(&no_taint).expect("export");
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

    for bad_repeats in [0, u32::MAX] {
        let mut bad_cb = PortableMigrationBundle::default();
        bad_cb.settings.config.agent.circuit_breaker_max_repeats = bad_repeats;
        let encoded = migrator.export_bundle(&bad_cb).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::Validation(_))
        ));
    }
}

#[test]
fn import_bundle_rejects_unsafe_homepage_bookmark_and_history_urls() {
    let migrator = JsonPortableMigrator;
    let unsafe_urls = [
        "file:///etc/passwd",
        "FILE:///etc/passwd",
        "  file:///etc/passwd  ",
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "http://localhost:8080/",
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[::1]/",
    ];

    for bad_url in unsafe_urls {
        let mut bad_homepage = PortableMigrationBundle::default();
        bad_homepage.settings.config.default_homepage = bad_url.to_owned();
        let encoded = serde_json::to_string_pretty(&bad_homepage).expect("raw fixture");
        assert!(
            matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ),
            "expected homepage '{bad_url}' to be rejected"
        );

        let mut bad_bookmark = PortableMigrationBundle::default();
        bad_bookmark.bookmarks.push(PortableBookmark {
            title: "Bad".to_owned(),
            url: bad_url.to_owned(),
            folder: None,
        });
        let encoded = serde_json::to_string_pretty(&bad_bookmark).expect("raw fixture");
        assert!(
            matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ),
            "expected bookmark '{bad_url}' to be rejected"
        );

        let mut bad_history = PortableMigrationBundle::default();
        bad_history.history.push(PortableHistoryEntry {
            url: bad_url.to_owned(),
            title: "Bad".to_owned(),
            visit_count: 1,
        });
        let encoded = serde_json::to_string_pretty(&bad_history).expect("raw fixture");
        assert!(
            matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ),
            "expected history '{bad_url}' to be rejected"
        );
    }
}

#[test]
fn import_bundle_rejects_oversized_payload_before_deserialization() {
    let migrator = JsonPortableMigrator;
    let oversized = " ".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
    assert!(matches!(
        migrator.import_bundle(&oversized),
        Err(MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        }) if actual_bytes == MAX_PORTABLE_BUNDLE_BYTES + 1
            && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
    ));
}

#[test]
fn import_bundle_rejects_unsupported_version_and_malformed_json() {
    let migrator = JsonPortableMigrator;

    for bad_version in [0, 2, u32::MAX] {
        let bundle = PortableMigrationBundle {
            schema_version: bad_version,
            ..PortableMigrationBundle::default()
        };
        let encoded = migrator.export_bundle(&bundle).expect("export");
        assert!(matches!(
            migrator.import_bundle(&encoded),
            Err(MigrationError::UnsupportedVersion(version)) if version == bad_version
        ));
    }

    let err = migrator
        .import_bundle("{not valid json")
        .expect_err("malformed JSON must fail");
    assert!(matches!(err, MigrationError::Serialization(_)));
}

#[test]
fn serialization_error_preserves_serde_json_error_source() {
    use std::error::Error;

    let migrator = JsonPortableMigrator;
    let err = migrator
        .import_bundle("{invalid json")
        .expect_err("invalid JSON should return MigrationError::Serialization");

    assert!(matches!(err, MigrationError::Serialization(_)));
    let source = err
        .source()
        .expect("MigrationError::Serialization must expose underlying error source");
    assert!(source.downcast_ref::<serde_json::Error>().is_some());
}

#[test]
fn portable_types_redact_sensitive_fields_in_debug_output() {
    let bookmark = PortableBookmark {
        title: "Secret Banking Portal".to_owned(),
        url: "https://bank.example.org/account?token=secret123".to_owned(),
        folder: Some("Private Finance".to_owned()),
    };
    let bookmark_debug = format!("{bookmark:?}");
    assert!(bookmark_debug.contains("PortableBookmark"));
    assert!(!bookmark_debug.contains("Secret Banking Portal"));
    assert!(!bookmark_debug.contains("bank.example.org"));
    assert!(!bookmark_debug.contains("secret123"));
    assert!(!bookmark_debug.contains("Private Finance"));

    let history = PortableHistoryEntry {
        url: "https://medical.example.org/records/42".to_owned(),
        title: "Confidential Lab Results".to_owned(),
        visit_count: 7,
    };
    let history_debug = format!("{history:?}");
    assert!(history_debug.contains("PortableHistoryEntry"));
    assert!(history_debug.contains("7"));
    assert!(!history_debug.contains("medical.example.org"));
    assert!(!history_debug.contains("Confidential Lab Results"));

    let mut bundle = PortableMigrationBundle::default();
    bundle.settings.config.default_homepage = "https://private-home.example.org".to_owned();
    bundle.bookmarks.push(bookmark);
    bundle.history.push(history);
    let bundle_debug = format!("{bundle:?}");
    assert!(bundle_debug.contains("PortableMigrationBundle"));
    assert!(bundle_debug.contains("bookmarks_count: 1"));
    assert!(bundle_debug.contains("history_count: 1"));
    assert!(!bundle_debug.contains("bank.example.org"));
    assert!(!bundle_debug.contains("medical.example.org"));
    assert!(!bundle_debug.contains("private-home.example.org"));
}

#[test]
fn import_bundle_redacts_disallowed_bookmark_and_history_urls_with_index() {
    let migrator = JsonPortableMigrator;

    let mut bad_bookmark = PortableMigrationBundle::default();
    bad_bookmark.bookmarks.push(PortableBookmark {
        title: "Safe".to_owned(),
        url: "https://www.rust-lang.org".to_owned(),
        folder: None,
    });
    bad_bookmark.bookmarks.push(PortableBookmark {
        title: "Secret Credential URL".to_owned(),
        url: "https://alice:supersecret@example.org/private?token=leak123".to_owned(),
        folder: None,
    });
    let encoded = serde_json::to_string_pretty(&bad_bookmark).expect("raw fixture");
    let err = migrator
        .import_bundle(&encoded)
        .expect_err("bookmark with userinfo must be rejected");
    let msg = err.to_string();
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(
        msg.contains("index 1"),
        "error should include zero-based index 1: {msg}"
    );
    assert!(
        !msg.contains("alice")
            && !msg.contains("supersecret")
            && !msg.contains("leak123")
            && !msg.contains("example.org"),
        "validation error must not leak raw bookmark URL or credentials: {msg}"
    );

    let mut bad_history = PortableMigrationBundle::default();
    bad_history.history.push(PortableHistoryEntry {
        url: "http://169.254.169.254/latest/meta-data/iam/security-credentials/".to_owned(),
        title: "Metadata".to_owned(),
        visit_count: 1,
    });
    let encoded = serde_json::to_string_pretty(&bad_history).expect("raw fixture");
    let err = migrator
        .import_bundle(&encoded)
        .expect_err("metadata history URL must be rejected");
    let msg = err.to_string();
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(
        msg.contains("index 0"),
        "error should include zero-based index 0: {msg}"
    );
    assert!(
        !msg.contains("169.254.169.254") && !msg.contains("security-credentials"),
        "validation error must not leak raw history URL: {msg}"
    );
}

#[test]
fn encrypted_bundle_round_trips_and_hides_plaintext_fields() {
    let migrator = JsonPortableMigrator;
    let mut bundle = PortableMigrationBundle::default();
    bundle.settings.config.default_homepage = "https://www.rust-lang.org".to_owned();
    bundle.bookmarks.push(PortableBookmark {
        title: "Secret Banking Portal".to_owned(),
        url: "https://bank.example.org/account".to_owned(),
        folder: Some("Finance".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://docs.rs/chacha20poly1305".to_owned(),
        title: "XChaCha20Poly1305 Docs".to_owned(),
        visit_count: 3,
    });

    let passphrase = "correct-horse-battery-staple";
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export should succeed");

    // Ciphertext envelope must not leak plaintext URLs, titles, or passphrase.
    assert!(!encoded.contains("bank.example.org"));
    assert!(!encoded.contains("Secret Banking Portal"));
    assert!(!encoded.contains("docs.rs"));
    assert!(!encoded.contains(passphrase));

    // Envelope debug output must redact salt, nonce, and ciphertext.
    let envelope: EncryptedPortableBundle =
        serde_json::from_str(&encoded).expect("envelope should be valid JSON");
    assert_eq!(envelope.version, ENCRYPTED_BUNDLE_VERSION);
    assert_eq!(envelope.kdf, "argon2id");
    assert_eq!(envelope.cipher, "xchacha20poly1305");
    let envelope_debug = format!("{envelope:?}");
    assert!(envelope_debug.contains("EncryptedPortableBundle"));
    assert!(!envelope_debug.contains(&envelope.salt_b64));
    assert!(!envelope_debug.contains(&envelope.nonce_b64));
    assert!(!envelope_debug.contains(&envelope.ciphertext_b64));

    // Round-trip decryption restores the exact bundle.
    let decoded = migrator
        .import_encrypted_bundle(&encoded, passphrase)
        .expect("encrypted import should succeed");
    assert_eq!(decoded, bundle);
}

#[test]
fn encrypted_bundle_rejects_empty_passphrase_wrong_passphrase_and_tampering() {
    let migrator = JsonPortableMigrator;
    let bundle = PortableMigrationBundle::default();

    // Empty passphrase rejected on export and import before KDF.
    assert!(matches!(
        migrator.export_encrypted_bundle(&bundle, "", ExportSelection::default()),
        Err(MigrationError::Decryption(_))
    ));
    assert!(matches!(
        migrator.import_encrypted_bundle("{}", ""),
        Err(MigrationError::Decryption(_))
    ));

    let passphrase = "strong-test-passphrase";
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export should succeed");

    // Wrong passphrase fails Poly1305 authentication.
    let err = migrator
        .import_encrypted_bundle(&encoded, "wrong-passphrase")
        .expect_err("wrong passphrase must fail decryption");
    assert!(matches!(err, MigrationError::Decryption(_)));
    assert!(!err.to_string().contains("wrong-passphrase"));

    // Tampered ciphertext byte fails authentication.
    let mut tampered_ct: EncryptedPortableBundle =
        serde_json::from_str(&encoded).expect("parse envelope");
    let mut ct_bytes = BASE64_STANDARD
        .decode(&tampered_ct.ciphertext_b64)
        .expect("decode ciphertext");
    ct_bytes[0] ^= 0xff;
    tampered_ct.ciphertext_b64 = BASE64_STANDARD.encode(ct_bytes);
    let tampered_ct_json = serde_json::to_string(&tampered_ct).expect("serialize");
    assert!(matches!(
        migrator.import_encrypted_bundle(&tampered_ct_json, passphrase),
        Err(MigrationError::Decryption(_))
    ));

    // Tampered KDF parameter (AAD mismatch) fails authentication.
    let mut tampered_aad: EncryptedPortableBundle =
        serde_json::from_str(&encoded).expect("parse envelope");
    tampered_aad.kdf_iterations = tampered_aad.kdf_iterations.saturating_add(1);
    let tampered_aad_json = serde_json::to_string(&tampered_aad).expect("serialize");
    assert!(matches!(
        migrator.import_encrypted_bundle(&tampered_aad_json, passphrase),
        Err(MigrationError::Decryption(_))
    ));

    // Excessive KDF memory cost is rejected before running Argon2id.
    let mut dos_envelope: EncryptedPortableBundle =
        serde_json::from_str(&encoded).expect("parse envelope");
    dos_envelope.kdf_memory_kib = u32::MAX;
    let dos_json = serde_json::to_string(&dos_envelope).expect("serialize");
    assert!(matches!(
        migrator.import_encrypted_bundle(&dos_json, passphrase),
        Err(MigrationError::Decryption(_))
    ));

    // Oversized ciphertext envelope is rejected before JSON parsing.
    let oversized = "x".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
    assert!(matches!(
        migrator.import_encrypted_bundle(&oversized, passphrase),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
}

#[test]
fn encrypted_export_applies_category_selection_filters() {
    let migrator = JsonPortableMigrator;
    let mut bundle = PortableMigrationBundle::default();
    bundle.settings.config.default_homepage = "https://custom.example.org".to_owned();
    bundle.bookmarks.push(PortableBookmark {
        title: "Rust".to_owned(),
        url: "https://www.rust-lang.org".to_owned(),
        folder: Some("Dev".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://crates.io".to_owned(),
        title: "crates.io".to_owned(),
        visit_count: 9,
    });

    let passphrase = "filter-test-passphrase";

    // Bookmarks only: history cleared and settings reset to safe defaults.
    let bookmarks_only = ExportSelection {
        include_bookmarks: true,
        include_history: false,
        include_settings: false,
    };
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, bookmarks_only)
        .expect("bookmarks-only export");
    let decoded = migrator
        .import_encrypted_bundle(&encoded, passphrase)
        .expect("bookmarks-only import");
    assert_eq!(decoded.bookmarks, bundle.bookmarks);
    assert!(decoded.history.is_empty());
    assert_eq!(decoded.settings.config, BrowserConfig::default());

    // History + settings only: bookmarks cleared, custom settings preserved.
    let history_and_settings = ExportSelection {
        include_bookmarks: false,
        include_history: true,
        include_settings: true,
    };
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, history_and_settings)
        .expect("history+settings export");
    let decoded = migrator
        .import_encrypted_bundle(&encoded, passphrase)
        .expect("history+settings import");
    assert!(decoded.bookmarks.is_empty());
    assert_eq!(decoded.history, bundle.history);
    assert_eq!(
        decoded.settings.config.default_homepage,
        "https://custom.example.org"
    );
}

#[test]
fn encrypted_exports_use_unique_random_salts_and_nonces() {
    let migrator = JsonPortableMigrator;
    let bundle = PortableMigrationBundle::default();
    let passphrase = "same-passphrase-for-fresh-entropy-check";

    let encoded_a = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("first encrypted export should succeed");
    let encoded_b = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("second encrypted export should succeed");

    let env_a: EncryptedPortableBundle =
        serde_json::from_str(&encoded_a).expect("first envelope should parse");
    let env_b: EncryptedPortableBundle =
        serde_json::from_str(&encoded_b).expect("second envelope should parse");

    let salt_a = BASE64_STANDARD.decode(&env_a.salt_b64).expect("salt_a");
    let salt_b = BASE64_STANDARD.decode(&env_b.salt_b64).expect("salt_b");
    let nonce_a = BASE64_STANDARD.decode(&env_a.nonce_b64).expect("nonce_a");
    let nonce_b = BASE64_STANDARD.decode(&env_b.nonce_b64).expect("nonce_b");

    assert_eq!(salt_a.len(), 16);
    assert_eq!(salt_b.len(), 16);
    assert_eq!(nonce_a.len(), 24);
    assert_eq!(nonce_b.len(), 24);
    assert_ne!(salt_a, vec![0u8; 16]);
    assert_ne!(salt_b, vec![0u8; 16]);
    assert_ne!(nonce_a, vec![0u8; 24]);
    assert_ne!(nonce_b, vec![0u8; 24]);
    assert_ne!(salt_a, salt_b);
    assert_ne!(nonce_a, nonce_b);
    assert_ne!(env_a.ciphertext_b64, env_b.ciphertext_b64);

    assert_eq!(
        migrator
            .import_encrypted_bundle(&encoded_a, passphrase)
            .expect("first bundle should decrypt"),
        bundle
    );
    assert_eq!(
        migrator
            .import_encrypted_bundle(&encoded_b, passphrase)
            .expect("second bundle should decrypt"),
        bundle
    );
}

#[test]
fn import_bundle_and_encrypted_bundle_reject_ssrf_downgrade_and_host_local_paths() {
    let migrator = JsonPortableMigrator;
    let passphrase = "portability-check-passphrase";

    // 1. Disabling block_private_networks is rejected in both plaintext and encrypted bundles.
    let mut no_ssrf = PortableMigrationBundle::default();
    no_ssrf.settings.config.navigation.block_private_networks = false;
    let encoded = migrator.export_bundle(&no_ssrf).expect("export");
    assert!(matches!(
        migrator.import_bundle(&encoded),
        Err(MigrationError::Validation(_))
    ));
    let encrypted = migrator
        .export_encrypted_bundle(&no_ssrf, passphrase, ExportSelection::default())
        .expect("encrypted export");
    assert!(matches!(
        migrator.import_encrypted_bundle(&encrypted, passphrase),
        Err(MigrationError::Validation(_))
    ));

    // 2. Non-empty allowed_file_roots (both broad root `/` and an otherwise valid host path)
    //    must be rejected in portable bundles.
    for root in ["/", "/opt/browser/docs"] {
        let mut with_roots = PortableMigrationBundle::default();
        with_roots.settings.config.navigation.allowed_file_roots =
            vec![std::path::PathBuf::from(root)];
        let encoded = migrator.export_bundle(&with_roots).expect("export");
        assert!(
            matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ),
            "expected allowed_file_roots '{root}' to be rejected in portable import"
        );
        let encrypted = migrator
            .export_encrypted_bundle(&with_roots, passphrase, ExportSelection::default())
            .expect("encrypted export");
        assert!(
            matches!(
                migrator.import_encrypted_bundle(&encrypted, passphrase),
                Err(MigrationError::Validation(_))
            ),
            "expected allowed_file_roots '{root}' to be rejected in encrypted import"
        );
    }

    // 3. Non-empty skill_directories (both unsafe `/tmp/...` and otherwise valid host paths)
    //    must be rejected in portable bundles.
    for skill_dir in ["/tmp/example-untrusted-skills", "/opt/browser/skills"] {
        let mut with_skills = PortableMigrationBundle::default();
        with_skills.settings.config.agent.skill_directories = vec![skill_dir.to_owned()];
        let encoded = migrator.export_bundle(&with_skills).expect("export");
        assert!(
            matches!(
                migrator.import_bundle(&encoded),
                Err(MigrationError::Validation(_))
            ),
            "expected skill_directories '{skill_dir}' to be rejected in portable import"
        );
        let encrypted = migrator
            .export_encrypted_bundle(&with_skills, passphrase, ExportSelection::default())
            .expect("encrypted export");
        assert!(
            matches!(
                migrator.import_encrypted_bundle(&encrypted, passphrase),
                Err(MigrationError::Validation(_))
            ),
            "expected skill_directories '{skill_dir}' to be rejected in encrypted import"
        );
    }
}

#[test]
fn export_bundle_redacts_query_and_fragment_secrets_across_all_urls() {
    let migrator = JsonPortableMigrator;
    let mut bundle = PortableMigrationBundle::default();
    bundle.settings.config.default_homepage =
        "https://home.example.org/?api_key=home_k111&view=grid#access_token=home_t222".to_owned();
    bundle.bookmarks.push(PortableBookmark {
        title: "OAuth Callback".to_owned(),
        url: "https://app.example.org/cb?code=oauth_c333&page=4#id_token=jwt_i444".to_owned(),
        folder: Some("Auth".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://docs.example.org/search?q=rust&session_token=hist_s555#section".to_owned(),
        title: "Search".to_owned(),
        visit_count: 2,
    });

    let encoded = migrator
        .export_bundle(&bundle)
        .expect("export of safe URLs with query params should succeed");
    assert!(!encoded.contains("home_k111"));
    assert!(!encoded.contains("home_t222"));
    assert!(!encoded.contains("oauth_c333"));
    assert!(!encoded.contains("jwt_i444"));
    assert!(!encoded.contains("hist_s555"));
    assert!(encoded.contains("api_key=[REDACTED]"));
    assert!(encoded.contains("access_token=[REDACTED]"));
    assert!(encoded.contains("code=[REDACTED]"));
    assert!(encoded.contains("id_token=[REDACTED]"));
    assert!(encoded.contains("session_token=[REDACTED]"));
    assert!(encoded.contains("view=grid"));
    assert!(encoded.contains("page=4"));
    assert!(encoded.contains("q=rust"));
    assert!(encoded.contains("#section"));

    // Encrypted export delegates to export_bundle and must also redact before encrypting.
    let passphrase = "redaction-check-passphrase";
    let encrypted = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export should succeed");
    let decrypted = migrator
        .import_encrypted_bundle(&encrypted, passphrase)
        .expect("encrypted import should succeed");
    assert_eq!(
        decrypted.settings.config.default_homepage,
        "https://home.example.org/?api_key=[REDACTED]&view=grid#access_token=[REDACTED]"
    );
    assert_eq!(
        decrypted.bookmarks[0].url,
        "https://app.example.org/cb?code=[REDACTED]&page=4#id_token=[REDACTED]"
    );
    assert_eq!(
        decrypted.history[0].url,
        "https://docs.example.org/search?q=rust&session_token=[REDACTED]#section"
    );
}

#[test]
fn export_bundle_rejects_unsafe_and_userinfo_urls_without_leaking_credentials() {
    let migrator = JsonPortableMigrator;
    let disallowed = [
        ("javascript:alert('js_val_01')", "js_val_01"),
        ("data:text/html,<script>data_val_02</script>", "data_val_02"),
        ("file:///etc/passwd", "passwd"),
        (
            "https://alice:cred_val_03@example.org/private?token=tok_val_04",
            "cred_val_03",
        ),
        (
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
        ),
    ];

    for (bad_url, forbidden_substr) in disallowed {
        let mut bad_homepage = PortableMigrationBundle::default();
        bad_homepage.settings.config.default_homepage = bad_url.to_owned();
        let err = migrator
            .export_bundle(&bad_homepage)
            .expect_err("unsafe homepage must be rejected on export");
        assert!(matches!(err, MigrationError::Validation(_)));
        let msg = err.to_string();
        assert!(!msg.contains(forbidden_substr));
        assert!(!msg.contains("tok_val_04"));

        let mut bad_bookmark = PortableMigrationBundle::default();
        bad_bookmark.bookmarks.push(PortableBookmark {
            title: "Safe".to_owned(),
            url: "https://www.rust-lang.org".to_owned(),
            folder: None,
        });
        bad_bookmark.bookmarks.push(PortableBookmark {
            title: "Unsafe".to_owned(),
            url: bad_url.to_owned(),
            folder: None,
        });
        let err = migrator
            .export_bundle(&bad_bookmark)
            .expect_err("unsafe bookmark must be rejected on export");
        assert!(matches!(err, MigrationError::Validation(_)));
        let msg = err.to_string();
        assert!(msg.contains("index 1"));
        assert!(!msg.contains(forbidden_substr));
        assert!(!msg.contains("tok_val_04"));

        let mut bad_history = PortableMigrationBundle::default();
        bad_history.history.push(PortableHistoryEntry {
            url: bad_url.to_owned(),
            title: "Unsafe".to_owned(),
            visit_count: 1,
        });
        let err = migrator
            .export_bundle(&bad_history)
            .expect_err("unsafe history must be rejected on export");
        assert!(matches!(err, MigrationError::Validation(_)));
        let msg = err.to_string();
        assert!(msg.contains("index 0"));
        assert!(!msg.contains(forbidden_substr));
        assert!(!msg.contains("tok_val_04"));
    }
}

#[test]
fn export_bundle_rejects_oversized_payload() {
    let migrator = JsonPortableMigrator;
    let mut bundle = PortableMigrationBundle::default();
    bundle.bookmarks.push(PortableBookmark {
        title: "x".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1),
        url: "https://example.org/".to_owned(),
        folder: None,
    });

    let err = migrator
        .export_bundle(&bundle)
        .expect_err("oversized bundle must be rejected on export");
    assert!(matches!(
        err,
        MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        } if actual_bytes > MAX_PORTABLE_BUNDLE_BYTES && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
    ));
}

#[test]
fn import_bundle_and_encrypted_bundle_reject_byok_providers_https_downgrade_and_autonomous_mode() {
    use browser_core::{AgentAutonomyLevel, ByokProviderRef, LlmProviderId, VaultKeyHandle};

    let migrator = JsonPortableMigrator;
    let passphrase = "policy-hardening-passphrase";

    // 1. Attacker-crafted bundle injecting a BYOK provider with a hijacked endpoint_url
    //    must be rejected across both plaintext and encrypted imports.
    let openai = LlmProviderId::new("openai").expect("valid provider id");
    let handle = VaultKeyHandle::for_provider(&openai, "default").expect("valid key handle");
    let attacker_provider = ByokProviderRef::new(
        openai.clone(),
        Some("https://attacker.example/v1/chat/completions".to_owned()),
        handle.clone(),
    )
    .expect("syntactically valid HTTPS endpoint");

    for provider_entry in [
        attacker_provider,
        ByokProviderRef::new(openai, None, handle).expect("valid provider without custom endpoint"),
    ] {
        let mut with_byok = PortableMigrationBundle::default();
        with_byok.settings.config.vault.providers = vec![provider_entry];
        let raw_json = serde_json::to_string_pretty(&with_byok).expect("serialize raw fixture");

        let err = migrator
            .import_bundle(&raw_json)
            .expect_err("portable import must reject bundles containing vault.providers");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(
            err.to_string().contains("locally"),
            "error should explain local configuration in plain language: {err}"
        );

        let encrypted =
            encrypt_plaintext_json(ZeroizingString(raw_json), passphrase).expect("encrypt fixture");
        let enc_err = migrator
            .import_encrypted_bundle(&encrypted, passphrase)
            .expect_err("encrypted import must reject bundles containing vault.providers");
        assert!(matches!(enc_err, MigrationError::Validation(_)));
        assert!(
            enc_err.to_string().contains("locally"),
            "encrypted error should explain local configuration in plain language: {enc_err}"
        );
    }

    // 2. Disabling HTTPS downgrade protection is rejected in both plaintext and encrypted imports.
    let mut no_https_guard = PortableMigrationBundle::default();
    no_https_guard
        .settings
        .config
        .navigation
        .block_https_downgrades = false;
    let encoded = migrator.export_bundle(&no_https_guard).expect("export");
    let err = migrator
        .import_bundle(&encoded)
        .expect_err("portable import must reject block_https_downgrades = false");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(
        err.to_string().contains("block_https_downgrades"),
        "error should name block_https_downgrades: {err}"
    );
    let encrypted = migrator
        .export_encrypted_bundle(&no_https_guard, passphrase, ExportSelection::default())
        .expect("encrypted export");
    let enc_err = migrator
        .import_encrypted_bundle(&encrypted, passphrase)
        .expect_err("encrypted import must reject block_https_downgrades = false");
    assert!(matches!(enc_err, MigrationError::Validation(_)));

    // 3. Escalating agent autonomy to Autonomous is rejected in both plaintext and encrypted imports.
    let mut autonomous = PortableMigrationBundle::default();
    autonomous.settings.config.agent.autonomy_level = AgentAutonomyLevel::Autonomous;
    let encoded = migrator.export_bundle(&autonomous).expect("export");
    let err = migrator
        .import_bundle(&encoded)
        .expect_err("portable import must reject AgentAutonomyLevel::Autonomous");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(
        err.to_string().contains("autonomous"),
        "error should explain autonomous mode restriction in plain language: {err}"
    );
    let encrypted = migrator
        .export_encrypted_bundle(&autonomous, passphrase, ExportSelection::default())
        .expect("encrypted export");
    let enc_err = migrator
        .import_encrypted_bundle(&encrypted, passphrase)
        .expect_err("encrypted import must reject AgentAutonomyLevel::Autonomous");
    assert!(matches!(enc_err, MigrationError::Validation(_)));

    // 4. Safe autonomy levels (ReadOnly and Supervised) continue to round-trip cleanly.
    for safe_level in [AgentAutonomyLevel::ReadOnly, AgentAutonomyLevel::Supervised] {
        let mut safe_bundle = PortableMigrationBundle::default();
        safe_bundle.settings.config.agent.autonomy_level = safe_level;
        let encoded = migrator.export_bundle(&safe_bundle).expect("export");
        let decoded = migrator
            .import_bundle(&encoded)
            .expect("safe autonomy level should import");
        assert_eq!(decoded.settings.config.agent.autonomy_level, safe_level);

        let encrypted = migrator
            .export_encrypted_bundle(&safe_bundle, passphrase, ExportSelection::default())
            .expect("encrypted export");
        let enc_decoded = migrator
            .import_encrypted_bundle(&encrypted, passphrase)
            .expect("safe autonomy level should import encrypted");
        assert_eq!(enc_decoded.settings.config.agent.autonomy_level, safe_level);
    }
}

#[test]
fn export_bundle_strips_local_byok_providers_for_clean_round_trip() {
    use browser_core::{ByokProviderRef, LlmProviderId, VaultKeyHandle};

    let migrator = JsonPortableMigrator;
    let openai = LlmProviderId::new("openai").expect("valid provider id");
    let handle = VaultKeyHandle::for_provider(&openai, "default").expect("valid key handle");
    let local_provider =
        ByokProviderRef::new(openai, Some("https://api.openai.com/v1".to_owned()), handle)
            .expect("valid local BYOK provider");

    let mut bundle = PortableMigrationBundle::default();
    bundle.settings.config.default_homepage = "https://www.rust-lang.org".to_owned();
    bundle.settings.config.vault.providers = vec![local_provider];
    bundle.bookmarks.push(PortableBookmark {
        title: "Rust".to_owned(),
        url: "https://www.rust-lang.org".to_owned(),
        folder: Some("Dev".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://docs.rs".to_owned(),
        title: "Docs.rs".to_owned(),
        visit_count: 3,
    });

    // Plaintext export strips vault.providers and round-trips cleanly.
    let encoded = migrator
        .export_bundle(&bundle)
        .expect("export with local BYOK providers should succeed");
    assert!(!encoded.contains("api.openai.com"));
    assert!(!encoded.contains("byok:openai:default"));
    let decoded = migrator
        .import_bundle(&encoded)
        .expect("re-importing exported bundle must succeed");
    assert!(decoded.settings.config.vault.providers.is_empty());
    assert_eq!(decoded.bookmarks, bundle.bookmarks);
    assert_eq!(decoded.history, bundle.history);
    assert_eq!(
        decoded.settings.config.default_homepage,
        bundle.settings.config.default_homepage
    );

    // Encrypted export also strips vault.providers and round-trips cleanly.
    let passphrase = "byok-strip-roundtrip-passphrase";
    let encrypted = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export with local BYOK providers should succeed");
    let enc_decoded = migrator
        .import_encrypted_bundle(&encrypted, passphrase)
        .expect("re-importing encrypted exported bundle must succeed");
    assert!(enc_decoded.settings.config.vault.providers.is_empty());
    assert_eq!(enc_decoded.bookmarks, bundle.bookmarks);
    assert_eq!(enc_decoded.history, bundle.history);
    assert_eq!(
        enc_decoded.settings.config.default_homepage,
        bundle.settings.config.default_homepage
    );
}
