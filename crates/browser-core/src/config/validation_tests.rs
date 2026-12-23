use crate::error::CoreError;

use super::*;

#[test]
fn default_config_and_public_urls_validate() {
    BrowserConfig::default()
        .validate()
        .expect("default config should validate");

    for valid_url in [
        "about:blank",
        "  about:blank  ",
        "ABOUT:BLANK",
        "https://example.org",
        "http://example.org/path?query=1#frag",
        "HTTPS://www.rust-lang.org:443/tools/install",
        "  https://docs.rs/browser-core  ",
        "https://93.184.216.34/",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "https://[::ffff:93.184.216.34]/",
    ] {
        let cfg = BrowserConfig {
            default_homepage: valid_url.to_owned(),
            ..BrowserConfig::default()
        };
        let toml = cfg.to_toml().expect("serialize");
        assert!(
            BrowserConfig::from_toml(&toml).is_ok(),
            "expected '{valid_url}' to be accepted"
        );
    }
}

#[test]
fn from_toml_rejects_disallowed_schemes_and_private_hosts() {
    let malicious_urls = [
        "",
        "   ",
        "file:///etc/passwd",
        "FILE:///etc/passwd",
        "  file:///etc/passwd  ",
        "javascript:alert(1)",
        "JavaScript:alert(1)",
        "  JavaScript:alert(1)  ",
        "data:text/html,<script>alert(1)</script>",
        "DATA:text/html,hi",
        "ftp://example.org/file",
        "http://localhost/admin",
        "https://LOCALHOST:8080/",
        "https://localhost./",
        "https://sub.localhost/",
        "http://127.0.0.1/",
        "http://127.0.0.1:8080/metrics",
        "  http://127.0.0.1/  ",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        "http://0.0.0.0/",
        "http://[::1]/",
        "http://[::1]:8080/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::ffff:192.168.1.1]/",
        "http://[::127.0.0.1]/",
        "http://[fe80::1%25eth0]/",
        "http://example.com@127.0.0.1/",
        "http://127.0.0.1\\@example.com/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "https://example.org\r\nX-Injected: 1",
    ];

    for bad_url in malicious_urls {
        let cfg = BrowserConfig {
            default_homepage: bad_url.to_owned(),
            ..BrowserConfig::default()
        };
        let toml = cfg.to_toml().expect("serialize");
        let result = BrowserConfig::from_toml(&toml);
        assert!(
            matches!(result, Err(CoreError::ConfigError(_))),
            "expected '{bad_url}' to be rejected, got {result:?}"
        );
    }
}

#[test]
fn from_toml_rejects_circuit_breaker_out_of_bounds() {
    for invalid_repeats in [0, 21, 1000, u32::MAX] {
        let mut cfg = BrowserConfig::default();
        cfg.agent.circuit_breaker_max_repeats = invalid_repeats;
        let toml = cfg.to_toml().expect("serialize");
        let result = BrowserConfig::from_toml(&toml);
        assert!(
            matches!(result, Err(CoreError::ConfigError(_))),
            "expected circuit_breaker_max_repeats={invalid_repeats} to be rejected"
        );
    }

    for valid_repeats in [MIN_CIRCUIT_BREAKER_REPEATS, 3, MAX_CIRCUIT_BREAKER_REPEATS] {
        let mut cfg = BrowserConfig::default();
        cfg.agent.circuit_breaker_max_repeats = valid_repeats;
        let toml = cfg.to_toml().expect("serialize");
        assert!(
            BrowserConfig::from_toml(&toml).is_ok(),
            "expected circuit_breaker_max_repeats={valid_repeats} to be accepted"
        );
    }
}

#[test]
fn from_toml_rejects_disabled_security_flags() {
    let mut no_taint = BrowserConfig::default();
    no_taint.privacy.strict_taint_firewall = false;
    let toml = no_taint.to_toml().expect("serialize");
    assert!(matches!(
        BrowserConfig::from_toml(&toml),
        Err(CoreError::ConfigError(_))
    ));

    let mut no_sleep = BrowserConfig::default();
    no_sleep.agent.zero_token_sleep_enabled = false;
    let toml = no_sleep.to_toml().expect("serialize");
    assert!(matches!(
        BrowserConfig::from_toml(&toml),
        Err(CoreError::ConfigError(_))
    ));
}

#[test]
fn from_toml_rejects_unknown_autonomy_level_variant() {
    let invalid_toml = r#"
        execution_mode = "gui"
        default_homepage = "about:blank"

        [privacy]
        adblock_enabled = true
        strict_taint_firewall = true
        send_do_not_track = true

        [agent]
        circuit_breaker_max_repeats = 3
        zero_token_sleep_enabled = true
        incremental_semantic_diff = true
        autonomy_level = "unrestricted_god_mode"
    "#;
    assert!(matches!(
        BrowserConfig::from_toml(invalid_toml),
        Err(CoreError::ConfigError(_))
    ));
}

#[test]
fn validate_rejects_empty_shortcut_key() {
    for empty_key in ["", "   ", "\t\n"] {
        let mut cfg = BrowserConfig::default();
        cfg.shortcuts.insert(
            "focus_url_bar".to_owned(),
            ShortcutBindingConfig {
                key: empty_key.to_owned(),
                ctrl: true,
                alt: false,
                shift: false,
                meta: false,
                enabled: true,
            },
        );
        let toml = cfg.to_toml().expect("serialize");
        assert!(
            matches!(
                BrowserConfig::from_toml(&toml),
                Err(CoreError::ConfigError(_))
            ),
            "expected empty shortcut key '{empty_key}' to be rejected"
        );
    }
}

#[test]
fn validate_bcp47_tag_accepts_valid_and_rejects_invalid_tags() {
    for valid in [
        "en",
        "en-US",
        "fr-CA",
        "zh-Hant-TW",
        "es-419",
        "de-CH-1996",
        "fil-PH",
        "sr-Cyrl-RS",
        "en-US-x-twain",
    ] {
        assert!(
            validate_bcp47_tag(valid),
            "expected BCP 47 tag '{valid}' to be valid"
        );
    }

    let over_64 = format!("en-{}", "a".repeat(62));
    for invalid in [
        "",
        " ",
        "e",
        "engl",
        "12",
        "12-US",
        "-en",
        "en-",
        "en--US",
        "en_US",
        "en US",
        "en-123456789",
        "en-US!",
        "éé-FR",
        over_64.as_str(),
    ] {
        assert!(
            !validate_bcp47_tag(invalid),
            "expected BCP 47 tag '{invalid}' to be rejected"
        );
    }
}

#[test]
fn toml_round_trip_preserves_reduced_motion_and_ui_language_and_rejects_invalid_tags() {
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.prefers_reduced_motion = true;
    cfg.accessibility.ui_language = "zh-Hant-TW".to_owned();

    let serialized = cfg.to_toml().expect("config should serialize");
    let parsed = BrowserConfig::from_toml(&serialized).expect("config should parse");
    assert_eq!(parsed, cfg);
    assert!(parsed.accessibility.prefers_reduced_motion);
    assert_eq!(parsed.accessibility.ui_language, "zh-Hant-TW");

    for bad_tag in ["", "e", "en_US", "en--US", "-en", "en-", "en-123456789"] {
        let mut bad_cfg = BrowserConfig::default();
        bad_cfg.accessibility.ui_language = bad_tag.to_owned();
        assert!(
            matches!(bad_cfg.validate(), Err(CoreError::ConfigError(_))),
            "expected validate() to reject ui_language '{bad_tag}'"
        );
        let toml = bad_cfg.to_toml().expect("serialize");
        assert!(
            matches!(
                BrowserConfig::from_toml(&toml),
                Err(CoreError::ConfigError(_))
            ),
            "expected from_toml() to reject ui_language '{bad_tag}'"
        );
    }
}

#[test]
fn from_toml_rejects_unsafe_or_non_https_vault_endpoint_urls() {
    for bad_url in [
        "http://api.openai.com/v1",
        "about:blank",
        "file:///etc/passwd",
        "https://127.0.0.1/v1",
        "https://localhost/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/v1",
        "https://[::1]/v1",
    ] {
        let toml = format!(
            r#"
            execution_mode = "gui"
            default_homepage = "about:blank"

            [privacy]
            adblock_enabled = false
            strict_taint_firewall = true
            send_do_not_track = false

            [agent]
            circuit_breaker_max_repeats = 3
            zero_token_sleep_enabled = true
            incremental_semantic_diff = true

            [[vault.providers]]
            provider = "openai"
            endpoint_url = "{bad_url}"
            key_handle = "byok:openai:default"
            "#
        );
        assert!(
            matches!(
                BrowserConfig::from_toml(&toml),
                Err(CoreError::ConfigError(_))
            ),
            "expected vault endpoint '{bad_url}' to be rejected"
        );
    }
}

#[test]
fn from_toml_and_file_load_reject_unsafe_navigation_and_skill_directories() {
    // Disabling block_private_networks must fail closed.
    let disabled_ssrf = r#"
schema_version = 1
execution_mode = "headless"
default_homepage = "about:blank"

[navigation]
block_private_networks = false
"#;
    assert!(matches!(
        BrowserConfig::from_toml(disabled_ssrf),
        Err(CoreError::ConfigError(_))
    ));

    // Broad root or traversal in allowed_file_roots must fail closed.
    for bad_root in ["/", "C:/", "../escape", "", "/opt/docs/../etc"] {
        let mut cfg = BrowserConfig::default();
        cfg.navigation.allowed_file_roots = vec![std::path::PathBuf::from(bad_root)];
        assert!(
            matches!(cfg.validate(), Err(CoreError::ConfigError(_))),
            "expected allowed_file_roots '{bad_root}' to fail validate()"
        );
        let toml = cfg.to_toml().expect("serialize");
        assert!(
            matches!(
                BrowserConfig::from_toml(&toml),
                Err(CoreError::ConfigError(_))
            ),
            "expected allowed_file_roots '{bad_root}' to fail from_toml()"
        );
    }

    // Unsafe skill_directories (empty, NUL, traversal, root, /tmp) must fail closed
    // and redact raw path details.
    for bad_skill_dir in [
        "",
        "   ",
        "/",
        "C:/",
        "../untrusted-skills",
        "/opt/skills/../etc",
        "/tmp",
        "/tmp/example-untrusted-skills",
        "/var/tmp/secret-skills",
        "/opt/skills\0injected",
    ] {
        let mut cfg = BrowserConfig::default();
        cfg.agent.skill_directories = vec![bad_skill_dir.to_owned()];
        let err = cfg
            .validate()
            .expect_err(&format!("expected skill_dir '{bad_skill_dir}' to fail"));
        assert!(matches!(err, CoreError::ConfigError(_)));
        let msg = err.to_string();
        assert!(
            !msg.contains("example-untrusted-skills")
                && !msg.contains("secret-skills")
                && !msg.contains("injected"),
            "config error must not leak raw skill directory path: {msg}"
        );
    }

    // Tampered config.toml on disk fails closed via load_or_migrate_file.
    let temp_root = std::env::temp_dir().join(format!(
        "rust_browser_tampered_config_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&temp_root);
    std::fs::create_dir_all(&temp_root).expect("create temp dir");
    let cfg_path = temp_root.join("config.toml");
    std::fs::write(
        &cfg_path,
        r#"
schema_version = 1
execution_mode = "headless"
default_homepage = "about:blank"

[navigation]
block_private_networks = false
allowed_file_roots = ["/"]

[agent]
skill_directories = ["/tmp/example-untrusted-skills"]
"#,
    )
    .expect("write tampered config.toml");

    assert!(matches!(
        BrowserConfig::load_or_migrate_file(&cfg_path),
        Err(CoreError::ConfigError(_))
    ));

    let _ = std::fs::remove_dir_all(&temp_root);
}

#[cfg(unix)]
#[test]
fn validate_rejects_symlink_and_world_writable_skill_directories() {
    use std::os::unix::fs::PermissionsExt;

    // Create a test directory outside /tmp (under target/ or current dir) so we can test
    // world-writable permission bits and symlinks independently of /tmp rejection.
    let base = std::env::current_dir()
        .expect("cwd")
        .join("target")
        .join(format!("skill_dir_validation_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let safe_dir = base.join("safe");
    let world_writable_dir = base.join("world_writable");
    let symlink_dir = base.join("symlink_skills");
    std::fs::create_dir_all(&safe_dir).expect("create safe dir");
    std::fs::create_dir_all(&world_writable_dir).expect("create world writable dir");
    std::fs::set_permissions(&world_writable_dir, std::fs::Permissions::from_mode(0o777))
        .expect("chmod 0777");
    std::os::unix::fs::symlink(&safe_dir, &symlink_dir).expect("create symlink");

    let mut ok_cfg = BrowserConfig::default();
    ok_cfg.agent.skill_directories = vec![safe_dir.to_string_lossy().into_owned()];
    ok_cfg
        .validate()
        .expect("non-world-writable real directory should validate");

    let mut ww_cfg = BrowserConfig::default();
    ww_cfg.agent.skill_directories = vec![world_writable_dir.to_string_lossy().into_owned()];
    assert!(matches!(ww_cfg.validate(), Err(CoreError::ConfigError(_))));

    let mut link_cfg = BrowserConfig::default();
    link_cfg.agent.skill_directories = vec![symlink_dir.to_string_lossy().into_owned()];
    assert!(matches!(
        link_cfg.validate(),
        Err(CoreError::ConfigError(_))
    ));

    let _ = std::fs::remove_dir_all(&base);
}
