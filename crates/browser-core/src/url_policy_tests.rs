use super::*;

#[test]
fn default_policy_allows_public_http_https_and_about_blank() {
    let policy = NavigationPolicy::default();

    assert_eq!(
        policy.validate_url("about:blank").unwrap().as_str(),
        "about:blank"
    );
    assert_eq!(
        policy.validate_url("  ABOUT:BLANK  ").unwrap().as_str(),
        "about:blank"
    );

    for url in [
        "https://example.org",
        "http://example.org/path?query=1#frag",
        "HTTPS://www.rust-lang.org:443/tools/install",
        "https://93.184.216.34/",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "https://[::ffff:93.184.216.34]/",
    ] {
        assert!(
            policy.validate_url(url).is_ok(),
            "expected public URL '{url}' to be allowed"
        );
    }
}

#[test]
fn default_policy_blocks_ssrf_private_networks_and_dangerous_schemes() {
    let policy = NavigationPolicy::default();

    let forbidden = [
        "",
        "   ",
        "file:///etc/passwd",
        "file:///tmp/ssrf-marker",
        "FILE:///etc/passwd",
        "javascript:void(0)",
        "JavaScript:alert(1)",
        "data:text/html,test",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.org/file",
        "http://localhost/admin",
        "http://sub.localhost/",
        "http://printer.local/",
        "http://metadata.google.internal/",
        "http://ip6-localhost/",
        "http://127.0.0.1/",
        "http://127.0.0.1:1/ssrf-marker",
        "http://169.254.169.254/ssrf-marker",
        "http://10.0.0.1/ssrf-marker",
        "http://172.16.0.1/",
        "http://172.31.255.254/",
        "http://192.168.1.1/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://[::1]/ssrf-marker",
        "http://[::]/",
        "http://[fc00::1]/",
        "http://[fd12:3456::1]/",
        "http://[fe80::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[::ffff:192.168.1.1]/",
        "http://[::127.0.0.1]/",
        "http://example.com@127.0.0.1/",
        "http://user:pass@example.org/",
        "http://127.0.0.1\\@example.com/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "https://example.org/has space",
        "https://example.org\r\nX-Injected: 1",
    ];

    for url in forbidden {
        let err = policy
            .validate_url(url)
            .expect_err(&format!("expected '{url}' to be blocked"));
        assert!(
            matches!(err, CoreError::NavigationBlocked(_)),
            "expected NavigationBlocked for '{url}', got {err:?}"
        );
        // Ensure sensitive URL payloads are not echoed in the error message.
        let msg = err.to_string();
        assert!(
            !msg.contains("169.254.169.254") && !msg.contains("user:pass"),
            "error message must not leak sensitive internal URLs or credentials: {msg}"
        );
    }
}

#[test]
fn resolved_ip_hook_blocks_private_and_allows_public_ips() {
    let policy = NavigationPolicy::default();

    for blocked_ip in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fc00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
    ] {
        assert!(
            matches!(
                policy.validate_resolved_ip(&blocked_ip),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected resolved IP {blocked_ip} to be blocked"
        );
    }

    for allowed_ip in [
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        IpAddr::V6("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap()),
        IpAddr::V6("::ffff:93.184.216.34".parse().unwrap()),
    ] {
        assert!(
            policy.validate_resolved_ip(&allowed_ip).is_ok(),
            "expected public IP {allowed_ip} to be allowed"
        );
    }
}

#[test]
fn ipv6_transition_and_special_purpose_prefixes_are_blocked_while_public_unicast_is_allowed() {
    let policy = NavigationPolicy::default();

    let blocked_urls = [
        // RFC 6052 well-known NAT64 (64:ff9b::/96) embedding forbidden IPv4
        "http://[64:ff9b::127.0.0.1]/ssrf-marker",
        "http://[64:ff9b::169.254.169.254]/ssrf-marker",
        "http://[64:ff9b::10.0.0.1]/ssrf-marker",
        "http://[64:ff9b::100.64.0.1]/ssrf-marker",
        // RFC 8215 local-use NAT64 (64:ff9b:1::/48) blocked unconditionally
        "http://[64:ff9b:1::127.0.0.1]/ssrf-marker",
        "http://[64:ff9b:1::93.184.216.34]/ssrf-marker",
        // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96) embedding forbidden IPv4
        "http://[::ffff:0:127.0.0.1]/ssrf-marker",
        "http://[::ffff:0:169.254.169.254]/ssrf-marker",
        // RFC 3056 6to4 (2002::/16) embedding forbidden IPv4
        "http://[2002:7f00:0001::1]/ssrf-marker",
        "http://[2002:a9fe:a9fe::1]/ssrf-marker",
        "http://[2002:0a00:0001::1]/ssrf-marker",
        // RFC 4380 Teredo (2001::/32) blocked unconditionally
        "http://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/ssrf-marker",
        // Non-globally-routable special-purpose ranges
        "http://[100::1]/ssrf-marker",
        "http://[2001:db8::1]/ssrf-marker",
        "http://[2001:2::1]/ssrf-marker",
        "http://[fec0::1]/ssrf-marker",
        "http://[feff::1]/ssrf-marker",
    ];

    for url in blocked_urls {
        let err = policy
            .validate_url(url)
            .expect_err(&format!("expected '{url}' to be blocked"));
        assert!(
            matches!(err, CoreError::NavigationBlocked(_)),
            "expected NavigationBlocked for '{url}', got {err:?}"
        );
        let msg = err.to_string();
        assert!(
            !msg.contains("ssrf-marker") && !msg.contains("64:ff9b"),
            "error message must not leak raw URL: {msg}"
        );
    }

    let blocked_ips = [
        "64:ff9b::127.0.0.1",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::127.0.0.1",
        "64:ff9b:1::93.184.216.34",
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        "100::1",
        "2001:db8::1",
        "2001:2::1",
        "fec0::1",
        "feff::1",
    ];

    for ip_str in blocked_ips {
        let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
        assert!(
            matches!(
                policy.validate_resolved_ip(&ip),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected resolved IPv6 {ip_str} to be blocked"
        );
    }

    // Public global unicast IPv6 and public IPv4-embedding transition addresses remain allowed.
    let allowed_urls = [
        "https://[2606:2800:220:1:248:1893:25c8:1946]/",
        "https://[2001:4860:4860::8888]/",
        "https://[64:ff9b::93.184.216.34]/",
        "https://[::ffff:0:93.184.216.34]/",
        "https://[2002:5db8:d822::1]/",
    ];

    for url in allowed_urls {
        assert!(
            policy.validate_url(url).is_ok(),
            "expected public IPv6 URL '{url}' to be allowed"
        );
    }

    for ip_str in [
        "2606:2800:220:1:248:1893:25c8:1946",
        "2001:4860:4860::8888",
        "64:ff9b::93.184.216.34",
        "::ffff:0:93.184.216.34",
        "2002:5db8:d822::1",
    ] {
        let ip: IpAddr = IpAddr::V6(ip_str.parse().unwrap());
        assert!(
            policy.validate_resolved_ip(&ip).is_ok(),
            "expected public IPv6 {ip_str} to be allowed"
        );
    }
}

fn path_to_file_url(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') {
        format!("file://{normalized}")
    } else {
        format!("file:///{normalized}")
    }
}

#[test]
fn allowlisted_file_roots_enforce_canonical_containment_and_block_traversal() {
    let base = std::env::temp_dir().join(format!(
        "rust_browser_url_policy_test_{}",
        std::process::id()
    ));
    let allowed_dir = base.join("allowed");
    let outside_dir = base.join("outside");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    std::fs::create_dir_all(&outside_dir).expect("create outside dir");

    let allowed_file = allowed_dir.join("index.html");
    let outside_file = outside_dir.join("secret.txt");
    std::fs::write(&allowed_file, "<h1>Safe</h1>").expect("write allowed file");
    std::fs::write(&outside_file, "secret").expect("write outside file");

    let policy = NavigationPolicy::default().with_allowed_file_roots(vec![allowed_dir.clone()]);

    // Direct file inside allowlisted root succeeds and produces an idempotent file:/// URL
    let ok_url = path_to_file_url(&allowed_file);
    let validated = policy
        .validate_url(&ok_url)
        .expect("expected allowlisted file URL to succeed");
    assert!(validated.as_str().starts_with("file:///"));
    assert_eq!(
        policy
            .validate_url(validated.as_str())
            .expect("validated file URL should be idempotent"),
        validated
    );

    // RFC 8089 file://localhost/... for an allowlisted local file succeeds
    let localhost_url = ok_url.replacen("file:///", "file://localhost/", 1);
    assert!(policy.validate_url(&localhost_url).is_ok());

    // Path traversal escaping allowlisted root is blocked
    let traversal_url = format!("{}/../outside/secret.txt", path_to_file_url(&allowed_dir));
    assert!(matches!(
        policy.validate_url(&traversal_url),
        Err(CoreError::NavigationBlocked(_))
    ));

    // Direct outside file is blocked
    let outside_url = path_to_file_url(&outside_file);
    assert!(matches!(
        policy.validate_url(&outside_url),
        Err(CoreError::NavigationBlocked(_))
    ));

    // Remote host, UNC network shares, and non-localhost authorities are blocked
    for blocked in [
        "file://evil.example/etc/passwd",
        "file://server/share/index.html",
        "file:////server/share/index.html",
        "file://localhost//server/share/index.html",
        "file://localhost:80/etc/passwd",
        "file://127.0.0.1/etc/passwd",
    ] {
        assert!(
            matches!(
                policy.validate_url(blocked),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected '{blocked}' to be blocked"
        );
    }

    // Symlink inside allowlisted root pointing outside is blocked
    #[cfg(unix)]
    {
        let link_path = allowed_dir.join("escape_link.html");
        std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
        let symlink_url = path_to_file_url(&link_path);
        assert!(matches!(
            policy.validate_url(&symlink_url),
            Err(CoreError::NavigationBlocked(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn windows_file_url_parsing_normalizes_drive_paths_and_rejects_unc_or_malformed() {
    // Valid RFC 8089 Windows drive-letter file:// URLs
    assert_eq!(
        parse_file_url_path("///C:/Users/alice/index.html", true).unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("///c:/Users/alice/index.html", true).unwrap(),
        r"c:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("//localhost/C:/Users/alice/index.html", true).unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        parse_file_url_path("//LOCALHOST/D:/docs/readme.md", true).unwrap(),
        r"D:\docs\readme.md"
    );
    assert_eq!(parse_file_url_path("///C:/", true).unwrap(), r"C:\");

    // Rejected UNC shares, non-localhost authorities, drive-relative paths, ADS, and backslashes
    for rejected in [
        "//server/share/file.txt",
        "////server/share/file.txt",
        "//localhost//server/share/file.txt",
        "////?/C:/Windows/win.ini",
        "////./PhysicalDrive0",
        "//127.0.0.1/C:/file.txt",
        "//localhost:80/C:/file.txt",
        "//localhost",
        "/C:/Users/alice/index.html",
        "///C:relative/file.txt",
        "///C:",
        "///1:/Users/alice/index.html",
        "///Windows/System32/cmd.exe",
        "///C:/allowed/index.html:Zone.Identifier",
        r"///C:\Users\alice\index.html",
        "///C:/allowed/index.html?query=1",
        "///C:/allowed/index.html#frag",
        "///C:/allowed/index.html\0",
    ] {
        assert!(
            matches!(
                parse_file_url_path(rejected, true),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected Windows file URL suffix '{rejected}' to be rejected"
        );
    }
}

#[test]
fn windows_verbatim_prefix_normalization_and_url_formatting() {
    assert_eq!(
        strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\index.html").unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        strip_windows_verbatim_prefix(r"C:\Users\alice\index.html").unwrap(),
        r"C:\Users\alice\index.html"
    );
    assert_eq!(
        format_canonical_file_url(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
        "file:///C:/Users/alice/index.html"
    );
    assert_eq!(
        format_canonical_file_url(Path::new("/tmp/allowed/index.html"), false).unwrap(),
        "file:///tmp/allowed/index.html"
    );

    for rejected in [
        r"\\?\UNC\server\share\secret.txt",
        r"\\?\unc\server\share\secret.txt",
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\file.txt",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\file.txt",
        r"\\.\PhysicalDrive0",
        r"\\server\share\secret.txt",
        "//server/share/secret.txt",
    ] {
        assert!(
            matches!(
                strip_windows_verbatim_prefix(rejected),
                Err(CoreError::NavigationBlocked(_))
            ),
            "expected Windows canonical path '{rejected}' to be rejected"
        );
    }
}

#[test]
fn navigation_policy_block_https_downgrades_defaults_true_and_is_toml_backwards_compatible() {
    let default_policy = NavigationPolicy::default();
    assert!(default_policy.block_https_downgrades);

    // Legacy TOML omitting `block_https_downgrades` must deserialize with fail-closed `true`.
    let legacy_toml = r#"
allowed_schemes = ["https"]
allow_about_blank = false
block_private_networks = true
"#;
    let parsed: NavigationPolicy =
        toml::from_str(legacy_toml).expect("legacy NavigationPolicy TOML must deserialize");
    assert_eq!(parsed.allowed_schemes, vec!["https".to_owned()]);
    assert!(!parsed.allow_about_blank);
    assert!(parsed.block_private_networks);
    assert!(parsed.block_https_downgrades);

    let opt_out_toml = "block_https_downgrades = false\n";
    let opt_out: NavigationPolicy =
        toml::from_str(opt_out_toml).expect("explicit opt-out TOML must deserialize");
    assert!(!opt_out.block_https_downgrades);
}

#[test]
fn navigation_policy_validate_rejects_disabled_ssrf_and_unsafe_file_roots() {
    let disabled_ssrf = NavigationPolicy {
        block_private_networks: false,
        ..NavigationPolicy::default()
    };
    let err = disabled_ssrf
        .validate()
        .expect_err("block_private_networks=false must fail validation");
    assert!(matches!(err, CoreError::ConfigError(_)));

    let mut invalid_roots: Vec<PathBuf> = vec![
        PathBuf::from(""),
        PathBuf::from("   "),
        PathBuf::from("/"),
        PathBuf::from("///"),
        PathBuf::from("/."),
        PathBuf::from("~"),
        PathBuf::from("~/"),
        PathBuf::from("C:"),
        PathBuf::from("C:/"),
        PathBuf::from(r"C:\"),
        PathBuf::from(r"\\?\C:\"),
        PathBuf::from(r"\\server\share\docs"),
        PathBuf::from("//server/share/docs"),
        PathBuf::from("/opt/docs/../etc"),
        PathBuf::from("../secret"),
        PathBuf::from("/opt/safe\0hidden"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        invalid_roots.push(PathBuf::from(home));
    }

    for root in invalid_roots {
        let policy = NavigationPolicy::default().with_allowed_file_roots(vec![root.clone()]);
        let err = policy.validate().expect_err(&format!(
            "expected root '{}' to be rejected",
            root.display()
        ));
        assert!(matches!(err, CoreError::ConfigError(_)));
        // Error messages must be redacted and not echo raw paths.
        let msg = err.to_string();
        assert!(
            !msg.contains("secret") && !msg.contains("hidden") && !msg.contains("server"),
            "error message must not echo raw path: {msg}"
        );
    }

    // Directly constructed NavigationPolicy with root `/` must also refuse file:// access.
    let root_policy = NavigationPolicy::default().with_allowed_file_roots(vec![PathBuf::from("/")]);
    let base = std::env::temp_dir().join(format!(
        "rust_browser_root_bypass_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("create temp dir");
    let probe_file = base.join("probe.txt");
    std::fs::write(&probe_file, "probe").expect("write probe file");
    let probe_url = path_to_file_url(&probe_file);
    assert!(matches!(
        root_policy.validate_url(&probe_url),
        Err(CoreError::NavigationBlocked(_))
    ));

    // Regular file (non-directory) and symlink roots are rejected.
    let file_root_policy =
        NavigationPolicy::default().with_allowed_file_roots(vec![probe_file.clone()]);
    assert!(matches!(
        file_root_policy.validate(),
        Err(CoreError::ConfigError(_))
    ));

    #[cfg(unix)]
    {
        let target_dir = base.join("real_dir");
        let link_dir = base.join("symlink_dir");
        std::fs::create_dir_all(&target_dir).expect("create target dir");
        std::os::unix::fs::symlink(&target_dir, &link_dir).expect("create dir symlink");
        let symlink_policy =
            NavigationPolicy::default().with_allowed_file_roots(vec![link_dir.clone()]);
        assert!(matches!(
            symlink_policy.validate(),
            Err(CoreError::ConfigError(_))
        ));
    }

    let _ = std::fs::remove_dir_all(&base);
}
