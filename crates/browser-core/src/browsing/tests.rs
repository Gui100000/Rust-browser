use super::*;
use crate::error::CoreError;
use crate::tab::TabId;

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn stores_are_send_and_sync() {
    assert_send_sync::<BookmarkStore>();
    assert_send_sync::<BrowsingHistoryStore>();
    assert_send_sync::<DownloadRegistry>();
}

#[test]
fn bookmark_store_crud_upsert_search_and_capacity_eviction() {
    let store = BookmarkStore::with_capacity(2);
    assert!(store.is_empty());
    assert_eq!(store.capacity(), 2);

    let b1 = store
        .upsert("https://rust-lang.org", "Rust Programming", "Dev")
        .expect("insert b1");
    let b2 = store
        .upsert("https://docs.rs", "Docs.rs", "Reference")
        .expect("insert b2");
    assert_eq!(store.len(), 2);

    // Upsert existing URL updates in place without evicting.
    let b1_updated = store
        .upsert(
            "https://rust-lang.org",
            "The Rust Language",
            "Bookmarks Bar",
        )
        .expect("upsert b1");
    assert_eq!(b1_updated.id, b1.id);
    assert_eq!(b1_updated.title, "The Rust Language");
    assert_eq!(b1_updated.folder, "Bookmarks Bar");
    assert_eq!(store.len(), 2);

    // Search by title, URL, and folder (case-insensitive).
    assert_eq!(store.search("rust language").len(), 1);
    assert_eq!(store.search("DOCS.RS").len(), 1);
    assert_eq!(store.search("bookmarks bar").len(), 1);
    assert_eq!(store.search("   ").len(), 2);
    assert_eq!(store.list_by_folder("reference").len(), 1);

    // Inserting a third distinct URL evicts the oldest entry (b1).
    let b3 = store
        .upsert("https://crates.io", "Crates.io", "Dev")
        .expect("insert b3");
    assert_eq!(store.len(), 2);
    assert!(store.get(b1.id).is_none());
    assert!(store.get(b2.id).is_some());
    assert!(store.get(b3.id).is_some());

    // Remove by ID and by URL.
    assert_eq!(store.remove(b2.id).map(|b| b.id), Some(b2.id));
    assert_eq!(
        store.remove_by_url("https://crates.io").map(|b| b.id),
        Some(b3.id)
    );
    assert!(store.is_empty());
}

#[test]
fn bookmark_store_rejects_invalid_and_ssrf_urls() {
    let store = BookmarkStore::new();
    for bad_url in [
        "javascript:alert(1)",
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1/admin",
        "http://[::1]/secret",
        "",
    ] {
        assert!(
            matches!(
                store.upsert(bad_url, "Bad", "Folder"),
                Err(CoreError::NavigationBlocked(_))
            ),
            "BookmarkStore must reject '{bad_url}'"
        );
    }
    assert!(store.is_empty());
}

#[test]
fn history_store_redacts_query_and_fragment_secrets() {
    let store = BrowsingHistoryStore::new();
    let entry = store
        .record_visit_at(
            "https://example.org/auth?access_token=topsecret123&api_key=k_live_999&page=4#id_token=jwt_secret&state=ok",
            "Callback token=title_secret",
            Some(TabId(1)),
            1_700_000_000_000,
        )
        .expect("visit recorded");

    assert!(!entry.url.contains("topsecret123"));
    assert!(!entry.url.contains("k_live_999"));
    assert!(!entry.url.contains("jwt_secret"));
    assert!(entry.url.contains("access_token=[REDACTED]"));
    assert!(entry.url.contains("api_key=[REDACTED]"));
    assert!(entry.url.contains("page=4"));
    assert!(entry.url.contains("id_token=[REDACTED]"));
    assert!(entry.url.contains("state=ok"));
    assert!(!entry.title.contains("title_secret"));

    // Plain fragment anchors without '=' are preserved verbatim.
    let anchor_entry = store
        .record_visit_at(
            "https://example.org/guide#getting-started",
            "Guide",
            None,
            1_700_000_000_100,
        )
        .expect("anchor visit recorded");
    assert_eq!(
        anchor_entry.url,
        "https://example.org/guide#getting-started"
    );
}

#[test]
fn history_store_search_eviction_and_deletion_modes() {
    let store = BrowsingHistoryStore::with_capacity(3);
    let e1 = store
        .record_visit_at("https://example.org/1", "First Page", None, 100)
        .expect("e1");
    let e2 = store
        .record_visit_at("https://example.org/2", "Second Rust Page", None, 200)
        .expect("e2");
    let e3 = store
        .record_visit_at("https://example.org/3", "Third Page", None, 300)
        .expect("e3");
    let e4 = store
        .record_visit_at("https://example.org/4", "Fourth Rust Page", None, 400)
        .expect("e4");

    // Bounded ring evicted e1; list is ordered most-recent first.
    let listed = store.list();
    assert_eq!(listed.len(), 3);
    assert_eq!(listed[0].id, e4.id);
    assert_eq!(listed[1].id, e3.id);
    assert_eq!(listed[2].id, e2.id);
    assert!(!store.delete_entry(e1.id));

    // Search matches case-insensitively.
    let matches = store.search("rust");
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0].id, e4.id);
    assert_eq!(matches[1].id, e2.id);

    // Delete time range [200, 300] removes e2 and e3, leaving e4.
    assert_eq!(store.delete_time_range(200, 300), 2);
    assert_eq!(store.len(), 1);
    assert_eq!(store.list()[0].id, e4.id);

    // Single delete and clear.
    assert!(store.delete_entry(e4.id));
    assert!(store.is_empty());

    store
        .record_visit_at("https://example.org/5", "Five", None, 500)
        .expect("e5");
    assert_eq!(store.clear(), 1);
    assert!(store.is_empty());
}

#[test]
fn history_store_rejects_ssrf_and_dangerous_urls() {
    let store = BrowsingHistoryStore::new();
    for bad_url in [
        "http://169.254.169.254/ssrf",
        "http://localhost/private",
        "javascript:void(0)",
        "data:text/html,hi",
    ] {
        assert!(matches!(
            store.record_visit(bad_url, "Bad", None),
            Err(CoreError::NavigationBlocked(_))
        ));
    }
    assert!(store.is_empty());
}

#[test]
fn download_registry_lifecycle_cancel_remove_and_capacity() {
    let registry = DownloadRegistry::with_capacity(2);
    let d1 = registry
        .register(
            "https://example.org/file.zip?token=secret_dl",
            "archive-2026.zip",
            Some("application/zip".to_owned()),
        )
        .expect("register d1");
    assert_eq!(d1.state, DownloadState::Pending);
    assert!(!d1.url.contains("secret_dl"));
    assert!(d1.url.contains("token=[REDACTED]"));

    let d1 = registry
        .update_progress(d1.id, 512, Some(1024))
        .expect("progress");
    assert_eq!(
        d1.state,
        DownloadState::InProgress {
            bytes_received: 512,
            total_bytes: Some(1024),
        }
    );

    let d1 = registry.mark_completed(d1.id, 1024).expect("complete");
    assert_eq!(d1.state, DownloadState::Completed { total_bytes: 1024 });

    // Terminal downloads reject further state transitions.
    assert!(matches!(
        registry.update_progress(d1.id, 2048, Some(2048)),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.cancel(d1.id),
        Err(CoreError::InvalidTransition(_))
    ));

    let d2 = registry
        .register("https://example.org/a.pdf", "doc.pdf", None)
        .expect("register d2");
    let d2 = registry.cancel(d2.id).expect("cancel d2");
    assert_eq!(d2.state, DownloadState::Canceled);

    // Registering d3 at capacity=2 evicts oldest terminal item (d1).
    let d3 = registry
        .register("https://example.org/b.pdf", "notes.pdf", None)
        .expect("register d3");
    assert_eq!(registry.len(), 2);
    assert!(registry.get(d1.id).is_none());
    assert!(registry.get(d2.id).is_some());
    assert!(registry.get(d3.id).is_some());

    // Mark d3 failed and verify secret redaction in failure reason.
    let d3 = registry
        .mark_failed(d3.id, "upstream error Authorization: Bearer secret_tok_42")
        .expect("fail d3");
    match &d3.state {
        DownloadState::Failed { reason } => {
            assert!(!reason.contains("secret_tok_42"));
            assert!(reason.contains("[REDACTED]"));
        }
        other => panic!("expected Failed state, got {other:?}"),
    }

    // Remove single item and clear finished.
    assert!(registry.remove(d2.id).is_some());
    assert_eq!(registry.clear_finished(), 1);
    assert!(registry.is_empty());
}

#[test]
fn download_registry_rejects_path_traversal_and_unsafe_filenames() {
    let registry = DownloadRegistry::new();
    let bad_filenames = [
        "",
        "   ",
        ".",
        "..",
        "../etc/passwd",
        "..\\windows\\system32\\cmd.exe",
        "sub/dir/file.txt",
        "sub\\dir\\file.txt",
        "C:\\Users\\alice\\evil.exe",
        "report.pdf:Zone.Identifier",
        "bad\0name.txt",
        "line\nbreak.txt",
        "file..traversal.txt",
        "trailing-dot.",
        "%2e%2e%2fpasswd",
        "foo%2fbar.txt",
        "foo%5cbar.txt",
        "CON",
        "con.txt",
        "NUL",
        "COM1.pdf",
        "lpt9.zip",
    ];

    for bad_name in bad_filenames {
        assert!(
            matches!(
                registry.register("https://example.org/file", bad_name, None),
                Err(CoreError::ConfigError(_))
            ),
            "DownloadRegistry must reject unsafe filename '{bad_name}'"
        );
    }

    // Oversized filename (> 255 bytes) is also rejected.
    let oversized = "a".repeat(MAX_DOWNLOAD_FILENAME_LEN + 1);
    assert!(matches!(
        registry.register("https://example.org/file", oversized, None),
        Err(CoreError::ConfigError(_))
    ));

    // SSRF URL is rejected.
    assert!(matches!(
        registry.register("http://169.254.169.254/meta", "meta.txt", None),
        Err(CoreError::NavigationBlocked(_))
    ));
    assert!(registry.is_empty());
}

#[test]
fn sanitize_download_filename_strips_bidi_zero_width_and_neutralizes_dotfiles() {
    // RLO extension spoofing and all Unicode bidi control / zero-width codepoints are stripped.
    assert_eq!(
        sanitize_download_filename("invoice_\u{202E}fdp.exe").expect("RLO stripped"),
        "invoice_fdp.exe"
    );
    let all_bidi_and_zw = "\u{061C}a\u{200E}b\u{200F}c\u{202A}d\u{202B}e\u{202C}f\
        \u{202D}g\u{202E}h\u{2066}i\u{2067}j\u{2068}k\u{2069}l\
        \u{200B}m\u{200C}n\u{200D}o\u{2060}p\u{FEFF}q\u{00AD}r.txt";
    assert_eq!(
        sanitize_download_filename(all_bidi_and_zw).expect("all bidi/zw stripped"),
        "abcdefghijklmnopqr.txt"
    );

    // Leading dots (including after bidi/zero-width or interleaved spaces) are neutralized.
    assert_eq!(
        sanitize_download_filename(".bashrc").expect("dotfile neutralized"),
        "bashrc"
    );
    assert_eq!(
        sanitize_download_filename(".env").expect("dotfile neutralized"),
        "env"
    );
    assert_eq!(
        sanitize_download_filename(".ssh").expect("dotfile neutralized"),
        "ssh"
    );
    assert_eq!(
        sanitize_download_filename("\u{202E}.env").expect("bidi + dotfile neutralized"),
        "env"
    );
    assert_eq!(
        sanitize_download_filename("\u{FEFF}.bashrc").expect("BOM + dotfile neutralized"),
        "bashrc"
    );
    assert_eq!(
        sanitize_download_filename(". .env").expect("spaced dotfile neutralized"),
        "env"
    );

    // Input containing only bidi/zero-width characters falls back safely to "download".
    assert_eq!(
        sanitize_download_filename("\u{202E}").expect("bidi-only fallback"),
        "download"
    );
    assert_eq!(
        sanitize_download_filename("\u{200B}\u{200E}\u{2066}\u{FEFF}")
            .expect("invisible-only fallback"),
        "download"
    );

    // Invisible chars or leading dots cannot smuggle traversal, trailing dots, or reserved names.
    for smuggled in [
        ".\u{200B}.",
        ".\u{202E}.",
        "file.\u{202E}",
        "CO\u{200B}N.txt",
        "\u{202E}NUL",
        ".CON",
        ".prn.txt",
        "a%2\u{200B}fb.txt",
        "%2e\u{202E}%2e",
    ] {
        assert!(
            matches!(
                sanitize_download_filename(smuggled),
                Err(CoreError::ConfigError(_))
            ),
            "sanitize_download_filename must reject smuggled payload '{smuggled:?}'"
        );
    }
}

#[test]
fn download_id_display_and_lookup_errors_omit_debug_wrapper_syntax() {
    assert_eq!(DownloadId(0).to_string(), "0");
    assert_eq!(DownloadId(7).to_string(), "7");

    let registry = DownloadRegistry::new();
    for id in [DownloadId(0), DownloadId(99)] {
        let expected = format!("configuration error: download {} not found", id.0);
        let errors = [
            registry
                .update_progress(id, 10, Some(100))
                .expect_err("missing download should fail update_progress"),
            registry
                .mark_completed(id, 100)
                .expect_err("missing download should fail mark_completed"),
            registry
                .mark_failed(id, "network reset")
                .expect_err("missing download should fail mark_failed"),
            registry
                .cancel(id)
                .expect_err("missing download should fail cancel"),
        ];
        for err in errors {
            let formatted = err.to_string();
            assert_eq!(formatted, expected);
            assert!(!formatted.contains("DownloadId("));
        }
    }
}
