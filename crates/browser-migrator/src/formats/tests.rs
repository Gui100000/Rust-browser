use super::html::push_html_escaped;
use super::*;
use crate::portable::{MigrationError, PortableBookmark, PortableHistoryEntry};

#[test]
fn html_entities_round_trip() {
    let raw = "Rust <2026> & \"Cargo\" 'Tools'";
    let mut escaped = String::new();
    push_html_escaped(&mut escaped, raw);
    assert_eq!(
        escaped,
        "Rust &lt;2026&gt; &amp; &quot;Cargo&quot; &#39;Tools&#39;"
    );
    let html = format!(
        "<DL><DT><A HREF=\"https://example.org/\">{escaped}</A><DT><A HREF=\"https://example.org/2\">&#x41;&#66;&apos;</A></DL>"
    );
    let parsed = import_bookmarks_html(&html).expect("HTML entity round-trip should succeed");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].title, raw);
    assert_eq!(parsed[1].title, "AB'");
}

#[test]
fn csv_handles_embedded_commas_quotes_and_newlines() {
    let bookmarks = vec![
        PortableBookmark {
            title: "Line1\nLine2, \"Quoted\"".to_owned(),
            url: "https://example.com/a?x=1&y=2".to_owned(),
            folder: Some("Work, Personal".to_owned()),
        },
        PortableBookmark {
            title: "Simple".to_owned(),
            url: "https://www.rust-lang.org/".to_owned(),
            folder: None,
        },
    ];

    let csv = export_bookmarks_csv(&bookmarks).expect("CSV export");
    let parsed = import_bookmarks_csv(&csv).expect("CSV import");
    assert_eq!(parsed, bookmarks);
}

#[test]
fn csv_rejects_malformed_quotes() {
    let unclosed = "title,url,folder\r\n\"unclosed,https://example.com/,";
    assert!(matches!(
        import_bookmarks_csv(unclosed),
        Err(MigrationError::Validation(_))
    ));

    let stray = "title,url,folder\r\nabc\"def,https://example.com/,";
    assert!(matches!(
        import_bookmarks_csv(stray),
        Err(MigrationError::Validation(_))
    ));
}

#[test]
fn export_html_and_csv_redact_query_and_fragment_secrets() {
    let bookmarks = vec![
        PortableBookmark {
            title: "Root Callback".to_owned(),
            url: "https://example.org/cb?access_token=gho_root999&page=2#id_token=jwt_root888"
                .to_owned(),
            folder: None,
        },
        PortableBookmark {
            title: "Folder API".to_owned(),
            url: "https://example.org/api?api_key=key_folder777&lang=en#section".to_owned(),
            folder: Some("Work".to_owned()),
        },
    ];

    let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
    assert!(!html.contains("gho_root999"));
    assert!(!html.contains("jwt_root888"));
    assert!(!html.contains("key_folder777"));
    assert!(html.contains("access_token=[REDACTED]"));
    assert!(html.contains("id_token=[REDACTED]"));
    assert!(html.contains("api_key=[REDACTED]"));
    assert!(html.contains("page=2"));
    assert!(html.contains("lang=en#section"));

    let csv_bm = export_bookmarks_csv(&bookmarks).expect("bookmarks CSV export should succeed");
    assert!(!csv_bm.contains("gho_root999"));
    assert!(!csv_bm.contains("jwt_root888"));
    assert!(!csv_bm.contains("key_folder777"));
    assert!(csv_bm.contains("access_token=[REDACTED]"));
    assert!(csv_bm.contains("id_token=[REDACTED]"));
    assert!(csv_bm.contains("api_key=[REDACTED]"));
    assert!(csv_bm.contains("page=2"));

    let history = vec![PortableHistoryEntry {
        url: "https://example.org/login?session_id=sess_hist555&tab=1#token=frag_hist444"
            .to_owned(),
        title: "Login".to_owned(),
        visit_count: 4,
    }];
    let csv_hist = export_history_csv(&history).expect("history CSV export should succeed");
    assert!(!csv_hist.contains("sess_hist555"));
    assert!(!csv_hist.contains("frag_hist444"));
    assert!(csv_hist.contains("session_id=[REDACTED]"));
    assert!(csv_hist.contains("token=[REDACTED]"));
    assert!(csv_hist.contains("tab=1"));
}

#[test]
fn export_html_and_csv_reject_unsafe_and_userinfo_urls_without_leaking() {
    let disallowed = [
        ("javascript:alert('leak_js_91')", "leak_js_91"),
        (
            "data:text/html,<script>leak_data_92</script>",
            "leak_data_92",
        ),
        (
            "https://alice:pw_leak_93@example.org/private?token=tok_leak_94",
            "pw_leak_93",
        ),
        (
            "http://169.254.169.254/latest/meta-data/",
            "169.254.169.254",
        ),
    ];

    for (bad_url, forbidden_substr) in disallowed {
        let bookmarks = vec![
            PortableBookmark {
                title: "Safe".to_owned(),
                url: "https://www.rust-lang.org/".to_owned(),
                folder: None,
            },
            PortableBookmark {
                title: "Unsafe".to_owned(),
                url: bad_url.to_owned(),
                folder: Some("Bad".to_owned()),
            },
        ];

        let html_err = export_bookmarks_html(&bookmarks)
            .expect_err("HTML export must reject unsafe bookmark URL");
        assert!(matches!(html_err, MigrationError::Validation(_)));
        let html_msg = html_err.to_string();
        assert!(html_msg.contains("index 1"));
        assert!(!html_msg.contains(forbidden_substr));
        assert!(!html_msg.contains("tok_leak_94"));

        let csv_bm_err = export_bookmarks_csv(&bookmarks)
            .expect_err("CSV bookmark export must reject unsafe bookmark URL");
        assert!(matches!(csv_bm_err, MigrationError::Validation(_)));
        let csv_bm_msg = csv_bm_err.to_string();
        assert!(csv_bm_msg.contains("index 1"));
        assert!(!csv_bm_msg.contains(forbidden_substr));
        assert!(!csv_bm_msg.contains("tok_leak_94"));

        let history = vec![PortableHistoryEntry {
            url: bad_url.to_owned(),
            title: "Unsafe".to_owned(),
            visit_count: 1,
        }];
        let csv_hist_err = export_history_csv(&history)
            .expect_err("CSV history export must reject unsafe history URL");
        assert!(matches!(csv_hist_err, MigrationError::Validation(_)));
        let csv_hist_msg = csv_hist_err.to_string();
        assert!(csv_hist_msg.contains("index 0"));
        assert!(!csv_hist_msg.contains(forbidden_substr));
        assert!(!csv_hist_msg.contains("tok_leak_94"));
    }
}

#[test]
fn import_html_handles_unclosed_h3_and_a_tags_in_linear_time() {
    let mut html = String::from("<DL><p>\n");
    for _ in 0..4_000 {
        html.push_str("<DT><H3>UnclosedFolder");
    }
    for _ in 0..1_000 {
        html.push_str("<DT><A HREF=\"https://example.org/\">UnclosedLink");
    }
    html.push_str("</DL><p>\n");

    let start = std::time::Instant::now();
    let parsed = import_bookmarks_html(&html).expect("unclosed tags should parse cleanly");
    let elapsed = start.elapsed();

    assert_eq!(parsed.len(), 1_000);
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "expected linear-time parse for 4,000 unclosed <H3> tags, took {elapsed:?}"
    );
}

#[test]
fn html_import_handles_unmatched_ampersands_and_multibyte_utf8_in_linear_time() {
    let body_amps = "&".repeat(40_000);
    let title_amps = "&".repeat(2_000);
    let html = format!(
        "<DL><p>{body_amps}<DT><A HREF=\"https://example.org/\">{title_amps}&éééééééé;&amp;&#x1F600;</A></DL>"
    );

    let start = std::time::Instant::now();
    let parsed = import_bookmarks_html(&html).expect("unmatched ampersands should parse");
    let elapsed = start.elapsed();

    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].title.starts_with(&title_amps));
    assert!(parsed[0].title.ends_with("&éééééééé;&😀"));
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "expected linear-time entity decode for 40,000+ ampersands, took {elapsed:?}"
    );
}

#[test]
fn import_html_rejects_folder_stack_and_cumulative_byte_amplification() {
    use crate::bookmark_budget::{MAX_EXTRACTED_BOOKMARK_BYTES, MAX_FOLDER_NAME_BYTES};

    // 1. Single folder name exceeding MAX_FOLDER_NAME_BYTES is rejected immediately.
    let oversized_folder = "F".repeat(MAX_FOLDER_NAME_BYTES + 64);
    let oversized_html = format!(
        "<DL><p><DT><H3>{oversized_folder}</H3><DL><p><DT><A HREF=\"https://example.org/\">A</A></DL></DL>"
    );
    let err = import_bookmarks_html(&oversized_html)
        .expect_err("oversized HTML folder name must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("FFFFFFFF"));

    // 2. Folder amplification within per-folder limit that exceeds MAX_EXTRACTED_BOOKMARK_BYTES
    // fails fast with PayloadTooLarge before allocating 64+ MiB.
    let folder = "A".repeat(MAX_FOLDER_NAME_BYTES);
    let bookmarks_needed = (MAX_EXTRACTED_BOOKMARK_BYTES / MAX_FOLDER_NAME_BYTES) + 50;
    let mut amp_html = format!("<DL><p><DT><H3>{folder}</H3><DL><p>\n");
    for _ in 0..bookmarks_needed {
        amp_html.push_str("<DT><A HREF=\"https://e.co/\">t</A>\n");
    }
    amp_html.push_str("</DL><p></DL><p>\n");

    let amp_err =
        import_bookmarks_html(&amp_html).expect_err("amplified HTML folder copies must fail fast");
    assert!(matches!(amp_err, MigrationError::PayloadTooLarge { .. }));
}

#[test]
fn export_html_handles_many_distinct_folders_in_linear_time_and_caps_size() {
    let bookmarks: Vec<PortableBookmark> = (0..5_000)
        .map(|i| PortableBookmark {
            title: format!("Item {i}"),
            url: format!("https://example.org/{i}"),
            folder: Some(format!("Folder-{i}")),
        })
        .collect();

    let start = std::time::Instant::now();
    let html = export_bookmarks_html(&bookmarks).expect("5,000 folders export should succeed");
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "expected O(B) HTML export for 5,000 distinct folders, took {elapsed:?}"
    );
    let first_idx = html.find("Folder-0").expect("Folder-0 present");
    let last_idx = html.find("Folder-4999").expect("Folder-4999 present");
    assert!(first_idx < last_idx, "encounter order must be preserved");

    // Oversized export fails fast with PayloadTooLarge.
    let big_title = "T".repeat(16 * 1024);
    let oversized: Vec<PortableBookmark> = (0..800)
        .map(|i| PortableBookmark {
            title: big_title.clone(),
            url: format!("https://example.org/{i}"),
            folder: Some("Big".to_owned()),
        })
        .collect();
    assert!(matches!(
        export_bookmarks_html(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
}
