use browser_migrator::{
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
    export_bookmarks_csv, export_bookmarks_html, export_history_csv, import_bookmarks_csv,
    import_bookmarks_html, import_history_csv,
};

#[test]
fn html_import_preserves_quoted_gt_inside_title_icon_and_href_attributes() {
    let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">
<TITLE>Bookmarks</TITLE>
<H1>Bookmarks</H1>
<DL><p>
    <DT><H3 ADD_DATE="1700000000" TITLE="Dev > Rust > Core">Systems &amp; Tools</H3>
    <DL><p>
        <DT><A HREF="https://example.org/docs?expr=a>b" ICON="data:image/svg+xml,<svg><rect/></svg>" TITLE="Compare 2 > 1">Compare Link</A>
        <DT><A TITLE='Single > Quoted > Attr' HREF='https://example.org/single?x=1>0' ICON='data:image/svg+xml,<svg/>'>Single Quote Link</A>
    </DL><p>
</DL><p>
"#;

    let imported = import_bookmarks_html(html).expect("quoted '>' in attributes must parse");
    assert_eq!(
        imported,
        vec![
            PortableBookmark {
                title: "Compare Link".to_owned(),
                url: "https://example.org/docs?expr=a>b".to_owned(),
                folder: Some("Systems & Tools".to_owned()),
            },
            PortableBookmark {
                title: "Single Quote Link".to_owned(),
                url: "https://example.org/single?x=1>0".to_owned(),
                folder: Some("Systems & Tools".to_owned()),
            },
        ]
    );
}

#[test]
fn html_import_decodes_extended_whatwg_html5_named_entities() {
    let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><H3>Caf&eacute;&nbsp;&mdash;&nbsp;Notes&rsquo;s&nbsp;&copy;</H3>
    <DL><p>
        <DT><A HREF="https://example.org/articles?author=Ren&eacute;e&amp;sep=&ndash;">Rust&nbsp;&mdash;&nbsp;Don&rsquo;t&nbsp;Panic&nbsp;&ndash;&nbsp;&copy;&nbsp;Caf&eacute;</A>
    </DL><p>
</DL><p>
"#;

    let imported =
        import_bookmarks_html(html).expect("extended WHATWG HTML5 named entities must decode");
    assert_eq!(
        imported,
        vec![PortableBookmark {
            title: "Rust\u{00A0}\u{2014}\u{00A0}Don\u{2019}t\u{00A0}Panic\u{00A0}\u{2013}\u{00A0}\u{00A9}\u{00A0}Caf\u{00E9}"
                .to_owned(),
            url: "https://example.org/articles?author=Ren\u{00E9}e&sep=\u{2013}".to_owned(),
            folder: Some("Caf\u{00E9}\u{00A0}\u{2014}\u{00A0}Notes\u{2019}s\u{00A0}\u{00A9}".to_owned()),
        }]
    );
}

#[test]
fn html_import_matches_tags_and_attributes_case_insensitively() {
    let html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<dl><p>
    <dt><h3 Add_Date="1">Lower Folder</h3>
    <Dl><p>
        <Dt><a HrEf="https://www.rust-lang.org/">Rust</a>
    </dL>
</DL>
"#;

    let imported = import_bookmarks_html(html).expect("mixed-case tags and attributes must parse");
    assert_eq!(
        imported,
        vec![PortableBookmark {
            title: "Rust".to_owned(),
            url: "https://www.rust-lang.org/".to_owned(),
            folder: Some("Lower Folder".to_owned()),
        }]
    );
}

#[test]
fn html_export_output_format_remains_unchanged() {
    let bookmarks = vec![
        PortableBookmark {
            title: "Root".to_owned(),
            url: "https://example.org/root".to_owned(),
            folder: None,
        },
        PortableBookmark {
            title: "Child".to_owned(),
            url: "https://example.org/child".to_owned(),
            folder: Some("Work".to_owned()),
        },
    ];

    let html = export_bookmarks_html(&bookmarks).expect("HTML export should succeed");
    let expected = concat!(
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>\n",
        "<!-- This is an automatically generated file. -->\n",
        "<META HTTP-EQUIV=\"Content-Type\" CONTENT=\"text/html; charset=UTF-8\">\n",
        "<TITLE>Bookmarks</TITLE>\n",
        "<H1>Bookmarks</H1>\n",
        "<DL><p>\n",
        "    <DT><A HREF=\"https://example.org/root\">Root</A>\n",
        "    <DT><H3>Work</H3>\n",
        "    <DL><p>\n",
        "        <DT><A HREF=\"https://example.org/child\">Child</A>\n",
        "    </DL><p>\n",
        "</DL><p>\n",
    );
    assert_eq!(html, expected);
}

#[test]
fn csv_import_handles_utf8_bom_headers_for_bookmarks_and_history() {
    let bookmarks = vec![PortableBookmark {
        title: "Rust & Cargo".to_owned(),
        url: "https://www.rust-lang.org/".to_owned(),
        folder: Some("Dev".to_owned()),
    }];
    let bm_csv = export_bookmarks_csv(&bookmarks).expect("bookmarks CSV export");
    assert!(bm_csv.starts_with("title,url,folder\r\n"));
    let bm_with_bom = format!("\u{FEFF}{bm_csv}");
    assert_eq!(
        import_bookmarks_csv(&bm_with_bom).expect("bookmarks CSV with BOM"),
        bookmarks
    );

    let history = vec![PortableHistoryEntry {
        url: "https://docs.rs/".to_owned(),
        title: "Docs.rs".to_owned(),
        visit_count: 5,
    }];
    let hist_csv = export_history_csv(&history).expect("history CSV export");
    assert!(hist_csv.starts_with("url,title,visit_count\r\n"));
    let hist_with_bom = format!("\u{FEFF}{hist_csv}");
    assert_eq!(
        import_history_csv(&hist_with_bom).expect("history CSV with BOM"),
        history
    );

    assert!(matches!(
        import_bookmarks_csv("\u{FEFF}"),
        Err(MigrationError::Validation(_))
    ));
    assert!(matches!(
        import_history_csv("\u{FEFF}"),
        Err(MigrationError::Validation(_))
    ));
}

#[test]
fn csv_import_strictly_rejects_malformed_quotes_for_bookmarks_and_history() {
    let malformed_bookmarks = [
        "title,url,folder\r\n\"unclosed,https://example.org/,\r\n",
        "title,url,folder\r\nabc\"def,https://example.org/,\r\n",
        "title,url,folder\r\n\"closed\"extra,https://example.org/,\r\n",
    ];
    for input in malformed_bookmarks {
        assert!(
            matches!(
                import_bookmarks_csv(input),
                Err(MigrationError::Validation(_))
            ),
            "expected malformed bookmark CSV to be rejected: {input:?}"
        );
    }

    let malformed_history = [
        "url,title,visit_count\r\nhttps://example.org/,\"unclosed,3\r\n",
        "url,title,visit_count\r\nhttps://example.org/,mid\"quote,3\r\n",
        "url,title,visit_count\r\nhttps://example.org/,\"closed\"trailing,3\r\n",
    ];
    for input in malformed_history {
        assert!(
            matches!(
                import_history_csv(input),
                Err(MigrationError::Validation(_))
            ),
            "expected malformed history CSV to be rejected: {input:?}"
        );
    }
}

#[test]
fn csv_import_and_export_enforce_bounded_field_row_and_byte_caps_without_leaking() {
    // 1. Oversized bookmark title (> 4 KiB) rejected without leaking title content.
    let secret_title = format!("SECRET_TITLE_{}", "T".repeat(4 * 1024));
    let oversized_bm_title =
        format!("title,url,folder\r\n{secret_title},https://example.org/,\r\n");
    let err = import_bookmarks_csv(&oversized_bm_title)
        .expect_err("oversized CSV bookmark title must fail");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("SECRET_TITLE_"));

    // 2. Oversized bookmark folder (> 4 KiB) rejected without leaking folder content.
    let secret_folder = format!("SECRET_FOLDER_{}", "F".repeat(4 * 1024));
    let oversized_bm_folder =
        format!("title,url,folder\r\nOk,https://example.org/,{secret_folder}\r\n");
    let err = import_bookmarks_csv(&oversized_bm_folder)
        .expect_err("oversized CSV bookmark folder must fail");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("SECRET_FOLDER_"));

    // 3. Oversized history title (> 4 KiB) rejected without leaking title content.
    let oversized_hist_title =
        format!("url,title,visit_count\r\nhttps://example.org/,{secret_title},1\r\n");
    let err = import_history_csv(&oversized_hist_title)
        .expect_err("oversized CSV history title must fail");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("SECRET_TITLE_"));

    // 4. Oversized CSV exports fail fast with PayloadTooLarge.
    let big_title = "X".repeat(16 * 1024);
    let oversized_bookmarks: Vec<PortableBookmark> = (0..700)
        .map(|i| PortableBookmark {
            title: big_title.clone(),
            url: format!("https://example.org/{i}"),
            folder: Some("Big".to_owned()),
        })
        .collect();
    assert!(matches!(
        export_bookmarks_csv(&oversized_bookmarks),
        Err(MigrationError::PayloadTooLarge {
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            ..
        })
    ));

    let oversized_history: Vec<PortableHistoryEntry> = (0..700)
        .map(|i| PortableHistoryEntry {
            url: format!("https://example.org/{i}"),
            title: big_title.clone(),
            visit_count: 1,
        })
        .collect();
    assert!(matches!(
        export_history_csv(&oversized_history),
        Err(MigrationError::PayloadTooLarge {
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            ..
        })
    ));
}
