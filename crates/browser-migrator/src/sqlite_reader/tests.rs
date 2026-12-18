use super::extractors::parse_create_table_columns;
use super::*;

#[test]
fn decode_varint_handles_single_and_multibyte_values() {
    assert_eq!(decode_varint(&[0x00]).expect("0"), (0, 1));
    assert_eq!(decode_varint(&[0x7F]).expect("127"), (127, 1));
    assert_eq!(decode_varint(&[0x81, 0x00]).expect("128"), (128, 2));
    assert_eq!(
        decode_varint(&[0x81, 0x80, 0x01]).expect("16385"),
        (16_385, 3)
    );
    // 9-byte varint with all 1s => -1i64
    assert_eq!(decode_varint(&[0xFF; 9]).expect("9-byte -1"), (-1, 9));
    assert!(matches!(
        decode_varint(&[]),
        Err(MigrationError::Validation(_))
    ));
    assert!(matches!(
        decode_varint(&[0x81]),
        Err(MigrationError::Validation(_))
    ));
}

#[test]
fn sqlite_value_and_row_debug_redact_sensitive_payloads() {
    let text = SqliteValue::Text("https://secret.example/token=abc".to_owned());
    let blob = SqliteValue::Blob(b"secret-cookie-bytes".to_vec());
    let row = SqliteRow {
        rowid: 7,
        values: vec![text.clone(), blob.clone()],
    };

    let text_dbg = format!("{text:?}");
    let blob_dbg = format!("{blob:?}");
    let row_dbg = format!("{row:?}");

    assert!(!text_dbg.contains("secret.example"));
    assert!(!blob_dbg.contains("secret-cookie"));
    assert!(!row_dbg.contains("secret.example"));
    assert!(row_dbg.contains("rowid: 7"));
}

#[test]
fn parse_create_table_columns_handles_quoted_and_constraints() {
    let sql = r#"CREATE TABLE "moz_bookmarks" (
            id INTEGER PRIMARY KEY,
            "type" INTEGER,
            [fk] INTEGER DEFAULT NULL,
            `parent` INTEGER,
            position INTEGER,
            title LONGVARCHAR,
            FOREIGN KEY (fk) REFERENCES moz_places(id)
        )"#;
    let cols = parse_create_table_columns(Some(sql));
    assert_eq!(cols.get("id"), Some(&0));
    assert_eq!(cols.get("type"), Some(&1));
    assert_eq!(cols.get("fk"), Some(&2));
    assert_eq!(cols.get("parent"), Some(&3));
    assert_eq!(cols.get("position"), Some(&4));
    assert_eq!(cols.get("title"), Some(&5));
    assert_eq!(cols.len(), 6);
}

#[test]
fn parse_create_table_columns_handles_comments_defaults_and_complex_constraints() {
    let sql = r#"
        CREATE TABLE IF NOT EXISTS "urls" (
            -- primary key
            "id" INTEGER PRIMARY KEY AUTOINCREMENT,
            /* URL text column */
            `url` LONGVARCHAR NOT NULL CHECK (length(url) > 0),
            [title] LONGVARCHAR DEFAULT ('untitled, (new)'),
            visit_count INTEGER DEFAULT 0 NOT NULL,
            CONSTRAINT uq_url UNIQUE (url)
        )
    "#;
    let cols = parse_create_table_columns(Some(sql));
    assert_eq!(cols.get("id"), Some(&0));
    assert_eq!(cols.get("url"), Some(&1));
    assert_eq!(cols.get("title"), Some(&2));
    assert_eq!(cols.get("visit_count"), Some(&3));
    assert_eq!(cols.len(), 4);
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(0);
        return;
    }
    let mut parts = Vec::new();
    parts.push((v & 0x7F) as u8);
    v >>= 7;
    while v > 0 {
        parts.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    parts.reverse();
    out.extend_from_slice(&parts);
}

fn build_record(values: &[SqliteValue]) -> Vec<u8> {
    let mut header_body = Vec::new();
    let mut data_body = Vec::new();
    for val in values {
        match val {
            SqliteValue::Null => encode_varint(0, &mut header_body),
            SqliteValue::Int(i) => {
                encode_varint(6, &mut header_body);
                data_body.extend_from_slice(&i.to_be_bytes());
            }
            SqliteValue::Text(s) => {
                let bytes = s.as_bytes();
                let st = (bytes.len() as u64) * 2 + 13;
                encode_varint(st, &mut header_body);
                data_body.extend_from_slice(bytes);
            }
            SqliteValue::Blob(b) => {
                let st = (b.len() as u64) * 2 + 12;
                encode_varint(st, &mut header_body);
                data_body.extend_from_slice(b);
            }
            SqliteValue::Float(f) => {
                encode_varint(7, &mut header_body);
                data_body.extend_from_slice(&f.to_be_bytes());
            }
        }
    }
    let mut hlen_buf = Vec::new();
    let approx = header_body.len() as u64 + 1;
    encode_varint(approx, &mut hlen_buf);
    let exact = header_body.len() as u64 + hlen_buf.len() as u64;
    hlen_buf.clear();
    encode_varint(exact, &mut hlen_buf);

    let mut rec = Vec::with_capacity(hlen_buf.len() + header_body.len() + data_body.len());
    rec.extend_from_slice(&hlen_buf);
    rec.extend_from_slice(&header_body);
    rec.extend_from_slice(&data_body);
    rec
}

fn build_leaf_table_page(
    page_size: usize,
    is_page_1: bool,
    rows: &[(i64, Vec<SqliteValue>)],
) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    let hdr_off = if is_page_1 { SQLITE_HEADER_LEN } else { 0 };
    page[hdr_off] = PAGE_TYPE_LEAF_TABLE;
    let count = rows.len() as u16;
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&count.to_be_bytes());

    let mut cursor = page_size;
    for (idx, (rowid, values)) in rows.iter().enumerate() {
        let payload = build_record(values);
        let mut cell = Vec::new();
        encode_varint(payload.len() as u64, &mut cell);
        encode_varint(*rowid as u64, &mut cell);
        cell.extend_from_slice(&payload);

        cursor -= cell.len();
        page[cursor..cursor + cell.len()].copy_from_slice(&cell);

        let ptr_pos = hdr_off + 8 + idx * 2;
        page[ptr_pos..ptr_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    }
    page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
    page
}

pub(crate) fn build_test_db(
    page_size: usize,
    schema_rows: &[(i64, Vec<SqliteValue>)],
    data_pages: &[Vec<u8>],
) -> Vec<u8> {
    let total_pages = 1 + data_pages.len();
    let mut page1 = build_leaf_table_page(page_size, true, schema_rows);
    page1[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    let ps_raw: u16 = if page_size == 65_536 {
        1
    } else {
        page_size as u16
    };
    page1[16..18].copy_from_slice(&ps_raw.to_be_bytes());
    page1[18] = 2; // WAL write version
    page1[19] = 2; // WAL read version
    page1[20] = 0; // reserved bytes
    page1[28..32].copy_from_slice(&(total_pages as u32).to_be_bytes());
    page1[56..60].copy_from_slice(&1_u32.to_be_bytes()); // UTF-8

    let mut db = Vec::with_capacity(page_size * total_pages);
    db.extend_from_slice(&page1);
    for p in data_pages {
        db.extend_from_slice(p);
    }
    db
}

pub(crate) fn build_test_wal(
    page_size: usize,
    big_endian: bool,
    salt1: u32,
    salt2: u32,
    frames: &[(u32, u32, &[u8])],
) -> Vec<u8> {
    let mut wal =
        Vec::with_capacity(WAL_HEADER_LEN + frames.len() * (WAL_FRAME_HEADER_LEN + page_size));
    let magic = if big_endian {
        WAL_MAGIC_BE
    } else {
        WAL_MAGIC_LE
    };
    wal.extend_from_slice(&magic.to_be_bytes());
    wal.extend_from_slice(&WAL_FORMAT_VERSION.to_be_bytes());
    wal.extend_from_slice(&(page_size as u32).to_be_bytes());
    wal.extend_from_slice(&1_u32.to_be_bytes()); // checkpoint seq
    wal.extend_from_slice(&salt1.to_be_bytes());
    wal.extend_from_slice(&salt2.to_be_bytes());
    let (h0, h1) = wal::wal_checksum(&wal[0..24], (0, 0), big_endian).expect("header cksum");
    wal.extend_from_slice(&h0.to_be_bytes());
    wal.extend_from_slice(&h1.to_be_bytes());

    let mut running = (h0, h1);
    for &(page_num, db_size_after_commit, page_data) in frames {
        let mut frame_hdr = [0u8; WAL_FRAME_HEADER_LEN];
        frame_hdr[0..4].copy_from_slice(&page_num.to_be_bytes());
        frame_hdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
        frame_hdr[8..12].copy_from_slice(&salt1.to_be_bytes());
        frame_hdr[12..16].copy_from_slice(&salt2.to_be_bytes());

        let c1 = wal::wal_checksum(&frame_hdr[0..8], running, big_endian).expect("hdr cksum");
        let c2 = wal::wal_checksum(page_data, c1, big_endian).expect("page cksum");
        frame_hdr[16..20].copy_from_slice(&c2.0.to_be_bytes());
        frame_hdr[20..24].copy_from_slice(&c2.1.to_be_bytes());
        running = c2;

        wal.extend_from_slice(&frame_hdr);
        wal.extend_from_slice(page_data);
    }
    wal
}

pub(crate) fn make_chromium_history_fixture_with_wal() -> (Vec<u8>, Vec<u8>) {
    let page_size = 4096;
    let schema = vec![(
        1,
        vec![
            SqliteValue::Text("table".to_owned()),
            SqliteValue::Text("urls".to_owned()),
            SqliteValue::Text("urls".to_owned()),
            SqliteValue::Int(2),
            SqliteValue::Text(
                r#"CREATE TABLE "urls" (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)"#
                    .to_owned(),
            ),
        ],
    )];
    let base_page2 = build_leaf_table_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://base.example.org".to_owned()),
                SqliteValue::Text("Base Page".to_owned()),
                SqliteValue::Int(2),
            ],
        )],
    );
    let db = build_test_db(page_size, &schema, &[base_page2]);

    // Committed WAL frame updates page 2 with a newer history entry.
    let wal_committed_page2 = build_leaf_table_page(
        page_size,
        false,
        &[
            (
                1,
                vec![
                    SqliteValue::Int(1),
                    SqliteValue::Text("https://base.example.org".to_owned()),
                    SqliteValue::Text("Base Page".to_owned()),
                    SqliteValue::Int(2),
                ],
            ),
            (
                2,
                vec![
                    SqliteValue::Int(2),
                    SqliteValue::Text("https://wal-committed.example.org".to_owned()),
                    SqliteValue::Text("WAL Committed".to_owned()),
                    SqliteValue::Int(9),
                ],
            ),
        ],
    );
    // Uncommitted trailing WAL frame must NOT be applied.
    let wal_uncommitted_page2 = build_leaf_table_page(
        page_size,
        false,
        &[(
            3,
            vec![
                SqliteValue::Int(3),
                SqliteValue::Text("https://uncommitted.example.org".to_owned()),
                SqliteValue::Text("Should Not Appear".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );
    let wal = build_test_wal(
        page_size,
        false,
        0x1122_3344,
        0x5566_7788,
        &[(2, 2, &wal_committed_page2), (2, 0, &wal_uncommitted_page2)],
    );
    (db, wal)
}

#[test]
fn sqlite_reader_overlays_committed_wal_frames_and_ignores_uncommitted_frames() {
    let (db, wal) = make_chromium_history_fixture_with_wal();

    let base_reader = SqliteReader::open_bytes(&db).expect("open base db");
    assert_eq!(base_reader.wal_overlaid_page_count(), 0);
    let base_history = base_reader
        .extract_chromium_history()
        .expect("base history");
    assert_eq!(base_history.len(), 1);
    assert_eq!(base_history[0].url, "https://base.example.org");

    let wal_reader = SqliteReader::open_bytes_with_wal(&db, Some(&wal)).expect("open with wal");
    assert_eq!(wal_reader.wal_overlaid_page_count(), 1);
    let wal_history = wal_reader.extract_chromium_history().expect("wal history");
    assert_eq!(wal_history.len(), 2);
    assert_eq!(wal_history[1].url, "https://wal-committed.example.org");
    assert_eq!(wal_history[1].visit_count, 9);
}

#[test]
fn sqlite_reader_wal_supports_big_endian_checksums_and_rejects_corrupt_headers() {
    let page_size = 4096;
    let schema = vec![(
        1,
        vec![
            SqliteValue::Text("table".to_owned()),
            SqliteValue::Text("history_items".to_owned()),
            SqliteValue::Text("history_items".to_owned()),
            SqliteValue::Int(2),
            SqliteValue::Text(
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)"
                    .to_owned(),
            ),
        ],
    )];
    let base_page2 = build_leaf_table_page(page_size, false, &[]);
    let db = build_test_db(page_size, &schema, &[base_page2]);

    let wal_page2 = build_leaf_table_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://webkit-wal.example.org".to_owned()),
                SqliteValue::Text("WebKit WAL".to_owned()),
                SqliteValue::Int(4),
            ],
        )],
    );
    let wal_be = build_test_wal(
        page_size,
        true,
        0xAAAA_BBBB,
        0xCCCC_DDDD,
        &[(2, 2, &wal_page2)],
    );

    let reader = SqliteReader::open_bytes_with_wal(&db, Some(&wal_be)).expect("open BE wal");
    let history = reader.extract_webkit_history().expect("webkit history");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].url, "https://webkit-wal.example.org");
    assert_eq!(history[0].title, "WebKit WAL");

    // Corrupt WAL header checksum must fail closed.
    let mut bad_wal = wal_be.clone();
    bad_wal[24] ^= 0xFF;
    assert!(matches!(
        SqliteReader::open_bytes_with_wal(&db, Some(&bad_wal)),
        Err(MigrationError::Validation(_))
    ));
}

fn build_gecko_bookmarks_db(
    page_size: usize,
    places_rows: &[(i64, Vec<SqliteValue>)],
    bookmark_rows: &[(i64, Vec<SqliteValue>)],
) -> Vec<u8> {
    let schema = vec![
        (
            1,
            vec![
                SqliteValue::Text("table".to_owned()),
                SqliteValue::Text("moz_places".to_owned()),
                SqliteValue::Text("moz_places".to_owned()),
                SqliteValue::Int(2),
                SqliteValue::Text(
                    "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR)"
                        .to_owned(),
                ),
            ],
        ),
        (
            2,
            vec![
                SqliteValue::Text("table".to_owned()),
                SqliteValue::Text("moz_bookmarks".to_owned()),
                SqliteValue::Text("moz_bookmarks".to_owned()),
                SqliteValue::Int(3),
                SqliteValue::Text(
                    "CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER, title LONGVARCHAR)"
                        .to_owned(),
                ),
            ],
        ),
    ];
    let places_page = build_leaf_table_page(page_size, false, places_rows);
    let bookmarks_page = build_leaf_table_page(page_size, false, bookmark_rows);
    build_test_db(page_size, &schema, &[places_page, bookmarks_page])
}

#[test]
fn gecko_bookmarks_reject_oom_amplification_and_oversized_fields() {
    use crate::bookmark_budget::{MAX_FOLDER_NAME_BYTES, MAX_TITLE_BYTES};

    // 1. Oversized folder name is rejected without leaking raw folder text.
    let big_folder = "G".repeat(MAX_FOLDER_NAME_BYTES + 32);
    let db_big_folder = build_gecko_bookmarks_db(
        16_384,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://example.org/".to_owned()),
                SqliteValue::Text("Ok".to_owned()),
            ],
        )],
        &[
            (
                10,
                vec![
                    SqliteValue::Int(10),
                    SqliteValue::Int(2),
                    SqliteValue::Null,
                    SqliteValue::Int(1),
                    SqliteValue::Int(0),
                    SqliteValue::Text(big_folder),
                ],
            ),
            (
                11,
                vec![
                    SqliteValue::Int(11),
                    SqliteValue::Int(1),
                    SqliteValue::Int(1),
                    SqliteValue::Int(10),
                    SqliteValue::Int(0),
                    SqliteValue::Text("Bm".to_owned()),
                ],
            ),
        ],
    );
    let err = SqliteReader::open_bytes(&db_big_folder)
        .expect("open db")
        .extract_gecko_bookmarks()
        .expect_err("oversized Gecko folder must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("GGGGGGGG"));

    // 2. Oversized title is rejected without leaking raw title text.
    let big_title = "T".repeat(MAX_TITLE_BYTES + 32);
    let db_big_title = build_gecko_bookmarks_db(
        16_384,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://example.org/".to_owned()),
                SqliteValue::Text(big_title),
            ],
        )],
        &[(
            11,
            vec![
                SqliteValue::Int(11),
                SqliteValue::Int(1),
                SqliteValue::Int(1),
                SqliteValue::Int(1),
                SqliteValue::Int(0),
                SqliteValue::Null,
            ],
        )],
    );
    let title_err = SqliteReader::open_bytes(&db_big_title)
        .expect("open db")
        .extract_gecko_bookmarks()
        .expect_err("oversized Gecko title must be rejected");
    assert!(matches!(title_err, MigrationError::Validation(_)));
    assert!(!title_err.to_string().contains("TTTTTTTT"));

    // 3. Join OOM amplification: ~1,000 bookmark rows referencing one large place + folder
    // exceeds MAX_EXTRACTED_BOOKMARK_BYTES (10 MiB) and fails fast with PayloadTooLarge.
    let shared_url = format!("https://example.org/{}", "u".repeat(3_500));
    let shared_title = "t".repeat(MAX_TITLE_BYTES);
    let shared_folder = "f".repeat(MAX_FOLDER_NAME_BYTES);

    let mut bm_rows = Vec::with_capacity(1_050);
    bm_rows.push((
        10,
        vec![
            SqliteValue::Int(10),
            SqliteValue::Int(2),
            SqliteValue::Null,
            SqliteValue::Int(1),
            SqliteValue::Int(0),
            SqliteValue::Text(shared_folder),
        ],
    ));
    for i in 0..1_020_i64 {
        let id = 100 + i;
        bm_rows.push((
            id,
            vec![
                SqliteValue::Int(id),
                SqliteValue::Int(1),
                SqliteValue::Int(1),
                SqliteValue::Int(10),
                SqliteValue::Int(i),
                SqliteValue::Null,
            ],
        ));
    }

    let amp_db = build_gecko_bookmarks_db(
        65_536,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text(shared_url),
                SqliteValue::Text(shared_title),
            ],
        )],
        &bm_rows,
    );
    let amp_err = SqliteReader::open_bytes(&amp_db)
        .expect("open amplified db")
        .extract_gecko_bookmarks()
        .expect_err("amplified Gecko bookmarks must fail fast");
    assert!(matches!(amp_err, MigrationError::PayloadTooLarge { .. }));
}

#[test]
fn gecko_bookmarks_redact_shared_place_id_and_ignore_unreferenced_places() {
    let places_rows = vec![
        (
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text(
                    "https://example.org/cb?access_token=gho_shared123&page=1#id_token=jwt_shared456"
                        .to_owned(),
                ),
                SqliteValue::Text("Shared Place".to_owned()),
            ],
        ),
        // Unreferenced moz_places row with a disallowed scheme must not break bookmark extraction.
        (
            2,
            vec![
                SqliteValue::Int(2),
                SqliteValue::Text("javascript:alert(1)".to_owned()),
                SqliteValue::Text("Unreferenced".to_owned()),
            ],
        ),
    ];
    let mut bm_rows = Vec::new();
    for i in 0..50_i64 {
        let id = 10 + i;
        bm_rows.push((
            id,
            vec![
                SqliteValue::Int(id),
                SqliteValue::Int(1),
                SqliteValue::Int(1),
                SqliteValue::Int(1),
                SqliteValue::Int(i),
                SqliteValue::Text(format!("Bookmark {i}")),
            ],
        ));
    }

    let db = build_gecko_bookmarks_db(16_384, &places_rows, &bm_rows);
    let bookmarks = SqliteReader::open_bytes(&db)
        .expect("open db")
        .extract_gecko_bookmarks()
        .expect("extract gecko bookmarks");

    assert_eq!(bookmarks.len(), 50);
    for bm in &bookmarks {
        assert!(!bm.url.contains("gho_shared123"));
        assert!(!bm.url.contains("jwt_shared456"));
        assert!(bm.url.contains("access_token=[REDACTED]"));
        assert!(bm.url.contains("id_token=[REDACTED]"));
        assert!(bm.url.contains("page=1"));
    }
}
