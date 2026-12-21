//! Adversarial security, malformed-input, and feature-parity integration test suite
//! targeting PR #197 and PR #204 Pure-Rust additions in `browser-migrator`:
//! - Pure-Rust `-wal` frame overlay parser fuzzing & integrity
//! - `sqlparser` `SQLiteDialect` schema DDL hardening
//! - SQLite disjoint cell-span, shared/cyclic overflow, varint, and decoded byte-budget enforcement
//! - `LocalDesktopProfileScraper` symlink confinement, path traversal/control-char rejection,
//!   secret redaction, and Chromium/Gecko/WebKit malformed-input handling
//! - Default (`desktop-profiles`) vs. mobile (`--no-default-features`) feature parity

#![forbid(unsafe_code)]

use browser_migrator::{
    DESKTOP_PROFILES_ENABLED, MAX_SQLITE_DB_BYTES, MAX_TABLE_DECODED_BYTES, MigrationError,
    SQLITE_HEADER_LEN, SQLITE_HEADER_MAGIC, SqliteReader, SqliteValue, TextEncoding,
    WAL_FORMAT_VERSION, WAL_FRAME_HEADER_LEN, WAL_HEADER_LEN, WAL_MAGIC_BE, WAL_MAGIC_LE,
    decode_varint,
};

#[cfg(feature = "desktop-profiles")]
use browser_migrator::{
    DesktopBrowserKind, DesktopProfileLocation, DesktopProfileScraper, LocalDesktopProfileScraper,
    ProfileScrapeAuthorization, allowed_profile_roots, read_profile_sqlite_snapshot,
    validate_profile_path,
};

const PAGE_TYPE_INTERIOR_TABLE: u8 = 0x05;
const PAGE_TYPE_LEAF_TABLE: u8 = 0x0D;

// ============================================================================
// Deterministic PRNG & Pure-Rust SQLite / WAL Fixture Builders
// ============================================================================

struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value == 0 {
        out.push(0);
        return;
    }
    if value > 0x00FF_FFFF_FFFF_FFFF {
        let mut buf = [0u8; 9];
        buf[8] = (value & 0xFF) as u8;
        let mut rem = value >> 8;
        for idx in (0..8).rev() {
            buf[idx] = ((rem & 0x7F) as u8) | 0x80;
            rem >>= 7;
        }
        out.extend_from_slice(&buf);
        return;
    }
    let mut parts = Vec::new();
    let mut v = value;
    parts.push((v & 0x7F) as u8);
    v >>= 7;
    while v > 0 {
        parts.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
    parts.reverse();
    out.extend_from_slice(&parts);
}

fn encode_record(values: &[SqliteValue]) -> Vec<u8> {
    let mut header_body = Vec::new();
    let mut data_body = Vec::new();

    for val in values {
        match val {
            SqliteValue::Null => encode_varint(0, &mut header_body),
            SqliteValue::Int(0) => encode_varint(8, &mut header_body),
            SqliteValue::Int(1) => encode_varint(9, &mut header_body),
            SqliteValue::Int(i) => {
                encode_varint(6, &mut header_body);
                data_body.extend_from_slice(&i.to_be_bytes());
            }
            SqliteValue::Float(f) => {
                encode_varint(7, &mut header_body);
                data_body.extend_from_slice(&f.to_be_bytes());
            }
            SqliteValue::Blob(bytes) => {
                encode_varint((bytes.len() as u64) * 2 + 12, &mut header_body);
                data_body.extend_from_slice(bytes);
            }
            SqliteValue::Text(text) => {
                let bytes = text.as_bytes();
                encode_varint((bytes.len() as u64) * 2 + 13, &mut header_body);
                data_body.extend_from_slice(bytes);
            }
        }
    }

    let mut hlen_buf = Vec::new();
    let approx = (header_body.len() + 1) as u64;
    encode_varint(approx, &mut hlen_buf);
    let exact = (header_body.len() + hlen_buf.len()) as u64;
    hlen_buf.clear();
    encode_varint(exact, &mut hlen_buf);
    if (header_body.len() + hlen_buf.len()) as u64 != exact {
        let exact2 = (header_body.len() + hlen_buf.len()) as u64;
        hlen_buf.clear();
        encode_varint(exact2, &mut hlen_buf);
    }

    let mut record = Vec::with_capacity(hlen_buf.len() + header_body.len() + data_body.len());
    record.extend_from_slice(&hlen_buf);
    record.extend_from_slice(&header_body);
    record.extend_from_slice(&data_body);
    record
}

fn build_leaf_page(page_size: usize, is_page_1: bool, rows: &[(i64, Vec<SqliteValue>)]) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    let hdr_off = if is_page_1 { SQLITE_HEADER_LEN } else { 0 };
    page[hdr_off] = PAGE_TYPE_LEAF_TABLE;
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(rows.len() as u16).to_be_bytes());

    let mut cursor = page_size;
    for (idx, (rowid, values)) in rows.iter().enumerate() {
        let payload = encode_record(values);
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

fn build_leaf_page_from_raw_cells(
    page_size: usize,
    is_page_1: bool,
    raw_cells: &[Vec<u8>],
) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    let hdr_off = if is_page_1 { SQLITE_HEADER_LEN } else { 0 };
    page[hdr_off] = PAGE_TYPE_LEAF_TABLE;
    page[hdr_off + 3..hdr_off + 5].copy_from_slice(&(raw_cells.len() as u16).to_be_bytes());

    let mut cursor = page_size;
    for (idx, cell) in raw_cells.iter().enumerate() {
        cursor -= cell.len();
        page[cursor..cursor + cell.len()].copy_from_slice(cell);

        let ptr_pos = hdr_off + 8 + idx * 2;
        page[ptr_pos..ptr_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    }
    page[hdr_off + 5..hdr_off + 7].copy_from_slice(&(cursor as u16).to_be_bytes());
    page
}

fn stamp_sqlite_header(page1: &mut [u8], page_size: usize, page_count: u32) {
    page1[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
    let raw_ps: u16 = if page_size == 65_536 {
        1
    } else {
        page_size as u16
    };
    page1[16..18].copy_from_slice(&raw_ps.to_be_bytes());
    page1[18] = 2; // WAL write version
    page1[19] = 2; // WAL read version
    page1[20] = 0; // reserved bytes
    page1[28..32].copy_from_slice(&page_count.to_be_bytes());
    page1[56..60].copy_from_slice(&1_u32.to_be_bytes()); // UTF-8
}

fn build_db(
    page_size: usize,
    schema_rows: &[(i64, Vec<SqliteValue>)],
    data_pages: &[Vec<u8>],
) -> Vec<u8> {
    let total_pages = (1 + data_pages.len()) as u32;
    let mut page1 = build_leaf_page(page_size, true, schema_rows);
    stamp_sqlite_header(&mut page1, page_size, total_pages);

    let mut db = Vec::with_capacity(page_size * total_pages as usize);
    db.extend_from_slice(&page1);
    for page in data_pages {
        assert_eq!(page.len(), page_size);
        db.extend_from_slice(page);
    }
    db
}

fn schema_row(name: &str, rootpage: u32, sql: &str) -> Vec<SqliteValue> {
    vec![
        SqliteValue::Text("table".to_owned()),
        SqliteValue::Text(name.to_owned()),
        SqliteValue::Text(name.to_owned()),
        SqliteValue::Int(i64::from(rootpage)),
        SqliteValue::Text(sql.to_owned()),
    ]
}

fn wal_checksum(data: &[u8], init: (u32, u32), big_endian: bool) -> (u32, u32) {
    assert_eq!(data.len() % 8, 0);
    let (mut s0, mut s1) = init;
    let (chunks, _) = data.as_chunks::<8>();
    for chunk in chunks {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

fn build_wal_header(
    page_size: u32,
    big_endian: bool,
    salt1: u32,
    salt2: u32,
) -> ([u8; WAL_HEADER_LEN], (u32, u32)) {
    let mut hdr = [0u8; WAL_HEADER_LEN];
    let magic = if big_endian {
        WAL_MAGIC_BE
    } else {
        WAL_MAGIC_LE
    };
    hdr[0..4].copy_from_slice(&magic.to_be_bytes());
    hdr[4..8].copy_from_slice(&WAL_FORMAT_VERSION.to_be_bytes());
    hdr[8..12].copy_from_slice(&page_size.to_be_bytes());
    hdr[12..16].copy_from_slice(&1_u32.to_be_bytes());
    hdr[16..20].copy_from_slice(&salt1.to_be_bytes());
    hdr[20..24].copy_from_slice(&salt2.to_be_bytes());
    let (s0, s1) = wal_checksum(&hdr[0..24], (0, 0), big_endian);
    hdr[24..28].copy_from_slice(&s0.to_be_bytes());
    hdr[28..32].copy_from_slice(&s1.to_be_bytes());
    (hdr, (s0, s1))
}

fn build_wal(
    page_size: usize,
    big_endian: bool,
    salt1: u32,
    salt2: u32,
    frames: &[(u32, u32, &[u8])],
) -> Vec<u8> {
    let (hdr, mut running) = build_wal_header(page_size as u32, big_endian, salt1, salt2);
    let mut wal =
        Vec::with_capacity(WAL_HEADER_LEN + frames.len() * (WAL_FRAME_HEADER_LEN + page_size));
    wal.extend_from_slice(&hdr);

    for &(page_num, db_size_after_commit, page_data) in frames {
        assert_eq!(page_data.len(), page_size);
        let mut frame_hdr = [0u8; WAL_FRAME_HEADER_LEN];
        frame_hdr[0..4].copy_from_slice(&page_num.to_be_bytes());
        frame_hdr[4..8].copy_from_slice(&db_size_after_commit.to_be_bytes());
        frame_hdr[8..12].copy_from_slice(&salt1.to_be_bytes());
        frame_hdr[12..16].copy_from_slice(&salt2.to_be_bytes());

        let c1 = wal_checksum(&frame_hdr[0..8], running, big_endian);
        let c2 = wal_checksum(page_data, c1, big_endian);
        frame_hdr[16..20].copy_from_slice(&c2.0.to_be_bytes());
        frame_hdr[20..24].copy_from_slice(&c2.1.to_be_bytes());
        running = c2;

        wal.extend_from_slice(&frame_hdr);
        wal.extend_from_slice(page_data);
    }

    wal
}

fn make_chromium_base_db(page_size: usize) -> Vec<u8> {
    let schema = vec![(
        1,
        schema_row(
            "urls",
            2,
            r#"CREATE TABLE "urls" (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)"#,
        ),
    )];
    let page2 = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://base.example.org/home".to_owned()),
                SqliteValue::Text("Base Home".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );
    build_db(page_size, &schema, &[page2])
}

// ============================================================================
// 1. Pure-Rust `-wal` Frame Parser Fuzzing & Integrity
// ============================================================================

#[test]
fn wal_valid_le_and_be_multiframe_commits_growth_truncation_and_uncommitted_frames() {
    let page_size = 4096;
    let base_db = make_chromium_base_db(page_size);

    for big_endian in [false, true] {
        // Multi-frame transaction 1: updates page 1 (schema pointing urls -> page 3) AND adds page 3
        // (growing database from 2 pages to 3 pages), committed on the second frame.
        let mut updated_page1 = build_leaf_page(
            page_size,
            true,
            &[(
                1,
                schema_row(
                    "urls",
                    3,
                    r#"CREATE TABLE "urls" (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)"#,
                ),
            )],
        );
        stamp_sqlite_header(&mut updated_page1, page_size, 3);

        let new_page3 = build_leaf_page(
            page_size,
            false,
            &[
                (
                    1,
                    vec![
                        SqliteValue::Int(1),
                        SqliteValue::Text("https://tx1-page3.example.org".to_owned()),
                        SqliteValue::Text("TX1 Page 3".to_owned()),
                        SqliteValue::Int(7),
                    ],
                ),
                (
                    2,
                    vec![
                        SqliteValue::Int(2),
                        SqliteValue::Text("https://tx1-second.example.org".to_owned()),
                        SqliteValue::Text("TX1 Second".to_owned()),
                        SqliteValue::Int(11),
                    ],
                ),
            ],
        );

        // Uncommitted trailing frame must NOT be applied.
        let uncommitted_page3 = build_leaf_page(
            page_size,
            false,
            &[(
                99,
                vec![
                    SqliteValue::Int(99),
                    SqliteValue::Text(
                        "https://uncommitted-should-not-appear.example.org".to_owned(),
                    ),
                    SqliteValue::Text("Uncommitted".to_owned()),
                    SqliteValue::Int(999),
                ],
            )],
        );

        let mut wal = build_wal(
            page_size,
            big_endian,
            0x1020_3040,
            0x5060_7080,
            &[
                (1, 0, &updated_page1),     // part 1 of tx 1 (uncommitted)
                (3, 3, &new_page3),         // part 2 of tx 1 (commits db_size=3)
                (3, 0, &uncommitted_page3), // trailing uncommitted frame
            ],
        );
        // Append partial/truncated frame bytes at the tail; must be safely ignored.
        wal.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03]);

        let reader =
            SqliteReader::open_bytes_with_wal(&base_db, Some(&wal)).expect("valid multi-frame WAL");
        assert_eq!(reader.header().page_count, 3);
        assert_eq!(reader.wal_overlaid_page_count(), 2);
        let history = reader.extract_chromium_history().expect("extract tx1");
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].url, "https://tx1-page3.example.org");
        assert_eq!(history[1].url, "https://tx1-second.example.org");
        assert_eq!(history[1].visit_count, 11);

        // Now test WAL truncation: tx 2 shrinks db_size_after_commit back to 2 pages,
        // which must prune page 3 from the overlay and restore page 1 pointing to page 2.
        let restored_page1 = base_db[0..page_size].to_vec();
        let tx2_page2 = build_leaf_page(
            page_size,
            false,
            &[(
                5,
                vec![
                    SqliteValue::Int(5),
                    SqliteValue::Text("https://tx2-truncated.example.org".to_owned()),
                    SqliteValue::Text("TX2 Truncated".to_owned()),
                    SqliteValue::Int(42),
                ],
            )],
        );
        let wal_trunc = build_wal(
            page_size,
            big_endian,
            0x1020_3040,
            0x5060_7080,
            &[
                (1, 0, &updated_page1),
                (3, 3, &new_page3),
                (1, 0, &restored_page1),
                (2, 2, &tx2_page2),
            ],
        );
        let reader_trunc = SqliteReader::open_bytes_with_wal(&base_db, Some(&wal_trunc))
            .expect("valid truncating WAL");
        assert_eq!(reader_trunc.header().page_count, 2);
        assert_eq!(reader_trunc.wal_overlaid_page_count(), 2);
        assert!(matches!(
            reader_trunc.read_table_rows_by_rootpage(3),
            Err(MigrationError::Validation(_))
        ));
        let hist_trunc = reader_trunc
            .extract_chromium_history()
            .expect("extract tx2");
        assert_eq!(hist_trunc.len(), 1);
        assert_eq!(hist_trunc[0].url, "https://tx2-truncated.example.org");

        // Corrupt frame checksum on tx 2 must preserve tx 1 and discard corrupt tx 2.
        let mut wal_torn = wal_trunc.clone();
        let frame3_offset = WAL_HEADER_LEN + 2 * (WAL_FRAME_HEADER_LEN + page_size);
        wal_torn[frame3_offset + WAL_FRAME_HEADER_LEN + 10] ^= 0xFF;
        let reader_torn = SqliteReader::open_bytes_with_wal(&base_db, Some(&wal_torn))
            .expect("torn frame stops cleanly");
        assert_eq!(reader_torn.header().page_count, 3);
        let hist_torn = reader_torn.extract_chromium_history().expect("tx1 intact");
        assert_eq!(hist_torn.len(), 2);
        assert_eq!(hist_torn[0].url, "https://tx1-page3.example.org");
    }
}

#[test]
fn wal_rejects_truncated_headers_bad_magic_version_page_size_checksum_salts_and_oversized() {
    let page_size = 4096;
    let base_db = make_chromium_base_db(page_size);

    // Empty WAL is a valid no-op.
    let empty_reader =
        SqliteReader::open_bytes_with_wal(&base_db, Some(&[])).expect("empty WAL is no-op");
    assert_eq!(empty_reader.wal_overlaid_page_count(), 0);

    // Truncated WAL headers (1..=31 bytes) fail closed with UnsupportedFormat.
    for len in 1..WAL_HEADER_LEN {
        let buf = vec![0x37u8; len];
        assert!(
            matches!(
                SqliteReader::open_bytes_with_wal(&base_db, Some(&buf)),
                Err(MigrationError::UnsupportedFormat(_))
            ),
            "truncated WAL len={len} must fail"
        );
    }

    // Invalid WAL magic words.
    for bad_magic in [0x0000_0000u32, 0x377F_0681, 0x377F_0684, u32::MAX] {
        let (mut hdr, _) = build_wal_header(page_size as u32, false, 1, 2);
        hdr[0..4].copy_from_slice(&bad_magic.to_be_bytes());
        assert!(matches!(
            SqliteReader::open_bytes_with_wal(&base_db, Some(&hdr)),
            Err(MigrationError::UnsupportedFormat(_))
        ));
    }

    // Unsupported WAL format versions.
    for bad_ver in [0u32, 1, 3_006_999, 3_007_001, u32::MAX] {
        let (mut hdr, _) = build_wal_header(page_size as u32, false, 1, 2);
        hdr[4..8].copy_from_slice(&bad_ver.to_be_bytes());
        assert!(matches!(
            SqliteReader::open_bytes_with_wal(&base_db, Some(&hdr)),
            Err(MigrationError::UnsupportedFormat(_))
        ));
    }

    // Zero, mismatched, and oversized WAL page sizes.
    for bad_ps in [0u32, 512, 1024, 8192, 65_536, u32::MAX] {
        let (hdr, _) = build_wal_header(bad_ps, false, 1, 2);
        assert!(
            matches!(
                SqliteReader::open_bytes_with_wal(&base_db, Some(&hdr)),
                Err(MigrationError::Validation(_))
            ),
            "bad WAL page size {bad_ps} must fail"
        );
    }

    // Flipping any byte in header bytes [8..32] (after magic & version) triggers checksum or validation error.
    let (valid_hdr, _) = build_wal_header(page_size as u32, false, 0xAABB_CCDD, 0x1122_3344);
    for idx in 12..WAL_HEADER_LEN {
        let mut mutated = valid_hdr;
        mutated[idx] ^= 0x01;
        assert!(
            matches!(
                SqliteReader::open_bytes_with_wal(&base_db, Some(&mutated)),
                Err(MigrationError::Validation(_))
            ),
            "bit-flip at WAL header byte {idx} must fail checksum"
        );
    }

    // Salt1 mismatch, Salt2 mismatch, and page_num == 0 stop cleanly without applying frames.
    let page2_override = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://stale-salt.example.org".to_owned()),
                SqliteValue::Text("Stale".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );
    for (label, mutate_frame) in [
        ("salt1 mismatch", 8usize),
        ("salt2 mismatch", 12usize),
        ("page_num == 0", 0usize),
    ] {
        let mut wal = build_wal(
            page_size,
            false,
            0x1234_5678,
            0x9ABC_DEF0,
            &[(2, 2, &page2_override)],
        );
        if mutate_frame == 0 {
            wal[WAL_HEADER_LEN..WAL_HEADER_LEN + 4].copy_from_slice(&0u32.to_be_bytes());
        } else {
            wal[WAL_HEADER_LEN + mutate_frame] ^= 0xFF;
        }
        let reader = SqliteReader::open_bytes_with_wal(&base_db, Some(&wal))
            .unwrap_or_else(|e| panic!("{label} should stop cleanly: {e}"));
        assert_eq!(
            reader.wal_overlaid_page_count(),
            0,
            "{label} must not overlay stale frame"
        );
    }

    // Integer-overflow boundary values: page_num = u32::MAX and db_size_after_commit = u32::MAX.
    let wal_max_u32 = build_wal(
        page_size,
        true,
        0xCAFE_BABE,
        0xDEAD_BEEF,
        &[(u32::MAX, u32::MAX, &page2_override)],
    );
    let reader_max = SqliteReader::open_bytes_with_wal(&base_db, Some(&wal_max_u32))
        .expect("u32::MAX frame must not panic or OOM");
    assert_eq!(reader_max.header().page_count, u32::MAX);
    // Attempting to read a non-existent high page fails closed cleanly.
    assert!(matches!(
        reader_max.read_table_rows_by_rootpage(u32::MAX - 1),
        Err(MigrationError::Validation(_))
    ));
    // Base table on page 2 remains readable without panic.
    let base_hist = reader_max
        .extract_chromium_history()
        .expect("base page 2 still readable");
    assert_eq!(base_hist.len(), 1);

    // Excessively large WAL buffer (> MAX_SQLITE_DB_BYTES) fails closed with PayloadTooLarge.
    let oversized_wal = vec![0u8; MAX_SQLITE_DB_BYTES + 1];
    assert!(matches!(
        SqliteReader::open_bytes_with_wal(&base_db, Some(&oversized_wal)),
        Err(MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        }) if actual_bytes == MAX_SQLITE_DB_BYTES + 1 && max_bytes == MAX_SQLITE_DB_BYTES
    ));
}

#[test]
fn wal_deterministic_prng_fuzzing_le_and_be_never_panics() {
    let page_size = 512;
    let base_db = make_chromium_base_db(page_size);
    let page2 = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://fuzz.example.org".to_owned()),
                SqliteValue::Text("Fuzz".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );
    let seed_wal_le = build_wal(
        page_size,
        false,
        0x1111_2222,
        0x3333_4444,
        &[(2, 2, &page2)],
    );
    let seed_wal_be = build_wal(page_size, true, 0x5555_6666, 0x7777_8888, &[(2, 2, &page2)]);

    let mut rng = XorShift64::new(0x0BAD_F00D_CAFE_1970);

    // 200 pure random WAL slices of varying lengths.
    for _ in 0..200 {
        let len = rng.next_usize(1500);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if let Ok(reader) = SqliteReader::open_bytes_with_wal(&base_db, Some(&buf)) {
            let _ = reader.list_tables();
            let _ = reader.extract_chromium_history();
        }
    }

    // 250 structured mutations of valid LE and BE WAL buffers.
    for i in 0..250 {
        let mut buf = if i % 2 == 0 {
            seed_wal_le.clone()
        } else {
            seed_wal_be.clone()
        };
        let mutations = 1 + rng.next_usize(8);
        for _ in 0..mutations {
            let pos = rng.next_usize(buf.len());
            buf[pos] ^= (rng.next_u64() & 0xFF) as u8;
        }
        if rng.next_usize(4) == 0 {
            let new_len = rng.next_usize(buf.len());
            buf.truncate(new_len);
        }
        if let Ok(reader) = SqliteReader::open_bytes_with_wal(&base_db, Some(&buf)) {
            let _ = reader.list_tables();
            let _ = reader.extract_chromium_history();
        }
    }
}

// ============================================================================
// 2. SQLite `sqlparser` Schema DDL & Disjoint Cell-Span / Overflow Hardening
// ============================================================================

#[test]
fn sqlparser_adversarial_ddl_nested_exprs_sqli_huge_columns_and_non_utf8() {
    let page_size = 4096;

    // A. Deeply nested expressions in DEFAULT/CHECK clauses (600 nested parens).
    let open = "(".repeat(600);
    let close = ")".repeat(600);
    let nested_ddl = format!(
        "CREATE TABLE urls (id INT PRIMARY KEY, url TEXT DEFAULT {open}1{close}, title TEXT, visit_count INT)"
    );
    let data_page = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://nested.example.org".to_owned()),
                SqliteValue::Text("Nested".to_owned()),
                SqliteValue::Int(3),
            ],
        )],
    );
    let db_nested = build_db(
        page_size,
        &[(1, schema_row("urls", 2, &nested_ddl))],
        std::slice::from_ref(&data_page),
    );
    let reader = SqliteReader::open_bytes(&db_nested).expect("open nested DDL db");
    let rows = reader
        .extract_chromium_history()
        .expect("deeply nested DDL must not stack overflow or fail");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].url, "https://nested.example.org");

    // B. SQL injection strings in quoted identifiers & multi-statement DDL.
    let sqli_ddl = r#"
        CREATE TABLE "urls" (
            "visit_count" INTEGER DEFAULT 0,
            "id; DROP TABLE urls; --" INTEGER PRIMARY KEY,
            [title] TEXT DEFAULT ('x''); DELETE FROM urls; --'),
            `url` TEXT NOT NULL
        ); DROP TABLE sqlite_master; --
    "#;
    let reordered_page = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(19),
                SqliteValue::Int(1),
                SqliteValue::Text("SQLi Safe Title".to_owned()),
                SqliteValue::Text("https://sqli-safe.example.org".to_owned()),
            ],
        )],
    );
    let db_sqli = build_db(
        page_size,
        &[(1, schema_row("urls", 2, sqli_ddl))],
        &[reordered_page],
    );
    let reader_sqli = SqliteReader::open_bytes(&db_sqli).expect("open sqli DDL db");
    let sqli_rows = reader_sqli
        .extract_chromium_history()
        .expect("reordered quoted DDL should extract accurately");
    assert_eq!(sqli_rows.len(), 1);
    assert_eq!(sqli_rows[0].url, "https://sqli-safe.example.org");
    assert_eq!(sqli_rows[0].title, "SQLi Safe Title");
    assert_eq!(sqli_rows[0].visit_count, 19);

    // C. Huge column count (2,500 columns) and oversized > 64 KiB DDL.
    let mut huge_ddl =
        String::from("CREATE TABLE urls (id INT, url TEXT, title TEXT, visit_count INT");
    for i in 0..2_500 {
        huge_ddl.push_str(&format!(", col_{i} TEXT"));
    }
    huge_ddl.push(')');
    assert!(huge_ddl.len() > 25_000);

    // Use 65536-byte page size so the huge DDL fits cleanly in page 1 schema record.
    let big_ps = 65_536;
    let big_data = build_leaf_page(
        big_ps,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://huge-ddl.example.org".to_owned()),
                SqliteValue::Text("Huge DDL".to_owned()),
                SqliteValue::Int(5),
            ],
        )],
    );
    let db_huge = build_db(
        big_ps,
        &[(1, schema_row("urls", 2, &huge_ddl))],
        &[big_data],
    );
    let reader_huge = SqliteReader::open_bytes(&db_huge).expect("open huge DDL db");
    let huge_rows = reader_huge
        .extract_chromium_history()
        .expect("huge column count DDL must not hang or panic");
    assert_eq!(huge_rows.len(), 1);
    assert_eq!(huge_rows[0].url, "https://huge-ddl.example.org");

    // D. Non-UTF-8 bytes injected directly into the `sql` TEXT column of `sqlite_schema`.
    let mut db_non_utf8 = build_db(
        page_size,
        &[(
            1,
            schema_row("urls", 2, "CREATE TABLE urls (id INT, url TEXT)"),
        )],
        &[data_page],
    );
    let needle = b"CREATE TABLE urls";
    let pos = db_non_utf8
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("locate DDL bytes in page 1");
    db_non_utf8[pos] = 0xFF;
    db_non_utf8[pos + 1] = 0xFE;
    let reader_non_utf8 = SqliteReader::open_bytes(&db_non_utf8).expect("header still valid");
    assert!(matches!(
        reader_non_utf8.extract_chromium_history(),
        Err(MigrationError::Validation(_))
    ));
}

#[test]
fn sqlite_disjoint_cell_spans_shared_overflow_varints_and_decoded_budget_with_wal() {
    let page_size = 512;
    let schema = vec![(
        1,
        schema_row(
            "urls",
            2,
            "CREATE TABLE urls (id INT, url TEXT, title TEXT, visit_count INT)",
        ),
    )];
    let empty_page2 = build_leaf_page(page_size, false, &[]);
    let base_db = build_db(page_size, &schema, &[empty_page2]);

    // 1. Overlapping leaf cell spans delivered via a committed `-wal` frame.
    let mut overlapping_leaf = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Text("https://overlap.example.org/payload".to_owned()),
                SqliteValue::Text("Overlap".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );
    // Point cell 1 to the exact same cell offset as cell 0 (aliased span).
    let cell0_ptr = u16::from_be_bytes([overlapping_leaf[8], overlapping_leaf[9]]);
    overlapping_leaf[3..5].copy_from_slice(&2u16.to_be_bytes());
    overlapping_leaf[10..12].copy_from_slice(&cell0_ptr.to_be_bytes());
    let wal_overlap = build_wal(page_size, false, 1, 2, &[(2, 2, &overlapping_leaf)]);
    let reader_overlap =
        SqliteReader::open_bytes_with_wal(&base_db, Some(&wal_overlap)).expect("open wal");
    assert!(matches!(
        reader_overlap.extract_chromium_history(),
        Err(MigrationError::Validation(_))
    ));

    // 2. Overlapping interior cell spans.
    let mut interior_page = vec![0u8; page_size];
    interior_page[0] = PAGE_TYPE_INTERIOR_TABLE;
    interior_page[3..5].copy_from_slice(&2u16.to_be_bytes()); // 2 cells
    interior_page[8..12].copy_from_slice(&3u32.to_be_bytes()); // right_most_page = 3
    // Cell 0 at offset 400 (5 bytes: 4-byte child page + 1-byte varint), Cell 1 at offset 402 (overlaps!).
    interior_page[12..14].copy_from_slice(&400u16.to_be_bytes());
    interior_page[14..16].copy_from_slice(&402u16.to_be_bytes());
    interior_page[400..404].copy_from_slice(&3u32.to_be_bytes());
    interior_page[404] = 0x01;
    let leaf_child = build_leaf_page(page_size, false, &[]);
    let db_interior = build_db(page_size, &schema, &[interior_page, leaf_child]);
    let reader_int = SqliteReader::open_bytes(&db_interior).expect("open interior db");
    assert!(matches!(
        reader_int.read_table_rows_by_rootpage(2),
        Err(MigrationError::Validation(_))
    ));

    // 3. Shared overflow page referenced by two distinct cells in the same leaf page.
    let u = page_size;
    let x = u - 35; // 477
    let m = ((u - 12) * 32 / 255) - 23; // 39
    let big_text = "A".repeat(600);
    let payload = encode_record(&[SqliteValue::Text(big_text)]);
    assert!(payload.len() > x);
    let k = m + ((payload.len() - m) % (u - 4));
    let local_len = if k <= x { k } else { m };

    let mut overflow_cell = Vec::new();
    encode_varint(payload.len() as u64, &mut overflow_cell);
    encode_varint(1, &mut overflow_cell);
    overflow_cell.extend_from_slice(&payload[..local_len]);
    overflow_cell.extend_from_slice(&3u32.to_be_bytes()); // first overflow page = 3

    let mut overflow_cell_2 = Vec::new();
    encode_varint(payload.len() as u64, &mut overflow_cell_2);
    encode_varint(2, &mut overflow_cell_2);
    overflow_cell_2.extend_from_slice(&payload[..local_len]);
    overflow_cell_2.extend_from_slice(&3u32.to_be_bytes()); // shares page 3!

    let leaf_shared =
        build_leaf_page_from_raw_cells(page_size, false, &[overflow_cell.clone(), overflow_cell_2]);
    let mut overflow_page3 = vec![0u8; page_size];
    overflow_page3[0..4].copy_from_slice(&0u32.to_be_bytes()); // end of chain
    let rem = &payload[local_len..];
    overflow_page3[4..4 + rem.len()].copy_from_slice(rem);

    let db_shared = build_db(page_size, &schema, &[leaf_shared, overflow_page3]);
    let reader_shared = SqliteReader::open_bytes(&db_shared).expect("open shared overflow db");
    assert!(matches!(
        reader_shared.read_table_rows_by_rootpage(2),
        Err(MigrationError::Validation(_))
    ));

    // 4. Looping / cyclic overflow chain (page 3 -> page 4 -> page 3).
    let leaf_cycle = build_leaf_page_from_raw_cells(page_size, false, &[overflow_cell]);
    let mut ov3 = vec![0u8; page_size];
    ov3[0..4].copy_from_slice(&4u32.to_be_bytes()); // points to page 4
    let mut ov4 = vec![0u8; page_size];
    ov4[0..4].copy_from_slice(&3u32.to_be_bytes()); // loops back to page 3
    let huge_payload_len = 2000u64;
    let mut cycle_cell = Vec::new();
    encode_varint(huge_payload_len, &mut cycle_cell);
    encode_varint(1, &mut cycle_cell);
    cycle_cell.extend(std::iter::repeat_n(0x41u8, local_len));
    cycle_cell.extend_from_slice(&3u32.to_be_bytes());
    let _ = leaf_cycle;
    let leaf_cycle = build_leaf_page_from_raw_cells(page_size, false, &[cycle_cell]);
    let db_cycle = build_db(page_size, &schema, &[leaf_cycle, ov3, ov4]);
    let reader_cycle = SqliteReader::open_bytes(&db_cycle).expect("open cyclic overflow db");
    assert!(matches!(
        reader_cycle.read_table_rows_by_rootpage(2),
        Err(MigrationError::Validation(_))
    ));

    // 5. Out-of-bounds / truncated varints and negative payload sizes.
    assert!(matches!(
        decode_varint(&[]),
        Err(MigrationError::Validation(_))
    ));
    assert!(matches!(
        decode_varint(&[0x80; 8]),
        Err(MigrationError::Validation(_))
    ));
    let mut neg_payload_cell = Vec::new();
    neg_payload_cell.extend_from_slice(&[0xFF; 9]); // -1i64 payload len
    neg_payload_cell.push(0x01); // rowid
    let leaf_neg = build_leaf_page_from_raw_cells(page_size, false, &[neg_payload_cell]);
    let db_neg = build_db(page_size, &schema, &[leaf_neg]);
    let reader_neg = SqliteReader::open_bytes(&db_neg).expect("open neg varint db");
    assert!(matches!(
        reader_neg.read_table_rows_by_rootpage(2),
        Err(MigrationError::Validation(_))
    ));

    // 6. Decoded byte-budget exhaustion (MAX_TABLE_DECODED_BYTES) via valid disjoint pages.
    // Construct a small DB whose leaf page contains 400 rows of 1-byte NULL/Int values,
    // and verify that when a huge record attempts to exceed MAX_TABLE_DECODED_BYTES, it fails closed.
    let budget_ps = 65_536;
    let row_blob = vec![0x42u8; 60_000];
    let single_row_page =
        build_leaf_page(budget_ps, false, &[(1, vec![SqliteValue::Blob(row_blob)])]);
    // 1100 pages * ~60,000 bytes > 64 MiB (MAX_TABLE_DECODED_BYTES) while staying under 64 MiB?
    // Actually each SqliteValue in a row with 1,800 Int(0) columns takes only ~1,803 bytes on disk,
    // but charges 1,800 * size_of::<SqliteValue>() (~57,600 bytes) in decoded memory (32x amplification)!
    let wide_values: Vec<SqliteValue> = vec![SqliteValue::Int(0); 1_800];
    let rows_per_page: Vec<(i64, Vec<SqliteValue>)> =
        (1..=35).map(|id| (id, wide_values.clone())).collect();
    let wide_leaf = build_leaf_page(budget_ps, false, &rows_per_page);
    // Each wide_leaf charges 35 * 1,800 * size_of::<SqliteValue>() (>= 35 * 1800 * 32 = ~2.0 MiB)
    // while occupying only 64 KiB on disk. 40 such pages = 2.5 MiB on disk, > 80 MiB decoded!
    let leaf_count = 40u32;
    let mut interior = vec![0u8; budget_ps];
    interior[0] = PAGE_TYPE_INTERIOR_TABLE;
    interior[3..5].copy_from_slice(&((leaf_count - 1) as u16).to_be_bytes());
    interior[8..12].copy_from_slice(&(2 + leaf_count).to_be_bytes()); // rightmost leaf page
    let mut cur = budget_ps;
    for i in 0..(leaf_count - 1) {
        let mut icell = Vec::new();
        icell.extend_from_slice(&(3 + i).to_be_bytes()); // child page 3..
        encode_varint(u64::from(i + 1) * 100, &mut icell);
        cur -= icell.len();
        interior[cur..cur + icell.len()].copy_from_slice(&icell);
        let ptr = 12 + (i as usize) * 2;
        interior[ptr..ptr + 2].copy_from_slice(&(cur as u16).to_be_bytes());
    }

    let mut pages = Vec::with_capacity(1 + leaf_count as usize);
    pages.push(interior);
    for _ in 0..leaf_count {
        pages.push(wide_leaf.clone());
    }
    let _ = single_row_page;
    let db_budget = build_db(
        budget_ps,
        &[(1, schema_row("wide", 2, "CREATE TABLE wide (c0 INT)"))],
        &pages,
    );
    assert!(db_budget.len() < 4 * 1024 * 1024);
    let reader_budget = SqliteReader::open_bytes(&db_budget).expect("open budget db");
    let budget_err = reader_budget
        .read_table_rows("wide")
        .expect_err("decoded byte budget must trip PayloadTooLarge");
    assert!(
        matches!(
            budget_err,
            MigrationError::PayloadTooLarge { max_bytes, .. } if max_bytes == MAX_TABLE_DECODED_BYTES
        ),
        "expected PayloadTooLarge at MAX_TABLE_DECODED_BYTES, got {budget_err:?}"
    );
}

// ============================================================================
// 3. `LocalDesktopProfileScraper` Security & Confinement (`desktop-profiles`)
// ============================================================================

#[cfg(feature = "desktop-profiles")]
mod desktop_scraper_adversarial {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);
    static DESKTOP_ROOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// RAII temporary profile directory under an allowed OS browser profile root.
    struct ScopedProfileDir {
        dir: PathBuf,
        created_ancestors: Vec<PathBuf>,
    }

    impl ScopedProfileDir {
        fn create_under(root: &Path, label: &str) -> Option<Self> {
            let mut missing = Vec::new();
            let mut cur = root.to_path_buf();
            while !cur.exists() {
                missing.push(cur.clone());
                let Some(parent) = cur.parent() else {
                    break;
                };
                cur = parent.to_path_buf();
            }
            if std::fs::create_dir_all(root).is_err() {
                return None;
            }
            let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = root.join(format!(
                "adv_wal_scraper_{label}_{}_{seq}",
                std::process::id()
            ));
            if std::fs::create_dir_all(&dir).is_err() {
                for ancestor in &missing {
                    let _ = std::fs::remove_dir(ancestor);
                }
                return None;
            }
            Some(Self {
                dir,
                created_ancestors: missing,
            })
        }

        fn path(&self) -> &Path {
            &self.dir
        }
    }

    impl Drop for ScopedProfileDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
            for ancestor in &self.created_ancestors {
                let _ = std::fs::remove_dir(ancestor);
            }
        }
    }

    #[test]
    fn local_scraper_rejects_traversal_nul_and_control_characters_fail_closed() {
        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scraper = LocalDesktopProfileScraper::new();
        let ff_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Firefox,
            false,
            "Adversarial traversal and control-char test",
        )
        .expect("valid auth");

        let bad_paths = [
            "",
            "   ",
            "~/.mozilla/firefox/default\0-release",
            "~/.mozilla/firefox/default\n-release",
            "~/.mozilla/firefox/default\r-release",
            "~/.mozilla/firefox/default\t-release",
            "~/.mozilla/firefox/default\x07-release",
            "~/.mozilla/firefox/default\x1b[31m-release",
            "~/.mozilla/firefox/default\x7f-release",
            "~/.mozilla/firefox/default\u{0085}-release",
            "~/.mozilla/firefox/../../../etc/passwd",
            "~/.mozilla/firefox\\..\\..\\etc\\passwd",
            "/etc/passwd",
            "~otheruser/.mozilla/firefox/default",
        ];

        for bad in bad_paths {
            let err = validate_profile_path(DesktopBrowserKind::Firefox, bad)
                .expect_err("path must be rejected");
            assert!(
                matches!(err, MigrationError::InvalidProfilePath(_)),
                "path {bad:?} gave {err:?}"
            );
            let msg = err.to_string();
            assert!(
                !msg.contains("Debug"),
                "error should be human-readable: {msg}"
            );

            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: "bad".to_owned(),
                profile_path: bad.to_owned(),
            };
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&ff_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
        }

        // Also test control characters and traversal in `read_profile_sqlite_snapshot` file_name.
        if let Some(root) = allowed_profile_roots(DesktopBrowserKind::Firefox).first()
            && let Some(scoped) = ScopedProfileDir::create_under(root, "ctrl_fname")
        {
            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: "ctrl".to_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };
            for bad_name in [
                "",
                ".",
                "..",
                "../places.sqlite",
                "sub/places.sqlite",
                "sub\\places.sqlite",
                "places.sqlite\0",
                "places\n.sqlite",
                "places\r.sqlite",
                "places\x1b.sqlite",
                "places\x7f.sqlite",
            ] {
                assert!(
                    matches!(
                        read_profile_sqlite_snapshot(&loc, bad_name, Some(&ff_auth)),
                        Err(MigrationError::InvalidProfilePath(_))
                    ),
                    "file_name {bad_name:?} must be rejected"
                );
            }
        }

        // Verify browser-mismatch Unauthorized error uses clean Display (no raw Debug).
        let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Chrome,
            false,
            "Chrome consent",
        )
        .expect("chrome auth");
        let mismatch_err = chrome_auth
            .validate_for(DesktopBrowserKind::Firefox)
            .expect_err("mismatch must fail");
        let mismatch_msg = mismatch_err.to_string();
        assert!(mismatch_msg.contains("Chrome") && mismatch_msg.contains("Firefox"));
    }

    #[cfg(unix)]
    #[test]
    fn local_scraper_symlink_confinement_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;

        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scraper = LocalDesktopProfileScraper::new();
        let outside_dir = std::env::temp_dir().join(format!(
            "adv_wal_outside_{}_{}",
            std::process::id(),
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");
        let outside_file = outside_dir.join("stolen_data");
        std::fs::write(&outside_file, b"sensitive-outside-file").expect("write outside file");

        // 1. Chromium/Chrome symlink escape tests: profile dir symlink, History, History-wal, Bookmarks, dangling.
        if let Some(chrome_root) = allowed_profile_roots(DesktopBrowserKind::Chrome).first()
            && let Some(scoped) = ScopedProfileDir::create_under(chrome_root, "chrome_sym")
        {
            let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Chrome,
                false,
                "Chrome symlink confinement test",
            )
            .expect("chrome auth");

            // A. Profile directory itself is a symlink pointing outside chrome_root.
            let escape_dir_link = chrome_root.join(format!(
                "adv_escape_dir_{}_{}",
                std::process::id(),
                DIR_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            symlink(&outside_dir, &escape_dir_link).expect("create escaping profile dir symlink");
            let escape_loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Chrome,
                profile_name: "escape".to_owned(),
                profile_path: escape_dir_link.to_string_lossy().into_owned(),
            };
            assert!(matches!(
                scraper.scrape_profile(&escape_loc, Some(&chrome_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            assert!(
                !scraper
                    .discover_profiles()
                    .iter()
                    .any(|p| p.profile_path == escape_loc.profile_path),
                "escaping symlink directory must never appear in discover_profiles"
            );
            let _ = std::fs::remove_file(&escape_dir_link);

            // B. Dangling profile directory symlink.
            let dangling_dir_link = chrome_root.join(format!(
                "adv_dangling_dir_{}_{}",
                std::process::id(),
                DIR_SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            symlink(outside_dir.join("nonexistent-target"), &dangling_dir_link)
                .expect("create dangling dir symlink");
            let dangling_loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Chrome,
                profile_name: "dangling".to_owned(),
                profile_path: dangling_dir_link.to_string_lossy().into_owned(),
            };
            assert!(matches!(
                scraper.scrape_profile(&dangling_loc, Some(&chrome_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            let _ = std::fs::remove_file(&dangling_dir_link);

            // C. `History` symlink escaping profile dir -> rejected.
            let valid_loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Chrome,
                profile_name: "sym_files".to_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };
            let hist_link = scoped.path().join("History");
            symlink(&outside_file, &hist_link).expect("symlink History -> outside");
            assert!(matches!(
                scraper.scrape_profile(&valid_loc, Some(&chrome_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            let _ = std::fs::remove_file(&hist_link);

            // D. `Bookmarks` symlink escaping profile dir -> rejected.
            let bm_link = scoped.path().join("Bookmarks");
            symlink(&outside_file, &bm_link).expect("symlink Bookmarks -> outside");
            assert!(matches!(
                scraper.scrape_profile(&valid_loc, Some(&chrome_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            let _ = std::fs::remove_file(&bm_link);

            // E. Dangling `Bookmarks` symlink -> rejected.
            symlink(outside_dir.join("dangling_bm"), &bm_link).expect("dangling Bookmarks");
            assert!(matches!(
                scraper.scrape_profile(&valid_loc, Some(&chrome_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            let _ = std::fs::remove_file(&bm_link);
        }

        // 2. Gecko/Firefox symlink escape tests: `places.sqlite` and `places.sqlite-wal`.
        if let Some(ff_root) = allowed_profile_roots(DesktopBrowserKind::Firefox).first()
            && let Some(scoped) = ScopedProfileDir::create_under(ff_root, "ff_sym")
        {
            let ff_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Firefox,
                false,
                "Firefox symlink confinement test",
            )
            .expect("firefox auth");
            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: "ff_sym".to_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };

            let places_link = scoped.path().join("places.sqlite");
            symlink(&outside_file, &places_link).expect("symlink places.sqlite -> outside");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&ff_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
            let _ = std::fs::remove_file(&places_link);

            // Real places.sqlite + escaping places.sqlite-wal symlink -> rejected.
            let db = make_chromium_base_db(4096);
            std::fs::write(&places_link, &db).expect("write places.sqlite");
            let wal_link = scoped.path().join("places.sqlite-wal");
            symlink(&outside_file, &wal_link).expect("symlink places.sqlite-wal -> outside");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&ff_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[test]
    fn local_scraper_chromium_gecko_webkit_fixtures_secret_redaction_and_malformed_inputs() {
        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scraper = LocalDesktopProfileScraper::new();
        let page_size = 4096;

        // ------------------------------------------------------------------
        // A. Chromium fixture: valid History + History-wal + Bookmarks JSON
        //    with sensitive query/fragment tokens, plus malformed JSON & WAL.
        // ------------------------------------------------------------------
        if let Some(chrome_root) = allowed_profile_roots(DesktopBrowserKind::Chrome).first()
            && let Some(scoped) = ScopedProfileDir::create_under(chrome_root, "chrome_full")
        {
            let chrome_schema = vec![(
                1,
                schema_row(
                    "urls",
                    2,
                    r#"CREATE TABLE "urls" (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)"#,
                ),
            )];
            let base_p2 = build_leaf_page(
                page_size,
                false,
                &[(
                    1,
                    vec![
                        SqliteValue::Int(1),
                        SqliteValue::Text(
                            "https://app.example.org/oauth?access_token=gho_chrome_base_secret&page=1"
                                .to_owned(),
                        ),
                        SqliteValue::Text("OAuth Base".to_owned()),
                        SqliteValue::Int(2),
                    ],
                )],
            );
            let chrome_db = build_db(page_size, &chrome_schema, &[base_p2]);
            let wal_p2 = build_leaf_page(
                page_size,
                false,
                &[
                    (
                        1,
                        vec![
                            SqliteValue::Int(1),
                            SqliteValue::Text(
                                "https://app.example.org/oauth?access_token=gho_chrome_base_secret&page=1"
                                    .to_owned(),
                            ),
                            SqliteValue::Text("OAuth Base".to_owned()),
                            SqliteValue::Int(2),
                        ],
                    ),
                    (
                        2,
                        vec![
                            SqliteValue::Int(2),
                            SqliteValue::Text(
                                "https://api.example.org/cb?api_key=sk_wal_secret_99&tab=docs#id_token=jwt_wal_secret"
                                    .to_owned(),
                            ),
                            SqliteValue::Text("WAL Secret Page".to_owned()),
                            SqliteValue::Int(5),
                        ],
                    ),
                ],
            );
            let chrome_wal = build_wal(
                page_size,
                false,
                0x1111_2222,
                0x3333_4444,
                &[(2, 2, &wal_p2)],
            );

            std::fs::write(scoped.path().join("History"), &chrome_db).expect("write History");
            std::fs::write(scoped.path().join("History-wal"), &chrome_wal)
                .expect("write History-wal");
            std::fs::write(
                scoped.path().join("Bookmarks"),
                r#"{
                    "roots": {
                        "bookmark_bar": {
                            "type": "folder",
                            "name": "Work",
                            "children": [
                                {
                                    "type": "url",
                                    "name": "Portal",
                                    "url": "https://portal.example.org/login?token=bm_secret_token_42&lang=en"
                                }
                            ]
                        }
                    }
                }"#,
            )
            .expect("write Bookmarks");

            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Chrome,
                profile_name: scoped
                    .path()
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };

            let discovered = scraper.discover_profiles();
            assert!(
                discovered
                    .iter()
                    .any(|p| p.browser == DesktopBrowserKind::Chrome
                        && p.profile_path == loc.profile_path),
                "LocalDesktopProfileScraper should discover valid Chrome fixture"
            );

            let auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Chrome,
                false,
                "Chrome full fixture scrape",
            )
            .expect("chrome auth");

            let bundle = scraper
                .scrape_profile(&loc, Some(&auth))
                .expect("valid Chrome scrape succeeds");
            assert_eq!(bundle.history.len(), 2);
            assert!(!bundle.history[0].url.contains("gho_chrome_base_secret"));
            assert!(bundle.history[0].url.contains("access_token=[REDACTED]"));
            assert!(bundle.history[0].url.contains("page=1"));

            assert!(!bundle.history[1].url.contains("sk_wal_secret_99"));
            assert!(!bundle.history[1].url.contains("jwt_wal_secret"));
            assert!(bundle.history[1].url.contains("api_key=[REDACTED]"));
            assert!(bundle.history[1].url.contains("id_token=[REDACTED]"));
            assert!(bundle.history[1].url.contains("tab=docs"));

            assert_eq!(bundle.bookmarks.len(), 1);
            assert!(!bundle.bookmarks[0].url.contains("bm_secret_token_42"));
            assert!(bundle.bookmarks[0].url.contains("token=[REDACTED]"));
            assert!(bundle.bookmarks[0].url.contains("lang=en"));

            // Malformed Bookmarks JSON fails closed.
            std::fs::write(scoped.path().join("Bookmarks"), b"{not-valid-json")
                .expect("write bad json");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&auth)),
                Err(MigrationError::Validation(_))
            ));

            // Deeply nested Bookmarks JSON (> 64 levels) fails closed cleanly.
            let mut deep_json = String::from(r#"{"roots":{"bar":"#);
            for _ in 0..70 {
                deep_json.push_str(r#"{"type":"folder","name":"f","children":["#);
            }
            deep_json.push_str(r#"{"type":"url","name":"x","url":"https://example.org"}"#);
            for _ in 0..70 {
                deep_json.push_str("]}");
            }
            deep_json.push_str("}}");
            std::fs::write(scoped.path().join("Bookmarks"), deep_json.as_bytes())
                .expect("write deep json");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&auth)),
                Err(MigrationError::Validation(_))
            ));

            // Corrupted History-wal header fails closed.
            std::fs::write(scoped.path().join("Bookmarks"), b"{}").expect("reset Bookmarks");
            std::fs::write(
                scoped.path().join("History-wal"),
                b"not-a-valid-wal-header-bytes!!",
            )
            .expect("write corrupt wal");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&auth)),
                Err(MigrationError::UnsupportedFormat(_))
            ));
        }

        // ------------------------------------------------------------------
        // B. Gecko (Firefox) fixture: places.sqlite + places.sqlite-wal
        //    with moz_places & moz_bookmarks secret redaction + corrupt WAL.
        // ------------------------------------------------------------------
        if let Some(ff_root) = allowed_profile_roots(DesktopBrowserKind::Firefox).first()
            && let Some(scoped) = ScopedProfileDir::create_under(ff_root, "gecko_full")
        {
            let gecko_schema = vec![
                (
                    1,
                    schema_row(
                        "moz_places",
                        2,
                        "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER)",
                    ),
                ),
                (
                    2,
                    schema_row(
                        "moz_bookmarks",
                        3,
                        "CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER, title LONGVARCHAR)",
                    ),
                ),
            ];
            let base_places = build_leaf_page(page_size, false, &[]);
            let base_bms = build_leaf_page(
                page_size,
                false,
                &[
                    (
                        10,
                        vec![
                            SqliteValue::Int(10),
                            SqliteValue::Int(2), // folder
                            SqliteValue::Null,
                            SqliteValue::Int(1),
                            SqliteValue::Int(0),
                            SqliteValue::Text("Research".to_owned()),
                        ],
                    ),
                    (
                        11,
                        vec![
                            SqliteValue::Int(11),
                            SqliteValue::Int(1), // bookmark
                            SqliteValue::Int(1), // fk -> moz_places.id = 1
                            SqliteValue::Int(10),
                            SqliteValue::Int(0),
                            SqliteValue::Text("Secret Docs".to_owned()),
                        ],
                    ),
                ],
            );
            let gecko_db = build_db(page_size, &gecko_schema, &[base_places, base_bms]);

            let wal_places = build_leaf_page(
                page_size,
                false,
                &[(
                    1,
                    vec![
                        SqliteValue::Int(1),
                        SqliteValue::Text(
                            "https://docs.example.org/view?secret=gecko_secret_77&q=rust"
                                .to_owned(),
                        ),
                        SqliteValue::Text("Rust Docs".to_owned()),
                        SqliteValue::Text("gro.elpmaxe.scod.".to_owned()),
                        SqliteValue::Int(8),
                    ],
                )],
            );
            let gecko_wal = build_wal(
                page_size,
                true,
                0xAAAA_1111,
                0xBBBB_2222,
                &[(2, 3, &wal_places)],
            );

            std::fs::write(scoped.path().join("places.sqlite"), &gecko_db)
                .expect("write places.sqlite");
            std::fs::write(scoped.path().join("places.sqlite-wal"), &gecko_wal)
                .expect("write places.sqlite-wal");

            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: scoped
                    .path()
                    .file_name()
                    .expect("name")
                    .to_string_lossy()
                    .into_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };
            let auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Firefox,
                false,
                "Firefox full fixture scrape",
            )
            .expect("firefox auth");

            let bundle = scraper
                .scrape_profile(&loc, Some(&auth))
                .expect("valid Firefox WAL scrape succeeds");
            assert_eq!(bundle.history.len(), 1);
            assert!(!bundle.history[0].url.contains("gecko_secret_77"));
            assert!(bundle.history[0].url.contains("secret=[REDACTED]"));
            assert!(bundle.history[0].url.contains("q=rust"));

            assert_eq!(bundle.bookmarks.len(), 1);
            assert_eq!(bundle.bookmarks[0].folder.as_deref(), Some("Research"));
            assert!(!bundle.bookmarks[0].url.contains("gecko_secret_77"));
            assert!(bundle.bookmarks[0].url.contains("secret=[REDACTED]"));

            // Corrupted places.sqlite fails closed.
            std::fs::write(scoped.path().join("places.sqlite"), b"corrupt-sqlite-bytes")
                .expect("write corrupt places.sqlite");
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&auth)),
                Err(MigrationError::UnsupportedFormat(_))
            ));
        }

        // ------------------------------------------------------------------
        // C. WebKit (Safari) fixture: non-native OS fail-closed check (Linux/Win)
        //    or live profile scrape (macOS).
        // ------------------------------------------------------------------
        let safari_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Safari,
            false,
            "Safari fixture scrape",
        )
        .expect("safari auth");
        if allowed_profile_roots(DesktopBrowserKind::Safari).is_empty() {
            let loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Safari,
                profile_name: "Safari".to_owned(),
                profile_path: "/tmp/non-native-safari".to_owned(),
            };
            assert!(matches!(
                scraper.scrape_profile(&loc, Some(&safari_auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn local_scraper_rejects_unix_fifo_without_blocking() {
        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let chrome_roots = allowed_profile_roots(DesktopBrowserKind::Chrome);
        let Some(chrome_root) = chrome_roots.first() else {
            return;
        };
        let Some(scoped) = ScopedProfileDir::create_under(chrome_root, "fifo_guard") else {
            return;
        };

        let history_fifo = scoped.path().join("History");
        let status = std::process::Command::new("mkfifo")
            .arg(&history_fifo)
            .status()
            .expect("spawn mkfifo for History");
        assert!(status.success(), "mkfifo failed for History");

        let loc = DesktopProfileLocation {
            browser: DesktopBrowserKind::Chrome,
            profile_name: scoped
                .path()
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned(),
            profile_path: scoped.path().to_string_lossy().into_owned(),
        };
        let auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Chrome,
            false,
            "FIFO non-regular file rejection test",
        )
        .expect("chrome auth");

        // Direct read_profile_sqlite_snapshot must reject the FIFO immediately without blocking.
        assert!(matches!(
            read_profile_sqlite_snapshot(&loc, "History", Some(&auth)),
            Err(MigrationError::InvalidProfilePath(_))
        ));

        // LocalDesktopProfileScraper::scrape_profile must also reject the FIFO immediately.
        let scraper = LocalDesktopProfileScraper::new();
        assert!(matches!(
            scraper.scrape_profile(&loc, Some(&auth)),
            Err(MigrationError::InvalidProfilePath(_))
        ));

        // Replace History with a regular SQLite DB and place a FIFO at History-wal.
        std::fs::remove_file(&history_fifo).expect("remove History FIFO");
        let base_db = make_chromium_base_db(4096);
        std::fs::write(&history_fifo, &base_db).expect("write regular History");

        // Without History-wal present, scrape_profile succeeds (NotFound -> Ok(None)).
        let ok_bundle = scraper
            .scrape_profile(&loc, Some(&auth))
            .expect("regular History without WAL companion should succeed");
        assert_eq!(ok_bundle.history.len(), 1);

        // With History-wal as a FIFO, scrape_profile must reject it immediately without blocking.
        let wal_fifo = scoped.path().join("History-wal");
        let wal_status = std::process::Command::new("mkfifo")
            .arg(&wal_fifo)
            .status()
            .expect("spawn mkfifo for History-wal");
        assert!(wal_status.success(), "mkfifo failed for History-wal");

        assert!(matches!(
            scraper.scrape_profile(&loc, Some(&auth)),
            Err(MigrationError::InvalidProfilePath(_))
        ));
    }
}

// ============================================================================
// 4. Feature Parity (Default `desktop-profiles` vs `--no-default-features`)
// ============================================================================

#[test]
fn feature_parity_desktop_profiles_flag_and_portable_sqlite_wal_extractors() {
    assert_eq!(DESKTOP_PROFILES_ENABLED, cfg!(feature = "desktop-profiles"));

    // Verify WebKit History.db + History.db-wal with history_visits join and secret redaction
    // works identically on both desktop and mobile (`--no-default-features`) builds.
    let page_size = 4096;
    let webkit_schema = vec![
        (
            1,
            schema_row(
                "history_items",
                2,
                "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT NOT NULL, domain_expansion TEXT, visit_count INTEGER NOT NULL)",
            ),
        ),
        (
            2,
            schema_row(
                "history_visits",
                3,
                "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER NOT NULL, visit_time REAL, title TEXT)",
            ),
        ),
    ];
    let base_items = build_leaf_page(page_size, false, &[]);
    let visits_page = build_leaf_page(
        page_size,
        false,
        &[(
            1,
            vec![
                SqliteValue::Int(1),
                SqliteValue::Int(100),
                SqliteValue::Float(700_000_000.0),
                SqliteValue::Text("WebKit Dashboard".to_owned()),
            ],
        )],
    );
    let webkit_db = build_db(page_size, &webkit_schema, &[base_items, visits_page]);

    let wal_items = build_leaf_page(
        page_size,
        false,
        &[(
            100,
            vec![
                SqliteValue::Int(100),
                SqliteValue::Text(
                    "https://webkit.example.org/dash?password=safari_pw_secret&view=compact"
                        .to_owned(),
                ),
                SqliteValue::Text("webkit.example.org".to_owned()),
                SqliteValue::Int(14),
            ],
        )],
    );
    let webkit_wal = build_wal(
        page_size,
        true,
        0xDEAD_1234,
        0xBEEF_5678,
        &[(2, 3, &wal_items)],
    );

    let reader = SqliteReader::open_bytes_with_wal(&webkit_db, Some(&webkit_wal))
        .expect("WebKit WAL reader works on all targets");
    assert_eq!(reader.header().text_encoding, TextEncoding::Utf8);
    let history = reader
        .extract_webkit_history()
        .expect("WebKit history extraction succeeds");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].title, "WebKit Dashboard");
    assert_eq!(history[0].visit_count, 14);
    assert!(!history[0].url.contains("safari_pw_secret"));
    assert!(history[0].url.contains("password=[REDACTED]"));
    assert!(history[0].url.contains("view=compact"));
}
