#![forbid(unsafe_code)]
//! Comprehensive black-box adversarial security and regression test suite for
//! `browser-migrator`.
//!
//! Covers:
//! 1. **Pure-Rust SQLite 3 binary parser fuzzing & DoS resilience** (all feature sets):
//!    - Truncated headers, invalid magic, invalid page sizes, reserved-space overflows,
//!      unsupported format versions and text encodings.
//!    - Malformed B-tree page types, cell count overflows, out-of-bounds cell pointers,
//!      cyclic interior B-tree page references, B-tree depth-cap protection, corrupted
//!      varints / serial types / UTF-8 / UTF-16 payloads, and truncated / cyclic overflow
//!      page chains.
//!    - Deterministic structured and random byte-mutation fuzzing with zero panics and
//!      bounded CPU/memory.
//! 2. **Desktop profile discovery & path-confinement hardening** (`desktop-profiles`):
//!    - Non-existent, empty, and malformed Chrome/Firefox/Edge/Brave/Safari profile
//!      directories (corrupted JSON bookmarks, truncated `History`/`places.sqlite`,
//!      oversized sparse files).
//!    - Path-traversal (`../`, NUL, tilde, non-native roots), symlink escape containment,
//!      authorization fail-closed boundaries, and invalid UTF-8 / control-character /
//!      bidi-override URL & bookmark hardening.
//! 3. **Portable cross-device bundle round-trip & adversarial inputs** (both default
//!    features and `--no-default-features` for Tablet/Phone portability):
//!    - Round-trip export/import of bookmarks, history, and settings (JSON, Argon2id +
//!      XChaCha20Poly1305 encrypted envelopes with `ExportSelection`, Netscape HTML, and
//!      RFC 4180 CSV).
//!    - Malformed/truncated JSON, Netscape HTML, and CSV inputs; deeply nested HTML
//!      `<DL>`/`<DT>` trees (DoS / stack-overflow resilience).
//!    - XSS / `<script>` / `javascript:` / `data:` / `vbscript:` / `file:` / SSRF URL
//!      rejection and HTML escaping.
//!    - Secret/credential redaction in URLs, error messages, and `Debug` summaries, plus
//!      adversarial encrypted-envelope KDF/AEAD tampering rejection.

use browser_core::{BrowserConfig, ExecutionMode};
use browser_migrator::{
    DESKTOP_PROFILES_ENABLED, ENCRYPTED_BUNDLE_VERSION, EncryptedPortableBundle, ExportSelection,
    JsonPortableMigrator, MAX_BTREE_DEPTH, MAX_PORTABLE_BUNDLE_BYTES, MAX_RECORD_COLUMNS,
    MAX_RECORD_PAYLOAD_BYTES, MAX_TABLE_DECODED_BYTES, MigrationError, PortableBookmark,
    PortableHistoryEntry, PortableMigrationBundle, PortableMigrator, PortableSettings,
    SQLITE_HEADER_LEN, SQLITE_HEADER_MAGIC, SqliteReader, SqliteValue, TextEncoding,
    ZeroizingVaultPayload, decode_varint, export_bookmarks_csv, export_bookmarks_html,
    export_history_csv, import_bookmarks_csv, import_bookmarks_html, import_history_csv,
    seal_vault_payload, unseal_vault_payload,
};

#[cfg(feature = "desktop-profiles")]
use browser_migrator::{
    DesktopBrowserKind, DesktopProfileLocation, DesktopProfileScraper, ProfileScrapeAuthorization,
    SensitiveProfileBuffer, StubDesktopProfileScraper, allowed_profile_roots,
    read_profile_sqlite_snapshot, validate_profile_path, validate_scrape_authorization,
};

// ---------------------------------------------------------------------------
// Deterministic PRNG & synthetic SQLite 3 test builder (zero external deps)
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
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

fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value <= 0x7F {
        out.push(value as u8);
        return;
    }
    let mut parts = [0u8; 9];
    let mut v = value;
    if v > 0x00FF_FFFF_FFFF_FFFF {
        parts[8] = (v & 0xFF) as u8;
        v >>= 8;
        for i in (0..8).rev() {
            parts[i] = ((v & 0x7F) as u8) | 0x80;
            v >>= 7;
        }
        out.extend_from_slice(&parts);
        return;
    }
    let mut len = 0usize;
    while v > 0 {
        parts[len] = (v & 0x7F) as u8;
        v >>= 7;
        len += 1;
    }
    for i in (0..len).rev() {
        let mut b = parts[i];
        if i > 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

fn encode_record(values: &[SqliteValue], encoding: TextEncoding) -> Vec<u8> {
    let mut header = Vec::new();
    let mut body = Vec::new();

    for val in values {
        match val {
            SqliteValue::Null => encode_varint(0, &mut header),
            SqliteValue::Int(0) => encode_varint(8, &mut header),
            SqliteValue::Int(1) => encode_varint(9, &mut header),
            SqliteValue::Int(v) if i8::try_from(*v).is_ok() => {
                encode_varint(1, &mut header);
                body.push(*v as i8 as u8);
            }
            SqliteValue::Int(v) if i16::try_from(*v).is_ok() => {
                encode_varint(2, &mut header);
                body.extend_from_slice(&(*v as i16).to_be_bytes());
            }
            SqliteValue::Int(v) if i32::try_from(*v).is_ok() => {
                encode_varint(4, &mut header);
                body.extend_from_slice(&(*v as i32).to_be_bytes());
            }
            SqliteValue::Int(v) => {
                encode_varint(6, &mut header);
                body.extend_from_slice(&v.to_be_bytes());
            }
            SqliteValue::Float(f) => {
                encode_varint(7, &mut header);
                body.extend_from_slice(&f.to_be_bytes());
            }
            SqliteValue::Blob(bytes) => {
                encode_varint((bytes.len() as u64) * 2 + 12, &mut header);
                body.extend_from_slice(bytes);
            }
            SqliteValue::Text(s) => {
                let encoded: Vec<u8> = match encoding {
                    TextEncoding::Utf8 => s.as_bytes().to_vec(),
                    TextEncoding::Utf16Le => {
                        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
                    }
                    TextEncoding::Utf16Be => {
                        s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
                    }
                };
                encode_varint((encoded.len() as u64) * 2 + 13, &mut header);
                body.extend_from_slice(&encoded);
            }
        }
    }

    let mut size_prefix = Vec::new();
    let mut total_hdr = header.len() + 1;
    loop {
        size_prefix.clear();
        encode_varint(total_hdr as u64, &mut size_prefix);
        if size_prefix.len() + header.len() == total_hdr {
            break;
        }
        total_hdr = size_prefix.len() + header.len();
    }

    let mut payload = Vec::with_capacity(total_hdr + body.len());
    payload.extend_from_slice(&size_prefix);
    payload.extend_from_slice(&header);
    payload.extend_from_slice(&body);
    payload
}

struct AdversarialSqliteDb {
    page_size: usize,
    reserved_bytes: usize,
    encoding: TextEncoding,
    pages: Vec<Vec<u8>>,
}

impl AdversarialSqliteDb {
    fn new(page_size: usize, encoding: TextEncoding) -> Self {
        let mut db = Self {
            page_size,
            reserved_bytes: 0,
            encoding,
            pages: vec![vec![0u8; page_size]],
        };
        db.write_db_header();
        db
    }

    fn usable_size(&self) -> usize {
        self.page_size - self.reserved_bytes
    }

    fn alloc_page(&mut self) -> u32 {
        self.pages.push(vec![0u8; self.page_size]);
        let count = self.pages.len() as u32;
        self.write_db_header();
        count
    }

    fn write_db_header(&mut self) {
        let page_count = self.pages.len() as u32;
        let page1 = &mut self.pages[0];
        page1[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        let raw_ps: u16 = if self.page_size == 65_536 {
            1
        } else {
            self.page_size as u16
        };
        page1[16..18].copy_from_slice(&raw_ps.to_be_bytes());
        page1[18] = 1;
        page1[19] = 1;
        page1[20] = self.reserved_bytes as u8;
        page1[21] = 64;
        page1[22] = 32;
        page1[23] = 32;
        page1[28..32].copy_from_slice(&page_count.to_be_bytes());
        let enc: u32 = match self.encoding {
            TextEncoding::Utf8 => 1,
            TextEncoding::Utf16Le => 2,
            TextEncoding::Utf16Be => 3,
        };
        page1[56..60].copy_from_slice(&enc.to_be_bytes());
    }

    fn write_raw_leaf_cells(&mut self, page_num: u32, cells: &[Vec<u8>]) {
        let u = self.usable_size();
        let header_offset = if page_num == 1 { SQLITE_HEADER_LEN } else { 0 };
        let page = &mut self.pages[(page_num - 1) as usize];
        page[header_offset] = 0x0D;
        page[header_offset + 1..header_offset + 3].copy_from_slice(&0u16.to_be_bytes());
        page[header_offset + 3..header_offset + 5]
            .copy_from_slice(&(cells.len() as u16).to_be_bytes());
        page[header_offset + 7] = 0;

        let mut content_cursor = u;
        let ptr_start = header_offset + 8;
        for (i, cell) in cells.iter().enumerate() {
            content_cursor -= cell.len();
            page[content_cursor..content_cursor + cell.len()].copy_from_slice(cell);
            let ptr_pos = ptr_start + i * 2;
            page[ptr_pos..ptr_pos + 2].copy_from_slice(&(content_cursor as u16).to_be_bytes());
        }
        let raw_area: u16 = if content_cursor == 65_536 {
            0
        } else {
            content_cursor as u16
        };
        page[header_offset + 5..header_offset + 7].copy_from_slice(&raw_area.to_be_bytes());
    }

    fn write_leaf_table_page(&mut self, page_num: u32, rows: &[(i64, Vec<SqliteValue>)]) {
        let u = self.usable_size();
        let x = u - 35;
        let m = ((u - 12) * 32 / 255) - 23;

        let mut encoded_cells = Vec::with_capacity(rows.len());
        for (rowid, values) in rows {
            let payload = encode_record(values, self.encoding);
            let mut cell = Vec::new();
            encode_varint(payload.len() as u64, &mut cell);
            encode_varint(*rowid as u64, &mut cell);
            if payload.len() <= x {
                cell.extend_from_slice(&payload);
            } else {
                let k = m + ((payload.len() - m) % (u - 4));
                let local_len = if k <= x { k } else { m };
                cell.extend_from_slice(&payload[..local_len]);
                let first_ov = self.write_overflow_chain(&payload[local_len..]);
                cell.extend_from_slice(&first_ov.to_be_bytes());
            }
            encoded_cells.push(cell);
        }
        self.write_raw_leaf_cells(page_num, &encoded_cells);
    }

    fn write_overflow_chain(&mut self, remaining: &[u8]) -> u32 {
        let data_per_page = self.usable_size() - 4;
        let chunks: Vec<&[u8]> = remaining.chunks(data_per_page).collect();
        let mut page_nums = Vec::with_capacity(chunks.len());
        for _ in 0..chunks.len() {
            page_nums.push(self.alloc_page());
        }
        for (idx, (&pg, chunk)) in page_nums.iter().zip(chunks.iter()).enumerate() {
            let next_pg = page_nums.get(idx + 1).copied().unwrap_or(0);
            let page = &mut self.pages[(pg - 1) as usize];
            page[0..4].copy_from_slice(&next_pg.to_be_bytes());
            page[4..4 + chunk.len()].copy_from_slice(chunk);
        }
        page_nums[0]
    }

    fn write_interior_table_page(
        &mut self,
        page_num: u32,
        children: &[(u32, i64)],
        right_most_page: u32,
    ) {
        let u = self.usable_size();
        let header_offset = if page_num == 1 { SQLITE_HEADER_LEN } else { 0 };
        let page = &mut self.pages[(page_num - 1) as usize];

        page[header_offset] = 0x05;
        page[header_offset + 1..header_offset + 3].copy_from_slice(&0u16.to_be_bytes());
        page[header_offset + 3..header_offset + 5]
            .copy_from_slice(&(children.len() as u16).to_be_bytes());
        page[header_offset + 7] = 0;
        page[header_offset + 8..header_offset + 12].copy_from_slice(&right_most_page.to_be_bytes());

        let mut content_cursor = u;
        let ptr_start = header_offset + 12;
        for (i, &(left_pg, key)) in children.iter().enumerate() {
            let mut cell = Vec::new();
            cell.extend_from_slice(&left_pg.to_be_bytes());
            encode_varint(key as u64, &mut cell);
            content_cursor -= cell.len();
            page[content_cursor..content_cursor + cell.len()].copy_from_slice(&cell);
            let ptr_pos = ptr_start + i * 2;
            page[ptr_pos..ptr_pos + 2].copy_from_slice(&(content_cursor as u16).to_be_bytes());
        }
        let raw_area: u16 = if content_cursor == 65_536 {
            0
        } else {
            content_cursor as u16
        };
        page[header_offset + 5..header_offset + 7].copy_from_slice(&raw_area.to_be_bytes());
    }

    fn into_bytes(mut self) -> Vec<u8> {
        self.write_db_header();
        self.pages.into_iter().flatten().collect()
    }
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

fn minimal_valid_512_header_buf() -> Vec<u8> {
    let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
    db.write_leaf_table_page(1, &[]);
    db.into_bytes()
}

// ===========================================================================
// SECTION 1: Pure-Rust SQLite 3 Binary Parser Fuzzing & DoS Resilience
// ===========================================================================

#[test]
fn sqlite_header_rejects_truncation_invalid_magic_page_sizes_reserved_and_versions() {
    let valid_base = minimal_valid_512_header_buf();

    // 1. Truncated headers (< 100 bytes)
    for len in [0usize, 1, 8, 15, 16, 17, 50, 99] {
        let err = SqliteReader::open_bytes(&valid_base[..len])
            .expect_err("header shorter than 100 bytes must fail");
        assert!(
            matches!(err, MigrationError::UnsupportedFormat(_)),
            "len={len} produced unexpected error: {err:?}"
        );
    }

    // 2. Buffer >= 100 bytes but shorter than declared page_size (512)
    for len in [100usize, 108, 256, 511] {
        let err = SqliteReader::open_bytes(&valid_base[..len])
            .expect_err("buffer shorter than one full page must fail");
        assert!(
            matches!(err, MigrationError::Validation(_)),
            "len={len} produced unexpected error: {err:?}"
        );
    }

    // 3. Invalid magic bytes (wrong header, bit-flip, missing trailing NUL, random SQLCipher)
    let mut missing_nul = valid_base.clone();
    missing_nul[15] = b'!';
    let mut flipped_magic = valid_base.clone();
    flipped_magic[0] ^= 0x01;
    let mut random_header = vec![0xA5u8; 512];
    random_header[0..4].copy_from_slice(b"RIFF");
    for bad_magic in [missing_nul, flipped_magic, random_header, vec![0u8; 512]] {
        let err = SqliteReader::open_bytes(&bad_magic).expect_err("invalid magic must fail");
        assert!(matches!(err, MigrationError::UnsupportedFormat(_)));
    }

    // 4. Invalid page sizes: 0, <512, non-power-of-two, >32768 (except 1 => 65536)
    for bad_raw_ps in [
        0u16, 2, 3, 128, 256, 511, 513, 768, 1000, 3000, 4097, 8190, 32_767, 32_769, 49_152, 65_535,
    ] {
        let mut buf = valid_base.clone();
        buf[16..18].copy_from_slice(&bad_raw_ps.to_be_bytes());
        let err =
            SqliteReader::open_bytes(&buf).expect_err("invalid SQLite page size must be rejected");
        assert!(
            matches!(err, MigrationError::Validation(_)),
            "raw_page_size={bad_raw_ps} produced unexpected error: {err:?}"
        );
    }

    // 5. Reserved-space overflows: page_size=512, MIN_USABLE_PAGE_SIZE=480 => reserved > 32 fails
    for bad_reserved in [33u8, 64, 128, 255] {
        let mut buf = valid_base.clone();
        buf[20] = bad_reserved;
        let err = SqliteReader::open_bytes(&buf)
            .expect_err("reserved space reducing usable size below 480 must fail");
        assert!(
            matches!(err, MigrationError::Validation(_)),
            "reserved={bad_reserved} produced unexpected error: {err:?}"
        );
    }
    // Boundary check: reserved = 32 on 512-byte page => usable_size == 480 succeeds.
    {
        let mut buf = valid_base.clone();
        buf[20] = 32;
        let reader = SqliteReader::open_bytes(&buf).expect("usable_size=480 is valid");
        assert_eq!(reader.header().usable_size, 480);
    }

    // 6. Unsupported format write/read versions (> 2)
    for (w, r) in [(3u8, 1u8), (1, 3), (255, 255)] {
        let mut buf = valid_base.clone();
        buf[18] = w;
        buf[19] = r;
        let err = SqliteReader::open_bytes(&buf).expect_err("unsupported format version must fail");
        assert!(matches!(err, MigrationError::UnsupportedFormat(_)));
    }

    // 7. Declared page_count exceeding actual buffer pages
    {
        let mut buf = valid_base.clone();
        buf[28..32].copy_from_slice(&5u32.to_be_bytes());
        let err =
            SqliteReader::open_bytes(&buf).expect_err("header page_count > actual pages must fail");
        assert!(matches!(err, MigrationError::Validation(_)));
    }

    // 8. Unsupported text encodings (0, 4, u32::MAX)
    for bad_enc in [0u32, 4, 99, u32::MAX] {
        let mut buf = valid_base.clone();
        buf[56..60].copy_from_slice(&bad_enc.to_be_bytes());
        let err = SqliteReader::open_bytes(&buf).expect_err("unsupported text encoding must fail");
        assert!(matches!(err, MigrationError::UnsupportedFormat(_)));
    }
}

#[test]
fn sqlite_btree_rejects_malformed_page_types_cell_count_overflows_and_oob_pointers() {
    // 1. Unsupported B-tree page types on page 1 (index interior 0x02, index leaf 0x0A, 0x00, 0xFF)
    for bad_type in [0x00u8, 0x01, 0x02, 0x04, 0x0A, 0x0C, 0xFF] {
        let mut buf = minimal_valid_512_header_buf();
        buf[SQLITE_HEADER_LEN] = bad_type;
        let reader = SqliteReader::open_bytes(&buf).expect("header valid");
        let err = reader
            .list_tables()
            .expect_err("unsupported B-tree page type must fail");
        assert!(
            matches!(err, MigrationError::UnsupportedFormat(_)),
            "page_type=0x{bad_type:02X} produced unexpected error: {err:?}"
        );
    }

    // 2. Leaf cell count overflow (u16::MAX and boundary overflow past usable_size)
    for bad_count in [250u16, 1000, u16::MAX] {
        let mut buf = minimal_valid_512_header_buf();
        buf[SQLITE_HEADER_LEN] = 0x0D;
        buf[SQLITE_HEADER_LEN + 3..SQLITE_HEADER_LEN + 5].copy_from_slice(&bad_count.to_be_bytes());
        let reader = SqliteReader::open_bytes(&buf).expect("header valid");
        assert!(matches!(
            reader.list_tables(),
            Err(MigrationError::Validation(_))
        ));
    }

    // 3. Interior cell count overflow (u16::MAX and boundary overflow)
    for bad_count in [250u16, u16::MAX] {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(1, &[(1, schema_row("t", p2, "CREATE TABLE t (a)"))]);
        db.pages[(p2 - 1) as usize][0] = 0x05;
        db.pages[(p2 - 1) as usize][3..5].copy_from_slice(&bad_count.to_be_bytes());
        db.pages[(p2 - 1) as usize][8..12].copy_from_slice(&1u32.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("t"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 4. Out-of-bounds leaf cell pointers (0, into header/ptr array, >= usable_size)
    for bad_ptr in [0u16, 50, 107, 109, 512, 600, u16::MAX] {
        let mut buf = minimal_valid_512_header_buf();
        buf[SQLITE_HEADER_LEN] = 0x0D;
        buf[SQLITE_HEADER_LEN + 3..SQLITE_HEADER_LEN + 5].copy_from_slice(&1u16.to_be_bytes());
        buf[SQLITE_HEADER_LEN + 8..SQLITE_HEADER_LEN + 10].copy_from_slice(&bad_ptr.to_be_bytes());
        let reader = SqliteReader::open_bytes(&buf).expect("header valid");
        assert!(
            matches!(reader.list_tables(), Err(MigrationError::Validation(_))),
            "leaf cell_offset={bad_ptr} must fail"
        );
    }

    // 5. Out-of-bounds interior cell pointers & out-of-bounds child page numbers
    for bad_ptr in [0u16, 11, 13, 509, 510, 512, u16::MAX] {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(1, &[(1, schema_row("t", p2, "CREATE TABLE t (a)"))]);
        let page = &mut db.pages[(p2 - 1) as usize];
        page[0] = 0x05;
        page[3..5].copy_from_slice(&1u16.to_be_bytes());
        page[8..12].copy_from_slice(&1u32.to_be_bytes());
        page[12..14].copy_from_slice(&bad_ptr.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(
            matches!(
                reader.read_table_rows("t"),
                Err(MigrationError::Validation(_))
            ),
            "interior cell_offset={bad_ptr} must fail"
        );
    }

    // 6. Interior page with out-of-bounds left_child_page / right_most_page (0 and page_count+1)
    for (left_child, right_most) in [(0u32, 3u32), (99, 3), (3, 0), (3, 99)] {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        let p3 = db.alloc_page();
        db.write_leaf_table_page(1, &[(1, schema_row("t", p2, "CREATE TABLE t (a)"))]);
        db.write_leaf_table_page(p3, &[]);
        db.write_interior_table_page(p2, &[(left_child, 1)], right_most);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("t"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 7. Interior cell with truncated trailing key varint (all bytes have continuation bit 0x80)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        let p3 = db.alloc_page();
        db.write_leaf_table_page(1, &[(1, schema_row("t", p2, "CREATE TABLE t (a)"))]);
        db.write_leaf_table_page(p3, &[]);
        let page = &mut db.pages[(p2 - 1) as usize];
        page[0] = 0x05;
        page[3..5].copy_from_slice(&1u16.to_be_bytes());
        page[8..12].copy_from_slice(&p3.to_be_bytes());
        // Place cell at offset 506: 4 bytes left_child + 2 bytes of truncated varint (0x80, 0x80)
        let cell_off: u16 = 506;
        page[12..14].copy_from_slice(&cell_off.to_be_bytes());
        page[506..510].copy_from_slice(&p3.to_be_bytes());
        page[510] = 0x80;
        page[511] = 0x80;
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("t"),
            Err(MigrationError::Validation(_))
        ));
    }
}

#[test]
fn sqlite_btree_prevents_cycles_diamonds_and_stack_overflow_depth_bombs() {
    // 1. Direct self-cycle via right_most_page (p2 -> p2)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("self_r", p2, "CREATE TABLE self_r (a)"))],
        );
        db.write_interior_table_page(p2, &[], p2);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        let err = reader
            .read_table_rows("self_r")
            .expect_err("self-loop via right_most_page must fail");
        assert!(matches!(err, MigrationError::Validation(_)));
    }

    // 2. Direct self-cycle via left_child_page (p2 -> p2)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        let p3 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("self_l", p2, "CREATE TABLE self_l (a)"))],
        );
        db.write_leaf_table_page(p3, &[]);
        db.write_interior_table_page(p2, &[(p2, 1)], p3);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("self_l"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 3. 3-node cycle (p2 -> p3 -> p4 -> p2)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        let p3 = db.alloc_page();
        let p4 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("cycle3", p2, "CREATE TABLE cycle3 (a)"))],
        );
        db.write_interior_table_page(p2, &[(p3, 1)], p3);
        db.write_interior_table_page(p3, &[(p4, 1)], p4);
        db.write_interior_table_page(p4, &[(p2, 1)], p2);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("cycle3"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 4. Shared child / diamond (p2 references p3 as both left_child and right_most)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        let p3 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("diamond", p2, "CREATE TABLE diamond (a)"))],
        );
        db.write_leaf_table_page(p3, &[(1, vec![SqliteValue::Int(42)])]);
        db.write_interior_table_page(p2, &[(p3, 1)], p3);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("diamond"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 5. Depth bomb exceeding MAX_BTREE_DEPTH (MAX_BTREE_DEPTH + 2 interior pages)
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let total_chain = MAX_BTREE_DEPTH + 3;
        let mut chain_pages = Vec::with_capacity(total_chain);
        for _ in 0..total_chain {
            chain_pages.push(db.alloc_page());
        }
        db.write_leaf_table_page(
            1,
            &[(
                1,
                schema_row("deep_tbl", chain_pages[0], "CREATE TABLE deep_tbl (a)"),
            )],
        );
        for i in 0..(total_chain - 1) {
            db.write_interior_table_page(chain_pages[i], &[], chain_pages[i + 1]);
        }
        db.write_leaf_table_page(*chain_pages.last().expect("non-empty"), &[]);

        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        let err = reader
            .read_table_rows("deep_tbl")
            .expect_err("B-tree deeper than MAX_BTREE_DEPTH must be rejected");
        assert!(matches!(err, MigrationError::Validation(_)));
    }
}

#[test]
fn sqlite_varints_serial_types_text_encodings_and_schema_validation_fail_closed() {
    // 1. Varint edge cases: empty, truncated continuation sequences, 9-byte boundaries
    assert!(matches!(
        decode_varint(&[]),
        Err(MigrationError::Validation(_))
    ));
    for len in 1..=8 {
        let truncated = vec![0x80u8; len];
        assert!(
            matches!(
                decode_varint(&truncated),
                Err(MigrationError::Validation(_))
            ),
            "truncated {len}-byte varint must fail"
        );
    }
    let nine_byte_neg_one = [0xFFu8; 9];
    assert_eq!(
        decode_varint(&nine_byte_neg_one).expect("9-byte -1"),
        (-1, 9)
    );
    let nine_byte_min = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(decode_varint(&nine_byte_min).expect("9-byte 0"), (0, 9));

    // Helper to test a single raw leaf cell inside table "t"
    let test_raw_cell = |encoding: TextEncoding, cell: Vec<u8>| -> Result<(), MigrationError> {
        let mut db = AdversarialSqliteDb::new(512, encoding);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(1, &[(1, schema_row("t", p2, "CREATE TABLE t (a)"))]);
        db.write_raw_leaf_cells(p2, &[cell]);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes)?;
        reader.read_table_rows("t").map(|_| ())
    };

    // 2. Negative payload_len (9-byte varint with MSB set => -1)
    {
        let mut cell = vec![0xFFu8; 9];
        cell.push(0x01); // rowid = 1
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::Validation(_))
        ));
    }

    // 3. Payload length exceeding MAX_RECORD_PAYLOAD_BYTES => PayloadTooLarge (without OOM)
    {
        let mut cell = Vec::new();
        encode_varint((MAX_RECORD_PAYLOAD_BYTES as u64) + 1, &mut cell);
        encode_varint(1, &mut cell);
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::PayloadTooLarge { .. })
        ));
    }

    // 4. Local payload extending past usable page size
    {
        let mut cell = Vec::new();
        encode_varint(200, &mut cell); // <= x (477), so local payload expected
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&[0x02, 0x00]); // only 2 bytes present, placed at end of page
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::Validation(_))
        ));
    }

    // 5. Record header_size == 0, header_size > payload.len(), negative header_size
    for bad_payload in [
        vec![0x00],             // header_size = 0 < header_len_bytes (1)
        vec![0x20, 0x00],       // header_size = 32 > payload.len() (2)
        vec![0xFF; 9],          // negative header_size
        vec![0x03, 0x80, 0x80], // truncated serial type varint inside header
        vec![0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], // negative serial type
    ] {
        let mut cell = Vec::new();
        encode_varint(bad_payload.len() as u64, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&bad_payload);
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::Validation(_))
        ));
    }

    // 6. Reserved internal serial types 10 and 11 => UnsupportedFormat
    for reserved_st in [10u8, 11] {
        let payload = vec![0x02, reserved_st];
        let mut cell = Vec::new();
        encode_varint(payload.len() as u64, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&payload);
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::UnsupportedFormat(_))
        ));
    }

    // 7. Truncated column bodies for serial types 1..=7 and oversized BLOB/TEXT serial types
    for (st, body_bytes) in [
        (1u64, vec![]),
        (2, vec![0x01]),
        (3, vec![0x01, 0x02]),
        (4, vec![0x01, 0x02, 0x03]),
        (5, vec![0x01; 5]),
        (6, vec![0x01; 7]),
        (7, vec![0x01; 7]),
        (12 + 2 * 50, vec![0xAA; 4]), // BLOB claiming 50 bytes, only 4 present
        (13 + 2 * 50, vec![b'a'; 4]), // TEXT claiming 50 bytes, only 4 present
    ] {
        let mut st_bytes = Vec::new();
        encode_varint(st, &mut st_bytes);
        let mut payload = Vec::new();
        encode_varint((st_bytes.len() + 1) as u64, &mut payload);
        payload.extend_from_slice(&st_bytes);
        payload.extend_from_slice(&body_bytes);

        let mut cell = Vec::new();
        encode_varint(payload.len() as u64, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&payload);
        assert!(
            matches!(
                test_raw_cell(TextEncoding::Utf8, cell),
                Err(MigrationError::Validation(_))
            ),
            "truncated serial type {st} must fail"
        );
    }

    // 8. Invalid UTF-8 in Utf8 TEXT column
    {
        let bad_utf8 = [0xFFu8, 0xFE, 0x80, 0xC0];
        let mut payload = vec![0x02, (bad_utf8.len() as u8) * 2 + 13];
        payload.extend_from_slice(&bad_utf8);
        let mut cell = Vec::new();
        encode_varint(payload.len() as u64, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&payload);
        assert!(matches!(
            test_raw_cell(TextEncoding::Utf8, cell),
            Err(MigrationError::Validation(_))
        ));
    }

    // 9. Odd byte length & lone surrogates in Utf16Le and Utf16Be TEXT columns
    for encoding in [TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        // Odd byte length (3 bytes)
        let mut odd_payload = vec![0x02, 3 * 2 + 13, 0x00, 0x41, 0x00];
        let mut odd_cell = Vec::new();
        encode_varint(odd_payload.len() as u64, &mut odd_cell);
        encode_varint(1, &mut odd_cell);
        odd_cell.append(&mut odd_payload);
        assert!(matches!(
            test_raw_cell(encoding, odd_cell),
            Err(MigrationError::Validation(_))
        ));

        // Lone high surrogate (0xD800)
        let surrogate_bytes = match encoding {
            TextEncoding::Utf16Le => 0xD800u16.to_le_bytes(),
            TextEncoding::Utf16Be => 0xD800u16.to_be_bytes(),
            TextEncoding::Utf8 => unreachable!(),
        };
        let mut sur_payload = vec![0x02, 2 * 2 + 13];
        sur_payload.extend_from_slice(&surrogate_bytes);
        let mut sur_cell = Vec::new();
        encode_varint(sur_payload.len() as u64, &mut sur_cell);
        encode_varint(1, &mut sur_cell);
        sur_cell.extend_from_slice(&sur_payload);
        assert!(matches!(
            test_raw_cell(encoding, sur_cell),
            Err(MigrationError::Validation(_))
        ));
    }

    // 10. Malformed sqlite_schema rows: <4 columns, negative rootpage, rootpage == 0
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        db.write_leaf_table_page(
            1,
            &[(
                1,
                vec![
                    SqliteValue::Text("table".to_owned()),
                    SqliteValue::Text("short".to_owned()),
                ],
            )],
        );
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.list_tables(),
            Err(MigrationError::Validation(_))
        ));
    }
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        db.write_leaf_table_page(
            1,
            &[(
                1,
                vec![
                    SqliteValue::Text("table".to_owned()),
                    SqliteValue::Text("neg_root".to_owned()),
                    SqliteValue::Text("neg_root".to_owned()),
                    SqliteValue::Int(-5),
                    SqliteValue::Null,
                ],
            )],
        );
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.list_tables(),
            Err(MigrationError::Validation(_))
        ));
    }
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("zero_root", 0, "CREATE TABLE zero_root (a)"))],
        );
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("zero_root"),
            Err(MigrationError::Validation(_))
        ));
    }
}

#[test]
fn sqlite_overflow_chains_reject_truncation_oob_and_cycles() {
    let build_overflow_db = || {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let tbl_page = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(
                1,
                schema_row(
                    "urls",
                    tbl_page,
                    "CREATE TABLE urls (id, url, title, visit_count)",
                ),
            )],
        );
        let long_title = "A".repeat(2500);
        db.write_leaf_table_page(
            tbl_page,
            &[(
                1,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://example.com/overflow".to_owned()),
                    SqliteValue::Text(long_title),
                    SqliteValue::Int(1),
                ],
            )],
        );
        db
    };

    // 1. Truncated overflow chain (next_page zeroed out on page 4 before full payload is read)
    {
        let mut db = build_overflow_db();
        // Pages: 1=schema, 2=urls leaf, 3..=overflow pages
        db.pages[3][0..4].copy_from_slice(&0u32.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("urls"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 2. Out-of-bounds overflow page pointer (page_count + 50 and u32::MAX)
    for bad_next in [999u32, u32::MAX] {
        let mut db = build_overflow_db();
        db.pages[2][0..4].copy_from_slice(&bad_next.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("urls"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 3. Self-loop overflow page (page 3 -> page 3)
    {
        let mut db = build_overflow_db();
        db.pages[2][0..4].copy_from_slice(&3u32.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("urls"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 4. 3-hop overflow cycle (page 3 -> page 4 -> page 5 -> page 3)
    {
        let mut db = build_overflow_db();
        db.pages[4][0..4].copy_from_slice(&3u32.to_be_bytes());
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("urls"),
            Err(MigrationError::Validation(_))
        ));
    }

    // 5. Leaf cell whose overflow pointer extends past usable_size
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(1, schema_row("ov_oob", p2, "CREATE TABLE ov_oob (a)"))],
        );
        // payload_len = 600 > x (477), so parser expects local_len + 4 bytes; provide only 8 bytes
        let mut cell = Vec::new();
        encode_varint(600, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&[0u8; 8]);
        db.write_raw_leaf_cells(p2, &[cell]);
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows("ov_oob"),
            Err(MigrationError::Validation(_))
        ));
    }
}

#[test]
fn sqlite_memory_amplification_aliased_cells_shared_overflow_and_budgets_rejected() {
    // Helper to build a raw leaf cell (no overflow) from rowid + record values.
    let make_local_cell = |rowid: u64, values: &[SqliteValue]| -> Vec<u8> {
        let payload = encode_record(values, TextEncoding::Utf8);
        let mut cell = Vec::new();
        encode_varint(payload.len() as u64, &mut cell);
        encode_varint(rowid, &mut cell);
        cell.extend_from_slice(&payload);
        cell
    };

    // (a) 8,192-byte synthetic SQLite 3 DB with 1,000 aliased cell pointers referencing
    //     one 3,000-byte BLOB cell must return Err(MigrationError::Validation(_)).
    {
        let mut db = AdversarialSqliteDb::new(8_192, TextEncoding::Utf8);
        let blob_cell = make_local_cell(1, &[SqliteValue::Blob(vec![0x42u8; 3_000])]);
        let cell_offset = 8_192 - blob_cell.len();
        let cell_count: u16 = 1_000;

        let page = &mut db.pages[0];
        let hdr = SQLITE_HEADER_LEN;
        page[hdr] = 0x0D; // leaf table B-tree
        page[hdr + 1..hdr + 3].copy_from_slice(&0u16.to_be_bytes());
        page[hdr + 3..hdr + 5].copy_from_slice(&cell_count.to_be_bytes());
        page[hdr + 5..hdr + 7].copy_from_slice(&(cell_offset as u16).to_be_bytes());
        page[hdr + 7] = 0;

        let ptr_start = hdr + 8;
        for i in 0..usize::from(cell_count) {
            let ptr_pos = ptr_start + i * 2;
            page[ptr_pos..ptr_pos + 2].copy_from_slice(&(cell_offset as u16).to_be_bytes());
        }
        page[cell_offset..cell_offset + blob_cell.len()].copy_from_slice(&blob_cell);

        let bytes = db.into_bytes();
        assert_eq!(bytes.len(), 8_192);
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::Validation(_))
        ));
    }

    // (b) Partially overlapping leaf cell spans (forward & reverse pointer order) and
    //     duplicate interior page cell offsets must return Err(MigrationError::Validation(_)).
    {
        // Build a cell whose payload contains a valid embedded inner cell at offset +20.
        let inner_cell = make_local_cell(2, &[SqliteValue::Int(7)]);
        let mut outer_blob = vec![0xAAu8; 40];
        // Embed inner_cell bytes inside outer_blob so both offsets decode as valid records.
        let embed_pos = 16;
        outer_blob[embed_pos..embed_pos + inner_cell.len()].copy_from_slice(&inner_cell);
        let outer_cell = make_local_cell(1, &[SqliteValue::Blob(outer_blob)]);
        // Find exact byte offset of inner_cell within outer_cell.
        let inner_rel = outer_cell
            .windows(inner_cell.len())
            .position(|w| w == inner_cell.as_slice())
            .expect("inner cell embedded in outer cell");
        assert!(inner_rel > 0);

        for reverse in [false, true] {
            let mut db = AdversarialSqliteDb::new(4_096, TextEncoding::Utf8);
            let outer_offset = 3_000usize;
            let inner_offset = outer_offset + inner_rel;
            let ptrs = if reverse {
                [inner_offset as u16, outer_offset as u16]
            } else {
                [outer_offset as u16, inner_offset as u16]
            };

            let page = &mut db.pages[0];
            let hdr = SQLITE_HEADER_LEN;
            page[hdr] = 0x0D;
            page[hdr + 3..hdr + 5].copy_from_slice(&2u16.to_be_bytes());
            page[hdr + 5..hdr + 7].copy_from_slice(&(outer_offset as u16).to_be_bytes());
            page[hdr + 8..hdr + 10].copy_from_slice(&ptrs[0].to_be_bytes());
            page[hdr + 10..hdr + 12].copy_from_slice(&ptrs[1].to_be_bytes());
            page[outer_offset..outer_offset + outer_cell.len()].copy_from_slice(&outer_cell);

            let bytes = db.into_bytes();
            let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
            assert!(
                matches!(
                    reader.read_table_rows_by_rootpage(1),
                    Err(MigrationError::Validation(_))
                ),
                "overlapping leaf cells (reverse={reverse}) must be rejected"
            );
        }

        // Duplicate cell offsets on an interior B-tree page.
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let leaf_a = db.alloc_page();
        let leaf_b = db.alloc_page();
        db.write_leaf_table_page(leaf_a, &[(1, vec![SqliteValue::Int(1)])]);
        db.write_leaf_table_page(leaf_b, &[(2, vec![SqliteValue::Int(2)])]);
        db.write_interior_table_page(1, &[(leaf_a, 1), (leaf_a, 2)], leaf_b);
        // Overwrite second interior cell pointer to alias the first interior cell offset.
        let ptr_start = SQLITE_HEADER_LEN + 12;
        let first_ptr = [db.pages[0][ptr_start], db.pages[0][ptr_start + 1]];
        db.pages[0][ptr_start + 2..ptr_start + 4].copy_from_slice(&first_ptr);

        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::Validation(_))
        ));
    }

    // (c) Shared overflow page chains across distinct disjoint leaf cells must be rejected.
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let payload = encode_record(&[SqliteValue::Blob(vec![0x55u8; 700])], TextEncoding::Utf8);
        let u = db.usable_size();
        let x = u - 35;
        let m = ((u - 12) * 32 / 255) - 23;
        assert!(payload.len() > x);
        let k = m + ((payload.len() - m) % (u - 4));
        let local_len = if k <= x { k } else { m };
        let shared_ov_page = db.write_overflow_chain(&payload[local_len..]);

        let build_ov_cell = |rowid: u64| -> Vec<u8> {
            let mut cell = Vec::new();
            encode_varint(payload.len() as u64, &mut cell);
            encode_varint(rowid, &mut cell);
            cell.extend_from_slice(&payload[..local_len]);
            cell.extend_from_slice(&shared_ov_page.to_be_bytes());
            cell
        };
        let cell1 = build_ov_cell(1);
        let cell2 = build_ov_cell(2);
        // Both cells are completely disjoint on page 1, but share `shared_ov_page`.
        db.write_raw_leaf_cells(1, &[cell1, cell2]);

        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::Validation(_))
        ));
    }

    // (d) Inflated payload_len (<= MAX_RECORD_PAYLOAD_BYTES, >> DB size) on a small DB
    //     must return Err(MigrationError::Validation(_)) without allocating payload_len bytes.
    {
        let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
        let mut cell = Vec::new();
        encode_varint(MAX_RECORD_PAYLOAD_BYTES as u64, &mut cell);
        encode_varint(1, &mut cell);
        cell.extend_from_slice(&[0u8; 40]);
        db.write_raw_leaf_cells(1, &[cell]);

        let bytes = db.into_bytes();
        assert_eq!(bytes.len(), 512);
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        assert!(matches!(
            reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::Validation(_))
        ));
    }

    // (e) Records exceeding MAX_RECORD_COLUMNS or cumulative MAX_TABLE_DECODED_BYTES.
    {
        // Exactly MAX_RECORD_COLUMNS (2,000) NULL columns must parse cleanly.
        let mut ok_db = AdversarialSqliteDb::new(4_096, TextEncoding::Utf8);
        let max_cols = vec![SqliteValue::Null; MAX_RECORD_COLUMNS];
        ok_db.write_leaf_table_page(1, &[(1, max_cols)]);
        let ok_bytes = ok_db.into_bytes();
        let ok_reader = SqliteReader::open_bytes(&ok_bytes).expect("header valid");
        let rows = ok_reader
            .read_table_rows_by_rootpage(1)
            .expect("MAX_RECORD_COLUMNS columns should succeed");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].values.len(), MAX_RECORD_COLUMNS);

        // MAX_RECORD_COLUMNS + 1 columns must fail with Validation.
        let mut too_many_cols_db = AdversarialSqliteDb::new(4_096, TextEncoding::Utf8);
        let over_cols = vec![SqliteValue::Null; MAX_RECORD_COLUMNS + 1];
        too_many_cols_db.write_leaf_table_page(1, &[(1, over_cols)]);
        let over_bytes = too_many_cols_db.into_bytes();
        let over_reader = SqliteReader::open_bytes(&over_bytes).expect("header valid");
        assert!(matches!(
            over_reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::Validation(_))
        ));

        // Cumulative decoded bytes exceeding MAX_TABLE_DECODED_BYTES via 1-byte NULL columns
        // (~32x memory amplification per column) in a ~2.3 MiB database must fail with
        // PayloadTooLarge before unbounded memory growth.
        let mut budget_db = AdversarialSqliteDb::new(65_536, TextEncoding::Utf8);
        let null_row = vec![SqliteValue::Null; MAX_RECORD_COLUMNS];
        let bytes_per_row = MAX_RECORD_COLUMNS * std::mem::size_of::<SqliteValue>();
        let rows_needed = (MAX_TABLE_DECODED_BYTES / bytes_per_row) + 2;
        let rows_per_page = 30usize; // ~60 KiB per 64 KiB page
        let leaf_count = rows_needed.div_ceil(rows_per_page);

        let mut leaf_pages = Vec::with_capacity(leaf_count);
        let mut next_rowid = 1i64;
        for _ in 0..leaf_count {
            let pg = budget_db.alloc_page();
            let mut page_rows = Vec::with_capacity(rows_per_page);
            for _ in 0..rows_per_page {
                page_rows.push((next_rowid, null_row.clone()));
                next_rowid += 1;
            }
            budget_db.write_leaf_table_page(pg, &page_rows);
            leaf_pages.push((pg, next_rowid - 1));
        }
        let (right_most, _) = leaf_pages.pop().expect("at least one leaf page");
        budget_db.write_interior_table_page(1, &leaf_pages, right_most);

        let budget_bytes = budget_db.into_bytes();
        let budget_reader = SqliteReader::open_bytes(&budget_bytes).expect("header valid");
        assert!(matches!(
            budget_reader.read_table_rows_by_rootpage(1),
            Err(MigrationError::PayloadTooLarge {
                max_bytes: MAX_TABLE_DECODED_BYTES,
                ..
            })
        ));
    }

    // (f) Valid non-monotonic disjoint cell pointers (including adjacent spans) parse cleanly.
    {
        let mut db = AdversarialSqliteDb::new(4_096, TextEncoding::Utf8);
        let c1 = make_local_cell(1, &[SqliteValue::Text("first".to_owned())]);
        let c2 = make_local_cell(2, &[SqliteValue::Text("second".to_owned())]);
        let c3 = make_local_cell(3, &[SqliteValue::Text("third".to_owned())]);
        let c4 = make_local_cell(4, &[SqliteValue::Text("fourth".to_owned())]);

        let off1 = 3_000usize;
        let off2 = 1_000usize;
        let off3 = 2_000usize;
        let off4 = off2 + c2.len(); // immediately adjacent to c2: [off2..off4) and [off4..off4+c4.len())

        let page = &mut db.pages[0];
        let hdr = SQLITE_HEADER_LEN;
        page[hdr] = 0x0D;
        page[hdr + 3..hdr + 5].copy_from_slice(&4u16.to_be_bytes());
        page[hdr + 5..hdr + 7].copy_from_slice(&(off2 as u16).to_be_bytes());

        for (i, off) in [off1, off2, off3, off4].iter().enumerate() {
            let ptr_pos = hdr + 8 + i * 2;
            page[ptr_pos..ptr_pos + 2].copy_from_slice(&(*off as u16).to_be_bytes());
        }
        page[off1..off1 + c1.len()].copy_from_slice(&c1);
        page[off2..off2 + c2.len()].copy_from_slice(&c2);
        page[off3..off3 + c3.len()].copy_from_slice(&c3);
        page[off4..off4 + c4.len()].copy_from_slice(&c4);

        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("header valid");
        let rows = reader
            .read_table_rows_by_rootpage(1)
            .expect("non-monotonic disjoint cells must parse cleanly");
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].rowid, 1);
        assert_eq!(rows[0].values[0].as_text(), Some("first"));
        assert_eq!(rows[1].rowid, 2);
        assert_eq!(rows[1].values[0].as_text(), Some("second"));
        assert_eq!(rows[2].rowid, 3);
        assert_eq!(rows[2].values[0].as_text(), Some("third"));
        assert_eq!(rows[3].rowid, 4);
        assert_eq!(rows[3].values[0].as_text(), Some("fourth"));
    }
}

#[test]
fn sqlite_deterministic_fuzzing_structured_and_random_inputs_never_panic() {
    let mut rng = SplitMix64::new(0xAD0E_55A1_514C_3301);

    // Build a rich multi-page + overflow base DB for mutation fuzzing
    let mut db = AdversarialSqliteDb::new(512, TextEncoding::Utf8);
    let root = db.alloc_page();
    let leaf1 = db.alloc_page();
    let leaf2 = db.alloc_page();
    db.write_leaf_table_page(
        1,
        &[(
            1,
            schema_row(
                "urls",
                root,
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)",
            ),
        )],
    );
    db.write_leaf_table_page(
        leaf1,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://example.org/a".to_owned()),
                SqliteValue::Text("Overflow-".repeat(80)),
                SqliteValue::Int(5),
            ],
        )],
    );
    db.write_leaf_table_page(
        leaf2,
        &[(
            2,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://example.org/b".to_owned()),
                SqliteValue::Text("Beta".to_owned()),
                SqliteValue::Int(9),
            ],
        )],
    );
    db.write_interior_table_page(root, &[(leaf1, 1)], leaf2);
    let base = db.into_bytes();

    // 400 structured mutations (bit flips, byte overwrites, truncations)
    for iter in 0..400 {
        let mut buf = base.clone();
        if iter % 5 == 0 {
            let new_len = rng.next_usize(buf.len() + 1);
            buf.truncate(new_len);
        } else {
            let flips = 1 + rng.next_usize(8);
            for _ in 0..flips {
                let idx = rng.next_usize(buf.len());
                buf[idx] = (rng.next_u64() & 0xFF) as u8;
            }
        }

        if let Ok(reader) = SqliteReader::open_bytes(&buf) {
            let _ = reader.list_tables();
            let _ = reader.read_table_rows("urls");
            let _ = reader.extract_chromium_history();
            let _ = reader.extract_gecko_history();
            let _ = reader.extract_gecko_bookmarks();
            let _ = reader.extract_webkit_history();
        }
    }

    // 200 synthetic buffers with valid SQLite magic + valid 512-byte header + random page bodies
    for _ in 0..200 {
        let pages = 1 + rng.next_usize(4);
        let mut buf = vec![0u8; pages * 512];
        buf[0..16].copy_from_slice(SQLITE_HEADER_MAGIC);
        buf[16..18].copy_from_slice(&512u16.to_be_bytes());
        buf[18] = 1;
        buf[19] = 1;
        buf[20] = (rng.next_u64() % 33) as u8;
        buf[28..32].copy_from_slice(&(pages as u32).to_be_bytes());
        let enc = 1 + (rng.next_u64() % 3) as u32;
        buf[56..60].copy_from_slice(&enc.to_be_bytes());
        for byte in &mut buf[SQLITE_HEADER_LEN..] {
            *byte = (rng.next_u64() & 0xFF) as u8;
        }

        if let Ok(reader) = SqliteReader::open_bytes(&buf) {
            let _ = reader.list_tables();
            let _ = reader.read_table_rows_by_rootpage(1);
            if pages >= 2 {
                let _ = reader.read_table_rows_by_rootpage(2);
            }
        }
    }
}

// ===========================================================================
// SECTION 2: Desktop Profile Discovery & Path-Confinement Hardening
// ===========================================================================

#[cfg(feature = "desktop-profiles")]
mod desktop_adversarial {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
    static DESKTOP_ROOT_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// RAII temporary profile directory created inside an allowed browser profile root.
    /// Tracks only directories created by this guard so cleanup never touches pre-existing
    /// user directories.
    struct ScopedProfileDir {
        profile_dir: PathBuf,
        created_ancestors: Vec<PathBuf>,
    }

    impl ScopedProfileDir {
        fn create_under(root: &Path, label: &str) -> Option<Self> {
            let mut missing = Vec::new();
            let mut cursor = Some(root);
            while let Some(dir) = cursor {
                if dir.exists() {
                    break;
                }
                missing.push(dir.to_path_buf());
                cursor = dir.parent();
            }

            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let unique_name = format!(
                ".rust-browser-adv-test-{}-{}-{seq}",
                std::process::id(),
                label
            );
            let profile_dir = root.join(unique_name);

            if std::fs::create_dir_all(&profile_dir).is_err() {
                return None;
            }

            Some(Self {
                profile_dir,
                created_ancestors: missing,
            })
        }

        fn path(&self) -> &Path {
            &self.profile_dir
        }
    }

    impl Drop for ScopedProfileDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.profile_dir);
            // Remove any empty parent directories that we created (deepest first).
            for dir in &self.created_ancestors {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }

    #[test]
    fn desktop_profiles_handles_nonexistent_empty_malformed_and_oversized_directories() {
        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        const { assert!(DESKTOP_PROFILES_ENABLED) };
        let migrator = JsonPortableMigrator;

        let browser_specs: &[(DesktopBrowserKind, &str, &str)] = &[
            (DesktopBrowserKind::Chrome, "History", "Bookmarks"),
            (
                DesktopBrowserKind::Firefox,
                "places.sqlite",
                "bookmarks.json",
            ),
            (DesktopBrowserKind::Edge, "History", "Bookmarks"),
            (DesktopBrowserKind::Brave, "History", "Bookmarks"),
            (DesktopBrowserKind::Safari, "History.db", "Bookmarks.plist"),
        ];

        for &(browser, sqlite_file, json_file) in browser_specs {
            let roots = allowed_profile_roots(browser);
            let auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
                browser,
                false,
                format!("Adversarial test consent for {browser:?}"),
            )
            .expect("valid consent");

            let Some(root) = roots.first() else {
                // On Linux, Safari/Arc have no native roots; verify validation fails closed.
                let loc = DesktopProfileLocation {
                    browser,
                    profile_name: "default".to_owned(),
                    profile_path: "/tmp/non-native-safari-profile".to_owned(),
                };
                assert!(matches!(
                    read_profile_sqlite_snapshot(&loc, sqlite_file, Some(&auth)),
                    Err(MigrationError::InvalidProfilePath(_))
                ));
                continue;
            };

            // 1. Non-existent profile directory -> ProfileNotFound
            let nonexistent =
                root.join(format!("does-not-exist-{}-{browser:?}", std::process::id()));
            let nonexistent_loc = DesktopProfileLocation {
                browser,
                profile_name: "missing".to_owned(),
                profile_path: nonexistent.to_string_lossy().into_owned(),
            };
            assert!(matches!(
                read_profile_sqlite_snapshot(&nonexistent_loc, sqlite_file, Some(&auth)),
                Err(MigrationError::ProfileNotFound(_))
            ));

            // Create a real temporary profile directory inside the allowed root
            let Some(scoped) = ScopedProfileDir::create_under(root, &format!("{browser:?}")) else {
                continue;
            };
            let loc = DesktopProfileLocation {
                browser,
                profile_name: "adversarial".to_owned(),
                profile_path: scoped.path().to_string_lossy().into_owned(),
            };

            // 2. Empty profile directory -> ProfileNotFound
            assert!(matches!(
                read_profile_sqlite_snapshot(&loc, sqlite_file, Some(&auth)),
                Err(MigrationError::ProfileNotFound(_))
            ));

            // 3. Corrupted JSON bookmarks file -> read_profile_sqlite_snapshot reads bounded bytes,
            //    and JsonPortableMigrator::import_bundle cleanly rejects the corrupted JSON.
            let corrupted_json = b"{\"roots\":{\"bookmark_bar\":{\"children\":[{\"url\":\"http://";
            std::fs::write(scoped.path().join(json_file), corrupted_json)
                .expect("write corrupted json");
            let json_buf = read_profile_sqlite_snapshot(&loc, json_file, Some(&auth))
                .expect("bounded snapshot read succeeds");
            let json_str = std::str::from_utf8(json_buf.as_bytes()).expect("valid utf-8");
            assert!(matches!(
                migrator.import_bundle(json_str),
                Err(MigrationError::Serialization(_))
            ));

            // 4. Truncated SQLite History / places.sqlite / History.db -> clean Err from SqliteReader
            let truncated_sqlite = b"SQLite format 3\0\x10\x00\x01\x01truncated";
            std::fs::write(scoped.path().join(sqlite_file), truncated_sqlite)
                .expect("write truncated sqlite");
            let sqlite_buf = read_profile_sqlite_snapshot(&loc, sqlite_file, Some(&auth))
                .expect("snapshot reads truncated file");
            assert!(matches!(
                SqliteReader::open_bytes(sqlite_buf.as_bytes()),
                Err(MigrationError::UnsupportedFormat(_))
            ));

            // 5. Oversized file (> MAX_SQLITE_DB_BYTES) using a sparse file (0 disk blocks)
            let oversized_name = "oversized.sqlite";
            let oversized_path = scoped.path().join(oversized_name);
            let file = std::fs::File::create(&oversized_path).expect("create sparse file");
            let over_cap = (browser_migrator::MAX_SQLITE_DB_BYTES as u64) + 1;
            if file.set_len(over_cap).is_ok() {
                drop(file);
                assert!(matches!(
                    read_profile_sqlite_snapshot(&loc, oversized_name, Some(&auth)),
                    Err(MigrationError::PayloadTooLarge { .. })
                ));
            }
        }
    }

    #[test]
    fn desktop_path_confinement_rejects_traversal_symlinks_and_unauthorized_access() {
        let _lock = DESKTOP_ROOT_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let scraper = StubDesktopProfileScraper;
        let ff_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Firefox,
            false,
            "Path confinement test",
        )
        .expect("valid auth");
        let chrome_auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
            DesktopBrowserKind::Chrome,
            false,
            "Chrome auth",
        )
        .expect("valid chrome auth");

        // 1. Path traversal, NUL bytes, bad tilde prefixes, relative paths, and empty paths
        for bad_path in [
            "",
            "   ",
            "relative/profile",
            "../.mozilla/firefox/default",
            "~/.mozilla/firefox/../../etc/passwd",
            "~/.mozilla/firefox/..\\..\\etc\\passwd",
            "~root/.mozilla/firefox/default",
            "~//etc/passwd",
            "~\\etc\\passwd",
            "/etc/passwd",
            "/tmp/evil-profile",
            "~/.mozilla/firefox/prof\0evil",
            "~/.config/google-chrome/Default/../etc/shadow",
        ] {
            assert!(
                matches!(
                    validate_profile_path(DesktopBrowserKind::Firefox, bad_path),
                    Err(MigrationError::InvalidProfilePath(_))
                ),
                "expected Firefox path '{bad_path}' to be rejected"
            );
            assert!(
                matches!(
                    validate_profile_path(DesktopBrowserKind::Chrome, bad_path),
                    Err(MigrationError::InvalidProfilePath(_))
                ),
                "expected Chrome path '{bad_path}' to be rejected"
            );
        }

        // 2. Cross-browser authorization mismatch and missing/revoked auth
        let ff_roots = allowed_profile_roots(DesktopBrowserKind::Firefox);
        if let Some(ff_root) = ff_roots.first() {
            let ff_loc = DesktopProfileLocation {
                browser: DesktopBrowserKind::Firefox,
                profile_name: "default-release".to_owned(),
                profile_path: ff_root
                    .join("default-release")
                    .to_string_lossy()
                    .into_owned(),
            };

            // Wrong browser token fails closed
            assert!(matches!(
                validate_scrape_authorization(&ff_loc, Some(&chrome_auth)),
                Err(MigrationError::Unauthorized(_))
            ));
            assert!(matches!(
                scraper.scrape_profile(&ff_loc, Some(&chrome_auth)),
                Err(MigrationError::Unauthorized(_))
            ));
            assert!(matches!(
                read_profile_sqlite_snapshot(&ff_loc, "places.sqlite", Some(&chrome_auth)),
                Err(MigrationError::Unauthorized(_))
            ));

            // Missing auth fails closed
            assert!(matches!(
                scraper.scrape_profile(&ff_loc, None),
                Err(MigrationError::Unauthorized(_))
            ));

            // Revoked auth fails closed
            let mut revocable = ProfileScrapeAuthorization::grant_explicit_user_consent(
                DesktopBrowserKind::Firefox,
                true,
                "Temporary consent",
            )
            .expect("valid");
            assert!(revocable.allows_keyring_access());
            revocable.revoke();
            assert!(!revocable.is_active());
            assert!(matches!(
                scraper.scrape_profile(&ff_loc, Some(&revocable)),
                Err(MigrationError::Unauthorized(_))
            ));

            // Traversal / separator file_names rejected
            for bad_file in [
                "",
                ".",
                "..",
                "../places.sqlite",
                "..\\places.sqlite",
                "nested/places.sqlite",
                "nested\\places.sqlite",
                "places\0.sqlite",
            ] {
                assert!(matches!(
                    read_profile_sqlite_snapshot(&ff_loc, bad_file, Some(&ff_auth)),
                    Err(MigrationError::InvalidProfilePath(_))
                ));
            }

            // 3. Unix symlink escape & broken symlink rejection
            #[cfg(unix)]
            if let Some(scoped) = ScopedProfileDir::create_under(ff_root, "symlink") {
                use std::os::unix::fs::symlink;

                // Symlink inside profile dir pointing outside (/etc/hosts or /tmp)
                let escaped_file = scoped.path().join("escaped.sqlite");
                let outside_target = Path::new("/etc/hosts");
                if outside_target.exists() && symlink(outside_target, &escaped_file).is_ok() {
                    let loc = DesktopProfileLocation {
                        browser: DesktopBrowserKind::Firefox,
                        profile_name: "symlink-test".to_owned(),
                        profile_path: scoped.path().to_string_lossy().into_owned(),
                    };
                    assert!(matches!(
                        read_profile_sqlite_snapshot(&loc, "escaped.sqlite", Some(&ff_auth)),
                        Err(MigrationError::InvalidProfilePath(_))
                    ));
                }

                // Broken symlink inside profile dir
                let broken_link = scoped.path().join("broken.sqlite");
                if symlink("/nonexistent/target/for/broken/symlink/test", &broken_link).is_ok() {
                    let loc = DesktopProfileLocation {
                        browser: DesktopBrowserKind::Firefox,
                        profile_name: "broken-link-test".to_owned(),
                        profile_path: scoped.path().to_string_lossy().into_owned(),
                    };
                    assert!(matches!(
                        read_profile_sqlite_snapshot(&loc, "broken.sqlite", Some(&ff_auth)),
                        Err(MigrationError::InvalidProfilePath(_))
                    ));
                }

                // Profile directory symlink pointing outside allowed root
                let escaped_dir = scoped.path().join("dir-escape");
                if symlink("/tmp", &escaped_dir).is_ok() {
                    let escaped_str = escaped_dir.to_string_lossy().into_owned();
                    assert!(matches!(
                        validate_profile_path(DesktopBrowserKind::Firefox, &escaped_str),
                        Err(MigrationError::InvalidProfilePath(_))
                    ));
                }
            }
        }

        // 4. Redaction of DesktopProfileLocation & SensitiveProfileBuffer Debug output
        let sensitive_loc = DesktopProfileLocation {
            browser: DesktopBrowserKind::Chrome,
            profile_name: "SecretWorkProfile-42".to_owned(),
            profile_path: "/home/alice/.config/google-chrome/SecretWorkProfile-42".to_owned(),
        };
        let loc_dbg = format!("{sensitive_loc:?}");
        assert!(!loc_dbg.contains("SecretWorkProfile-42"));
        assert!(!loc_dbg.contains("/home/alice"));
        assert!(loc_dbg.contains("[REDACTED]"));

        let mut buf = SensitiveProfileBuffer::new(b"super-secret-sqlite-bytes".to_vec());
        let buf_dbg = format!("{buf:?}");
        assert!(!buf_dbg.contains("super-secret-sqlite-bytes"));
        buf.clear();
        assert!(buf.is_empty());
    }
}

// ===========================================================================
// SECTION 3: Portable Cross-Device Bundle Round-Trip & Adversarial Inputs
// (Runs on BOTH default features AND `--no-default-features`)
// ===========================================================================

#[test]
fn portable_bundle_full_round_trip_across_json_encrypted_html_and_csv() {
    assert_eq!(DESKTOP_PROFILES_ENABLED, cfg!(feature = "desktop-profiles"));
    let migrator: &dyn PortableMigrator = &JsonPortableMigrator;
    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        default_homepage: "https://www.rust-lang.org/".to_owned(),
        ..BrowserConfig::default()
    };

    let bundle = PortableMigrationBundle {
        schema_version: 1,
        bookmarks: vec![
            PortableBookmark {
                title: "Rust & Cargo <2026>".to_owned(),
                url: "https://www.rust-lang.org/?tab=docs&lang=en".to_owned(),
                folder: Some("Systems & Dev".to_owned()),
            },
            PortableBookmark {
                title: "Docs.rs, \"Crates\"".to_owned(),
                url: "https://docs.rs/".to_owned(),
                folder: None,
            },
        ],
        history: vec![
            PortableHistoryEntry {
                url: "https://crates.io/crates/serde".to_owned(),
                title: "serde - crates.io".to_owned(),
                visit_count: 15,
            },
            PortableHistoryEntry {
                url: "https://doc.rust-lang.org/std/".to_owned(),
                title: "std - Rust\nStandard Library".to_owned(),
                visit_count: 99,
            },
        ],
        settings: PortableSettings { config: cfg },
    };

    // 1. Plaintext JSON round-trip
    let json = migrator.export_bundle(&bundle).expect("JSON export");
    let from_json = migrator.import_bundle(&json).expect("JSON import");
    assert_eq!(from_json, bundle);

    // 2. Encrypted Argon2id + XChaCha20Poly1305 round-trip
    let passphrase = "correct-horse-battery-staple-2026";
    let enc = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypted export");
    assert!(!enc.contains("rust-lang.org"));
    assert!(!enc.contains("crates.io"));
    let from_enc = migrator
        .import_encrypted_bundle(&enc, passphrase)
        .expect("encrypted import");
    assert_eq!(from_enc, bundle);

    // 3. Selective category export (bookmarks-only, history-only)
    let bm_only_enc = migrator
        .export_encrypted_bundle(
            &bundle,
            passphrase,
            ExportSelection {
                include_bookmarks: true,
                include_history: false,
                include_settings: false,
            },
        )
        .expect("bookmarks-only export");
    let bm_only = migrator
        .import_encrypted_bundle(&bm_only_enc, passphrase)
        .expect("bookmarks-only import");
    assert_eq!(bm_only.bookmarks, bundle.bookmarks);
    assert!(bm_only.history.is_empty());
    assert_eq!(bm_only.settings.config, BrowserConfig::default());

    // 4. Netscape HTML round-trip
    let html = export_bookmarks_html(&bundle.bookmarks).expect("HTML export");
    let from_html = import_bookmarks_html(&html).expect("HTML import");
    // Root-level bookmarks are exported before foldered bookmarks; compare as sets.
    assert_eq!(from_html.len(), bundle.bookmarks.len());
    for expected in &bundle.bookmarks {
        assert!(from_html.contains(expected));
    }

    // 5. Bookmarks CSV & History CSV round-trip
    let bm_csv = export_bookmarks_csv(&bundle.bookmarks).expect("bookmarks CSV export");
    assert_eq!(
        import_bookmarks_csv(&bm_csv).expect("bookmarks CSV import"),
        bundle.bookmarks
    );

    let hist_csv = export_history_csv(&bundle.history).expect("history CSV export");
    assert_eq!(
        import_history_csv(&hist_csv).expect("history CSV import"),
        bundle.history
    );
}

#[test]
fn portable_html_deeply_nested_dl_dt_trees_resist_dos_and_stack_overflow() {
    // Depth 64 (exact MAX_HTML_FOLDER_DEPTH boundary) succeeds.
    let mut depth_64 = String::from("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
    for i in 0..64 {
        depth_64.push_str(&format!("<DT><H3>F{i}</H3><DL><p>\n"));
    }
    depth_64.push_str("<DT><A HREF=\"https://example.org/deep\">Deep</A>\n");
    for _ in 0..64 {
        depth_64.push_str("</DL><p>\n");
    }
    let parsed = import_bookmarks_html(&depth_64).expect("depth 64 should succeed");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].url, "https://example.org/deep");

    // Depth 65 exceeds MAX_HTML_FOLDER_DEPTH and fails closed cleanly.
    let mut depth_65 = String::from("<!DOCTYPE NETSCAPE-Bookmark-file-1>\n");
    for i in 0..65 {
        depth_65.push_str(&format!("<DT><H3>F{i}</H3><DL><p>\n"));
    }
    depth_65.push_str("<DT><A HREF=\"https://example.org/too-deep\">TooDeep</A>\n");
    for _ in 0..65 {
        depth_65.push_str("</DL><p>\n");
    }
    assert!(matches!(
        import_bookmarks_html(&depth_65),
        Err(MigrationError::Validation(_))
    ));

    // Extreme DoS tree: 10,000 nested <DL><p> tags must reject immediately without stack overflow.
    let mut dos_tree = String::with_capacity(10_000 * 14);
    for _ in 0..10_000 {
        dos_tree.push_str("<DT><DL><p>");
    }
    assert!(matches!(
        import_bookmarks_html(&dos_tree),
        Err(MigrationError::Validation(_))
    ));
}

#[test]
fn portable_malformed_truncated_json_html_and_csv_fail_safely_without_panics() {
    let migrator = JsonPortableMigrator;

    // 1. Truncated & malformed JSON bundles
    let valid_json = migrator
        .export_bundle(&PortableMigrationBundle::default())
        .expect("export default");
    for cut in [0, 1, 2, 10, 32, valid_json.len() / 2, valid_json.len() - 1] {
        assert!(
            migrator.import_bundle(&valid_json[..cut]).is_err(),
            "truncated JSON at {cut} must fail"
        );
    }
    for bad_json in [
        "",
        "null",
        "[]",
        "{}",
        "{\"schema_version\":0}",
        "{\"schema_version\":2}",
        "{\"schema_version\":\"1\"}",
    ] {
        assert!(migrator.import_bundle(bad_json).is_err());
    }

    // 2. Malformed & truncated Netscape HTML (must never panic)
    for malformed_html in [
        "",
        "<",
        "<DL",
        "<DL><DT><A HREF=\"https://example.org/unclosed",
        "<DL><DT><A HREF=\"https://example.org/valid\">Unclosed Title",
        "<DL><DT><H3>Unclosed Folder",
        "<DL><DT><A>No Href</A></DL>",
        "<DL><DT><A HREF=>Empty Href</A></DL>",
        "<DL></DL></DL></DL>", // extra closing tags
        "<!-- unterminated comment <A HREF=\"javascript:alert(1)\">",
        "<DL><DT><A HREF=\"https://example.org/?q=&#999999999;&amp;&#xFFFFFFFF;&unknown;\">Entities</A></DL>",
        "<DL><DT><H3>🦀日本語</H3><DL><DT><A HREF=\"https://example.org/utf8\">🦀Title</A></DL></DL>",
    ] {
        let _ = import_bookmarks_html(malformed_html);
    }

    // 3. Malformed & truncated CSV inputs
    for bad_bm_csv in [
        "",
        "wrong,header,names\r\n",
        "title,url\r\n",
        "title,url,folder\r\nOnlyOneCol\r\n",
        "title,url,folder\r\n\"unterminated,https://example.org/,\r\n",
        "title,url,folder\r\n\"closed\"trailing,https://example.org/,\r\n",
        "title,url,folder\r\nmid\"quote,https://example.org/,\r\n",
    ] {
        assert!(
            matches!(
                import_bookmarks_csv(bad_bm_csv),
                Err(MigrationError::Validation(_))
            ),
            "malformed bookmarks CSV must fail: {bad_bm_csv:?}"
        );
    }

    for bad_hist_csv in [
        "",
        "url,title\r\n",
        "url,title,visit_count\r\nhttps://example.org/,Title,not-a-number\r\n",
        "url,title,visit_count\r\nhttps://example.org/,Title,-5\r\n",
        "url,title,visit_count\r\nhttps://example.org/,Title,999999999999999999999999\r\n",
    ] {
        assert!(
            matches!(
                import_history_csv(bad_hist_csv),
                Err(MigrationError::Validation(_))
            ),
            "malformed history CSV must fail: {bad_hist_csv:?}"
        );
    }

    // 4. Oversized payloads rejected across JSON, encrypted JSON, HTML, and CSV
    let oversized = "x".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
    assert!(matches!(
        migrator.import_bundle(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        migrator.import_encrypted_bundle(&oversized, "passphrase"),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        import_bookmarks_html(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        import_bookmarks_csv(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
    assert!(matches!(
        import_history_csv(&oversized),
        Err(MigrationError::PayloadTooLarge { .. })
    ));
}

#[test]
fn xss_dangerous_schemes_control_chars_bidi_and_credential_redaction_enforced() {
    let migrator = JsonPortableMigrator;

    // 1. Dangerous URL schemes, SSRF targets, embedded credentials, and control characters
    let disallowed_urls = [
        ("javascript:alert('secret-xss-token')", "secret-xss-token"),
        ("JAVASCRIPT:void(0)//tok=hidden1", "hidden1"),
        (
            "data:text/html,<script>alert('secret-data')</script>",
            "secret-data",
        ),
        ("vbscript:msgbox('secret-vbs')", "secret-vbs"),
        ("file:///etc/passwd", "/etc/passwd"),
        ("ftp://ftp.example.org/secret-file", "secret-file"),
        (
            "http://127.0.0.1:9000/admin?key=secret-loopback",
            "secret-loopback",
        ),
        (
            "http://169.254.169.254/latest/meta-data/?tok=secret-imds",
            "secret-imds",
        ),
        ("http://[::1]:8080/internal-secret", "internal-secret"),
        ("http://0x7f000001/hex-secret", "hex-secret"),
        (
            "https://alice:hunter2-secret@example.org/account",
            "hunter2-secret",
        ),
        ("https://example.org/ctrl\x00null-secret", "null-secret"),
        (
            "https://example.org/crlf\r\nX-Injected: secret-hdr",
            "secret-hdr",
        ),
        ("https://example.org/bel\x07-secret", "bel"),
    ];

    for (bad_url, secret_marker) in disallowed_urls {
        // Portable JSON bundle (bookmark)
        let mut bm_bundle = PortableMigrationBundle::default();
        bm_bundle.bookmarks.push(PortableBookmark {
            title: "Adversarial".to_owned(),
            url: bad_url.to_owned(),
            folder: None,
        });
        let encoded = serde_json::to_string_pretty(&bm_bundle).expect("raw fixture");
        let err = migrator
            .import_bundle(&encoded)
            .expect_err("disallowed bookmark URL must be rejected");
        let msg = err.to_string();
        assert!(
            matches!(err, MigrationError::Validation(_)),
            "url={bad_url:?} gave {err:?}"
        );
        assert!(
            !msg.contains(secret_marker),
            "error leaked secret marker '{secret_marker}': {msg}"
        );

        // Portable JSON bundle (history)
        let mut hist_bundle = PortableMigrationBundle::default();
        hist_bundle.history.push(PortableHistoryEntry {
            url: bad_url.to_owned(),
            title: "Adversarial".to_owned(),
            visit_count: 1,
        });
        let encoded = serde_json::to_string_pretty(&hist_bundle).expect("raw fixture");
        let err = migrator
            .import_bundle(&encoded)
            .expect_err("disallowed history URL must be rejected");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains(secret_marker));

        // Netscape HTML import
        let html = format!(
            "<!DOCTYPE NETSCAPE-Bookmark-file-1><DL><DT><A HREF=\"{bad_url}\">Bad</A></DL>"
        );
        if let Err(err) = import_bookmarks_html(&html) {
            assert!(matches!(err, MigrationError::Validation(_)));
            assert!(!err.to_string().contains(secret_marker));
        } else {
            panic!("HTML importer accepted disallowed URL: {bad_url:?}");
        }

        // CSV bookmarks import
        let escaped_csv_url = bad_url.replace('"', "\"\"");
        let csv_bm = format!("title,url,folder\r\nBad,\"{escaped_csv_url}\",\r\n");
        let err = import_bookmarks_csv(&csv_bm).expect_err("CSV must reject disallowed URL");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains(secret_marker));

        // SQLite Chromium history extractor
        let mut db = AdversarialSqliteDb::new(4096, TextEncoding::Utf8);
        let p2 = db.alloc_page();
        db.write_leaf_table_page(
            1,
            &[(
                1,
                schema_row(
                    "urls",
                    p2,
                    "CREATE TABLE urls (id, url, title, visit_count)",
                ),
            )],
        );
        db.write_leaf_table_page(
            p2,
            &[(
                1,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text(bad_url.to_owned()),
                    SqliteValue::Text("Title".to_owned()),
                    SqliteValue::Int(1),
                ],
            )],
        );
        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("open db");
        let err = reader
            .extract_chromium_history()
            .expect_err("SQLite extractor must reject disallowed URL");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains(secret_marker));
    }

    // 2. HTML-entity-obfuscated javascript: scheme (&#106;avascript: / &#x6A;avascript:)
    for obfuscated in [
        "<DL><DT><A HREF=\"&#106;avascript:alert('secret-obf1')\">Obf1</A></DL>",
        "<DL><DT><A HREF=\"&#x6A;avascript:alert('secret-obf2')\">Obf2</A></DL>",
        "<DL><DT><A HREF=\"&#100;ata:text/html,secret-obf3\">Obf3</A></DL>",
    ] {
        let err = import_bookmarks_html(obfuscated)
            .expect_err("HTML-entity-obfuscated dangerous URL must be rejected");
        assert!(matches!(err, MigrationError::Validation(_)));
        assert!(!err.to_string().contains("secret-obf"));
    }

    // 3. XSS payloads, control chars, and bidi overrides in bookmark titles/folders
    let xss_and_bidi_bookmarks = vec![
        PortableBookmark {
            title: "<script>alert('xss')</script>".to_owned(),
            url: "https://example.org/safe".to_owned(),
            folder: Some("\"><img src=x onerror=alert(1)>".to_owned()),
        },
        PortableBookmark {
            title: "Invoice \u{202E}fdp.exe\u{202C} \u{2066}isolated\u{2069}".to_owned(),
            url: "https://example.org/bidi".to_owned(),
            folder: Some("Folder\u{202E}RLO".to_owned()),
        },
    ];
    let exported_html = export_bookmarks_html(&xss_and_bidi_bookmarks).expect("HTML export");
    // Raw unescaped <script> and <img tags must NEVER appear in exported Netscape HTML.
    assert!(!exported_html.contains("<script>"));
    assert!(!exported_html.contains("<img "));
    assert!(exported_html.contains("&lt;script&gt;"));
    let roundtripped = import_bookmarks_html(&exported_html).expect("HTML round-trip");
    assert_eq!(roundtripped, xss_and_bidi_bookmarks);

    // 4. Debug summary redaction across portable & SQLite types
    let secret_bm = PortableBookmark {
        title: "Secret-Title-XYZ".to_owned(),
        url: "https://example.org/?api_key=SECRET_API_KEY_999".to_owned(),
        folder: Some("Secret-Folder-ABC".to_owned()),
    };
    let bm_dbg = format!("{secret_bm:?}");
    assert!(!bm_dbg.contains("Secret-Title-XYZ"));
    assert!(!bm_dbg.contains("SECRET_API_KEY_999"));
    assert!(!bm_dbg.contains("Secret-Folder-ABC"));

    let secret_hist = PortableHistoryEntry {
        url: "https://example.org/reset?token=SECRET_RESET_TOKEN".to_owned(),
        title: "Reset Password Secret".to_owned(),
        visit_count: 3,
    };
    let hist_dbg = format!("{secret_hist:?}");
    assert!(!hist_dbg.contains("SECRET_RESET_TOKEN"));
    assert!(!hist_dbg.contains("Reset Password Secret"));

    let secret_bundle = PortableMigrationBundle {
        schema_version: 1,
        bookmarks: vec![secret_bm],
        history: vec![secret_hist],
        settings: PortableSettings {
            config: BrowserConfig::default(),
        },
    };
    let bundle_dbg = format!("{secret_bundle:?}");
    assert!(!bundle_dbg.contains("SECRET_API_KEY_999"));
    assert!(!bundle_dbg.contains("SECRET_RESET_TOKEN"));
    assert!(bundle_dbg.contains("bookmarks_count: 1"));
    assert!(bundle_dbg.contains("history_count: 1"));

    let sqlite_text = SqliteValue::Text("SECRET_SQLITE_TOKEN".to_owned());
    let sqlite_blob = SqliteValue::Blob(b"SECRET_BLOB_BYTES".to_vec());
    assert!(!format!("{sqlite_text:?}").contains("SECRET_SQLITE_TOKEN"));
    assert!(!format!("{sqlite_blob:?}").contains("SECRET_BLOB_BYTES"));
}

#[test]
fn encrypted_bundle_rejects_kdf_dos_bounds_aad_tampering_and_bit_flips() {
    let migrator = JsonPortableMigrator;
    let bundle = PortableMigrationBundle {
        schema_version: 1,
        bookmarks: vec![PortableBookmark {
            title: "Docs".to_owned(),
            url: "https://docs.rs/".to_owned(),
            folder: None,
        }],
        history: Vec::new(),
        settings: PortableSettings {
            config: BrowserConfig::default(),
        },
    };

    let passphrase = "adversarial-crypto-passphrase";
    let encoded = migrator
        .export_encrypted_bundle(&bundle, passphrase, ExportSelection::default())
        .expect("encrypt");

    let mut env: browser_migrator::EncryptedPortableBundle =
        serde_json::from_str(&encoded).expect("valid envelope JSON");
    // Debug redaction of EncryptedPortableBundle
    let env_dbg = format!("{env:?}");
    assert!(!env_dbg.contains(&env.salt_b64));
    assert!(!env_dbg.contains(&env.nonce_b64));
    assert!(!env_dbg.contains(&env.ciphertext_b64));

    // 1. Out-of-bounds KDF parameters (memory DoS, iteration DoS, parallelism DoS, zero values)
    let bad_kdf_cases = [
        (0u32, 2u32, 1u32),
        (7, 2, 1),
        (262_145, 2, 1),
        (u32::MAX, 2, 1),
        (19_456, 0, 1),
        (19_456, 17, 1),
        (19_456, u32::MAX, 1),
        (19_456, 2, 0),
        (19_456, 2, 17),
        (19_456, 2, u32::MAX),
    ];
    for (mem, iters, par) in bad_kdf_cases {
        let mut tampered = env.clone();
        tampered.kdf_memory_kib = mem;
        tampered.kdf_iterations = iters;
        tampered.kdf_parallelism = par;
        let json = serde_json::to_string(&tampered).expect("serialize");
        assert!(
            matches!(
                migrator.import_encrypted_bundle(&json, passphrase),
                Err(MigrationError::Decryption(_))
            ),
            "KDF params ({mem}, {iters}, {par}) must be rejected"
        );
    }

    // 2. Flip a character in ciphertext_b64 => AEAD authentication failure
    {
        let mut flipped = env.clone();
        let mut chars: Vec<char> = flipped.ciphertext_b64.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        flipped.ciphertext_b64 = chars.into_iter().collect();
        let json = serde_json::to_string(&flipped).expect("serialize");
        assert!(matches!(
            migrator.import_encrypted_bundle(&json, passphrase),
            Err(MigrationError::Decryption(_))
        ));
    }

    // 3. Tamper with AAD-bound kdf_iterations (valid range, different from encrypted value)
    {
        env.kdf_iterations = if env.kdf_iterations == 1 { 2 } else { 1 };
        let json = serde_json::to_string(&env).expect("serialize");
        assert!(matches!(
            migrator.import_encrypted_bundle(&json, passphrase),
            Err(MigrationError::Decryption(_))
        ));
    }
}

#[test]
fn vault_seal_rejects_oversized_envelopes_fast_and_unseal_rejects_invalid_utf8_cleanly() {
    use argon2::{Algorithm, Argon2, Params, Version};
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };

    let vault_key = "adversarial-vault-test-key";
    let aad_context = "vault:envelope-cap-and-utf8-test";

    // 1. An 8 MiB plaintext expands to ~10.67 MiB in Base64 ciphertext alone and must fail fast
    //    in seal_vault_payload instead of sealing an envelope unreadable by unseal_vault_payload.
    let eight_mib = ZeroizingVaultPayload::new("a".repeat(8 * 1024 * 1024));
    let err = seal_vault_payload(eight_mib, vault_key, aad_context)
        .expect_err("8 MiB vault plaintext must fail fast with PayloadTooLarge");
    assert!(matches!(
        err,
        MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        } if actual_bytes > MAX_PORTABLE_BUNDLE_BYTES && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
    ));

    // 2. A plaintext whose Base64 ciphertext alone fits within MAX_PORTABLE_BUNDLE_BYTES (10 MiB)
    //    but whose serialized JSON envelope exceeds MAX_PORTABLE_BUNDLE_BYTES must also be rejected.
    //    (7_864_304 + 16 AEAD tag = 7_864_320 -> exact 10_485_760 Base64 bytes + JSON framing > 10 MiB.)
    let boundary_payload = ZeroizingVaultPayload::new("b".repeat(7_864_304));
    let boundary_err = seal_vault_payload(boundary_payload, vault_key, aad_context)
        .expect_err("envelope exceeding MAX_PORTABLE_BUNDLE_BYTES after JSON framing must fail");
    assert!(matches!(
        boundary_err,
        MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes,
        } if actual_bytes > MAX_PORTABLE_BUNDLE_BYTES && max_bytes == MAX_PORTABLE_BUNDLE_BYTES
    ));

    // 3. A valid authenticated vault envelope containing non-UTF-8 plaintext bytes must fail
    //    cleanly in unseal_vault_payload with MigrationError::Decryption.
    let salt = [0x11u8; 16];
    let nonce_bytes = [0x22u8; 24];
    let mem_kib = 8u32;
    let iterations = 1u32;
    let parallelism = 1u32;
    let params = Params::new(mem_kib, iterations, parallelism, Some(32)).expect("valid params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut derived = [0u8; 32];
    argon2
        .hash_password_into(vault_key.as_bytes(), &salt, &mut derived)
        .expect("derive test key");

    let cipher = XChaCha20Poly1305::new(&derived.into());
    let nonce = XNonce::from(nonce_bytes);
    let aad = format!(
        "rust-browser-oauth-vault-v{ENCRYPTED_BUNDLE_VERSION}:argon2id:{mem_kib}:{iterations}:{parallelism}:xchacha20poly1305:{aad_context}"
    );
    let invalid_utf8 = [0xFFu8, 0xFE, 0xC0, 0xAF];
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &invalid_utf8,
                aad: aad.as_bytes(),
            },
        )
        .expect("encrypt invalid utf8 fixture");

    let envelope = EncryptedPortableBundle {
        version: ENCRYPTED_BUNDLE_VERSION,
        kdf: "argon2id".to_owned(),
        kdf_memory_kib: mem_kib,
        kdf_iterations: iterations,
        kdf_parallelism: parallelism,
        cipher: "xchacha20poly1305".to_owned(),
        salt_b64: BASE64_STANDARD.encode(salt),
        nonce_b64: BASE64_STANDARD.encode(nonce_bytes),
        ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
    };
    let encoded = serde_json::to_string(&envelope).expect("serialize envelope");
    let utf8_err = unseal_vault_payload(&encoded, vault_key, aad_context)
        .expect_err("invalid UTF-8 vault payload must be rejected cleanly");
    assert!(matches!(
        utf8_err,
        MigrationError::Decryption(ref msg) if msg.contains("UTF-8")
    ));
}
