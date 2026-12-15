use browser_migrator::{
    MAX_PORTABLE_BUNDLE_BYTES, MigrationError, PortableBookmark, PortableHistoryEntry,
    SQLITE_HEADER_MAGIC, SqliteReader, SqliteValue, TextEncoding, export_bookmarks_csv,
    export_bookmarks_html, export_history_csv, import_bookmarks_csv, import_bookmarks_html,
    import_history_csv,
};

// ---------------------------------------------------------------------------
// Synthetic SQLite 3 binary database builder for deterministic testing
// ---------------------------------------------------------------------------

fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value <= 0x7F {
        out.push(value as u8);
        return;
    }
    let mut parts = [0u8; 9];
    let mut len = 0usize;
    let mut v = value;
    if v > 0x00FF_FFFF_FFFF_FFFF {
        // 9-byte encoding
        parts[8] = (v & 0xFF) as u8;
        v >>= 8;
        for i in (0..8).rev() {
            parts[i] = ((v & 0x7F) as u8) | 0x80;
            v >>= 7;
        }
        out.extend_from_slice(&parts);
        return;
    }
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
            SqliteValue::Int(v) if (-8_388_608..=8_388_607).contains(v) => {
                encode_varint(3, &mut header);
                let bytes = v.to_be_bytes();
                body.extend_from_slice(&bytes[5..8]);
            }
            SqliteValue::Int(v) if i32::try_from(*v).is_ok() => {
                encode_varint(4, &mut header);
                body.extend_from_slice(&(*v as i32).to_be_bytes());
            }
            SqliteValue::Int(v) if (-140_737_488_355_328..=140_737_488_355_327).contains(v) => {
                encode_varint(5, &mut header);
                let bytes = v.to_be_bytes();
                body.extend_from_slice(&bytes[2..8]);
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
                let encoded_text: Vec<u8> = match encoding {
                    TextEncoding::Utf8 => s.as_bytes().to_vec(),
                    TextEncoding::Utf16Le => {
                        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
                    }
                    TextEncoding::Utf16Be => {
                        s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect()
                    }
                };
                encode_varint((encoded_text.len() as u64) * 2 + 13, &mut header);
                body.extend_from_slice(&encoded_text);
            }
        }
    }

    // Header size includes its own varint length.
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

struct SyntheticSqliteDb {
    page_size: usize,
    reserved_bytes: usize,
    encoding: TextEncoding,
    pages: Vec<Vec<u8>>,
}

impl SyntheticSqliteDb {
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
        page1[18] = 1; // write version
        page1[19] = 1; // read version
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

    /// Writes a leaf table B-tree page (`0x0D`), automatically allocating overflow
    /// pages when any cell payload exceeds the local threshold `X`.
    fn write_leaf_table_page(&mut self, page_num: u32, rows: &[(i64, Vec<SqliteValue>)]) {
        let u = self.usable_size();
        let x = u - 35;
        let m = ((u - 12) * 32 / 255) - 23;
        let header_offset = if page_num == 1 { 100 } else { 0 };

        let mut encoded_cells: Vec<Vec<u8>> = Vec::with_capacity(rows.len());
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

        let page = &mut self.pages[(page_num - 1) as usize];
        page[header_offset] = 0x0D;
        page[header_offset + 1..header_offset + 3].copy_from_slice(&0u16.to_be_bytes());
        page[header_offset + 3..header_offset + 5]
            .copy_from_slice(&(encoded_cells.len() as u16).to_be_bytes());
        page[header_offset + 7] = 0;

        let mut content_cursor = u;
        let ptr_start = header_offset + 8;
        for (i, cell) in encoded_cells.iter().enumerate() {
            content_cursor -= cell.len();
            page[content_cursor..content_cursor + cell.len()].copy_from_slice(cell);
            let ptr_pos = ptr_start + i * 2;
            page[ptr_pos..ptr_pos + 2].copy_from_slice(&(content_cursor as u16).to_be_bytes());
        }
        let raw_content_area: u16 = if content_cursor == 65_536 {
            0
        } else {
            content_cursor as u16
        };
        page[header_offset + 5..header_offset + 7].copy_from_slice(&raw_content_area.to_be_bytes());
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

    /// Writes an interior table B-tree page (`0x05`) pointing to `children` `(left_page, key)`
    /// plus `right_most_page`.
    fn write_interior_table_page(
        &mut self,
        page_num: u32,
        children: &[(u32, i64)],
        right_most_page: u32,
    ) {
        let u = self.usable_size();
        let header_offset = if page_num == 1 { 100 } else { 0 };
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
        let raw_content_area: u16 = if content_cursor == 65_536 {
            0
        } else {
            content_cursor as u16
        };
        page[header_offset + 5..header_offset + 7].copy_from_slice(&raw_content_area.to_be_bytes());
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

// ---------------------------------------------------------------------------
// SQLite 3 B-tree parser tests
// ---------------------------------------------------------------------------

#[test]
fn sqlite_reader_parses_all_serial_types_and_65536_page_size() {
    let mut db = SyntheticSqliteDb::new(65_536, TextEncoding::Utf8);
    let data_page = db.alloc_page();
    db.write_leaf_table_page(
        1,
        &[(
            1,
            schema_row(
                "types_test",
                data_page,
                "CREATE TABLE types_test (a, b, c, d, e, f, g, h, i, j, k, l)",
            ),
        )],
    );
    db.write_leaf_table_page(
        data_page,
        &[(
            42,
            vec![
                SqliteValue::Null,
                SqliteValue::Int(0),
                SqliteValue::Int(1),
                SqliteValue::Int(-120),
                SqliteValue::Int(30_000),
                SqliteValue::Int(-100_000),
                SqliteValue::Int(1_000_000_000),
                SqliteValue::Int(-5_000_000_000),
                SqliteValue::Int(i64::MAX),
                SqliteValue::Float(3.5),
                SqliteValue::Blob(vec![0xDE, 0xAD, 0xBE, 0xEF]),
                SqliteValue::Text("hello sqlite".to_owned()),
            ],
        )],
    );

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open 65536-byte page DB");
    assert_eq!(reader.header().page_size, 65_536);
    assert_eq!(reader.header().text_encoding, TextEncoding::Utf8);

    let tables = reader.list_tables().expect("list_tables");
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].name, "types_test");
    assert_eq!(tables[0].rootpage, data_page);

    let rows = reader
        .read_table_rows("TYPES_TEST")
        .expect("read_table_rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].rowid, 42);
    assert_eq!(rows[0].values[0], SqliteValue::Null);
    assert_eq!(rows[0].values[1], SqliteValue::Int(0));
    assert_eq!(rows[0].values[2], SqliteValue::Int(1));
    assert_eq!(rows[0].values[3], SqliteValue::Int(-120));
    assert_eq!(rows[0].values[4], SqliteValue::Int(30_000));
    assert_eq!(rows[0].values[5], SqliteValue::Int(-100_000));
    assert_eq!(rows[0].values[6], SqliteValue::Int(1_000_000_000));
    assert_eq!(rows[0].values[7], SqliteValue::Int(-5_000_000_000));
    assert_eq!(rows[0].values[8], SqliteValue::Int(i64::MAX));
    assert_eq!(rows[0].values[9], SqliteValue::Float(3.5));
    assert_eq!(
        rows[0].values[10],
        SqliteValue::Blob(vec![0xDE, 0xAD, 0xBE, 0xEF])
    );
    assert_eq!(
        rows[0].values[11],
        SqliteValue::Text("hello sqlite".to_owned())
    );
}

#[test]
fn sqlite_reader_parses_utf16le_and_utf16be_encodings() {
    for encoding in [TextEncoding::Utf16Le, TextEncoding::Utf16Be] {
        let mut db = SyntheticSqliteDb::new(4096, encoding);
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
        db.write_leaf_table_page(
            tbl_page,
            &[(
                1,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://www.rust-lang.org/".to_owned()),
                    SqliteValue::Text("Rust 🦀 UTF-16".to_owned()),
                    SqliteValue::Int(9),
                ],
            )],
        );

        let bytes = db.into_bytes();
        let reader = SqliteReader::open_bytes(&bytes).expect("open utf-16 DB");
        assert_eq!(reader.header().text_encoding, encoding);
        let history = reader.extract_chromium_history().expect("extract history");
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].title, "Rust 🦀 UTF-16");
        assert_eq!(history[0].visit_count, 9);
    }
}

#[test]
fn sqlite_reader_traverses_multipage_interior_and_leaf_btree() {
    let mut db = SyntheticSqliteDb::new(512, TextEncoding::Utf8);
    let root_page = db.alloc_page();
    let leaf1 = db.alloc_page();
    let leaf2 = db.alloc_page();
    let leaf3 = db.alloc_page();

    db.write_leaf_table_page(
        1,
        &[(
            1,
            schema_row(
                "urls",
                root_page,
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER)",
            ),
        )],
    );

    db.write_leaf_table_page(
        leaf1,
        &[
            (
                1,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://a.example/".to_owned()),
                    SqliteValue::Text("Alpha".to_owned()),
                    SqliteValue::Int(1),
                ],
            ),
            (
                2,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://b.example/".to_owned()),
                    SqliteValue::Text("Beta".to_owned()),
                    SqliteValue::Int(2),
                ],
            ),
        ],
    );
    db.write_leaf_table_page(
        leaf2,
        &[(
            3,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://c.example/".to_owned()),
                SqliteValue::Text("Gamma".to_owned()),
                SqliteValue::Int(3),
            ],
        )],
    );
    db.write_leaf_table_page(
        leaf3,
        &[(
            4,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://d.example/".to_owned()),
                SqliteValue::Text("Delta".to_owned()),
                SqliteValue::Int(4),
            ],
        )],
    );

    db.write_interior_table_page(root_page, &[(leaf1, 2), (leaf2, 3)], leaf3);

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open multipage DB");
    let history = reader
        .extract_chromium_history()
        .expect("extract chromium history");
    assert_eq!(history.len(), 4);
    assert_eq!(history[0].title, "Alpha");
    assert_eq!(history[1].title, "Beta");
    assert_eq!(history[2].title, "Gamma");
    assert_eq!(history[3].title, "Delta");
}

#[test]
fn sqlite_reader_reassembles_multi_page_overflow_chains() {
    let mut db = SyntheticSqliteDb::new(512, TextEncoding::Utf8);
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

    // 2500-byte title spans multiple 512-byte overflow pages.
    let long_title = "Rust-Overflow-Title-".repeat(125);
    db.write_leaf_table_page(
        tbl_page,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://www.rust-lang.org/overflow".to_owned()),
                SqliteValue::Text(long_title.clone()),
                SqliteValue::Int(77),
            ],
        )],
    );

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open overflow DB");
    assert!(reader.header().page_count >= 7);

    let history = reader
        .extract_chromium_history()
        .expect("extract overflow row");
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].title, long_title);
    assert_eq!(history[0].visit_count, 77);
}

#[test]
fn sqlite_reader_extracts_gecko_places_and_bookmarks() {
    let mut db = SyntheticSqliteDb::new(4096, TextEncoding::Utf8);
    let places_page = db.alloc_page();
    let bookmarks_page = db.alloc_page();

    db.write_leaf_table_page(
        1,
        &[
            (
                1,
                schema_row(
                    "moz_places",
                    places_page,
                    "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER)",
                ),
            ),
            (
                2,
                schema_row(
                    "moz_bookmarks",
                    bookmarks_page,
                    "CREATE TABLE moz_bookmarks (id INTEGER PRIMARY KEY, type INTEGER, fk INTEGER, parent INTEGER, position INTEGER, title LONGVARCHAR)",
                ),
            ),
        ],
    );

    // INTEGER PRIMARY KEY stored as NULL in payload; rowid carries the id.
    db.write_leaf_table_page(
        places_page,
        &[
            (
                10,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://www.mozilla.org/".to_owned()),
                    SqliteValue::Text("Mozilla".to_owned()),
                    SqliteValue::Text("gro.allizom.www.".to_owned()),
                    SqliteValue::Int(14),
                ],
            ),
            (
                11,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Text("https://docs.rs/".to_owned()),
                    SqliteValue::Text("Docs.rs".to_owned()),
                    SqliteValue::Text("sr.scod.".to_owned()),
                    SqliteValue::Int(5),
                ],
            ),
        ],
    );

    db.write_leaf_table_page(
        bookmarks_page,
        &[
            // Folder (type = 2, rowid = 100)
            (
                100,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Int(2),
                    SqliteValue::Null,
                    SqliteValue::Int(1),
                    SqliteValue::Int(0),
                    SqliteValue::Text("Engineering".to_owned()),
                ],
            ),
            // Bookmark inside folder 100 referencing place 10
            (
                101,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Int(1),
                    SqliteValue::Int(10),
                    SqliteValue::Int(100),
                    SqliteValue::Int(0),
                    SqliteValue::Text("Mozilla Home".to_owned()),
                ],
            ),
            // Root bookmark referencing place 11 with empty title (falls back to place title)
            (
                102,
                vec![
                    SqliteValue::Null,
                    SqliteValue::Int(1),
                    SqliteValue::Int(11),
                    SqliteValue::Int(1),
                    SqliteValue::Int(1),
                    SqliteValue::Null,
                ],
            ),
        ],
    );

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open gecko places.sqlite");

    let history = reader.extract_gecko_history().expect("gecko history");
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].url, "https://www.mozilla.org/");
    assert_eq!(history[0].visit_count, 14);

    let bookmarks = reader.extract_gecko_bookmarks().expect("gecko bookmarks");
    assert_eq!(
        bookmarks,
        vec![
            PortableBookmark {
                title: "Mozilla Home".to_owned(),
                url: "https://www.mozilla.org/".to_owned(),
                folder: Some("Engineering".to_owned()),
            },
            PortableBookmark {
                title: "Docs.rs".to_owned(),
                url: "https://docs.rs/".to_owned(),
                folder: None,
            },
        ]
    );
}

#[test]
fn sqlite_reader_extracts_webkit_history_with_visits_join() {
    let mut db = SyntheticSqliteDb::new(4096, TextEncoding::Utf8);
    let items_page = db.alloc_page();
    let visits_page = db.alloc_page();

    db.write_leaf_table_page(
        1,
        &[
            (
                1,
                schema_row(
                    "history_items",
                    items_page,
                    "CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, domain_expansion TEXT, visit_count INTEGER NOT NULL)",
                ),
            ),
            (
                2,
                schema_row(
                    "history_visits",
                    visits_page,
                    "CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT, history_item INTEGER NOT NULL, visit_time REAL NOT NULL, title TEXT)",
                ),
            ),
        ],
    );

    db.write_leaf_table_page(
        items_page,
        &[(
            5,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://webkit.org/".to_owned()),
                SqliteValue::Text("webkit".to_owned()),
                SqliteValue::Int(23),
            ],
        )],
    );
    db.write_leaf_table_page(
        visits_page,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Int(5),
                SqliteValue::Float(750_000_000.0),
                SqliteValue::Text("WebKit".to_owned()),
            ],
        )],
    );

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open webkit History.db");
    let history = reader.extract_webkit_history().expect("webkit history");
    assert_eq!(
        history,
        vec![PortableHistoryEntry {
            url: "https://webkit.org/".to_owned(),
            title: "WebKit".to_owned(),
            visit_count: 23,
        }]
    );
}

#[test]
fn sqlite_reader_rejects_cyclic_overflow_and_cyclic_interior_pages() {
    // 1. Cyclic overflow chain
    let mut db = SyntheticSqliteDb::new(512, TextEncoding::Utf8);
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
    let long_title = "X".repeat(2500);
    db.write_leaf_table_page(
        tbl_page,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://example.com/".to_owned()),
                SqliteValue::Text(long_title),
                SqliteValue::Int(1),
            ],
        )],
    );
    // Point overflow page 4 back to page 3 to create a 3 -> 4 -> 3 cycle.
    db.pages[3][0..4].copy_from_slice(&3u32.to_be_bytes());
    let cyclic_ov_bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&cyclic_ov_bytes).expect("header valid");
    let err = reader
        .read_table_rows("urls")
        .expect_err("cyclic overflow chain must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));

    // 2. Cyclic interior B-tree page
    let mut db2 = SyntheticSqliteDb::new(512, TextEncoding::Utf8);
    let p2 = db2.alloc_page();
    let p3 = db2.alloc_page();
    db2.write_leaf_table_page(
        1,
        &[(1, schema_row("loop_tbl", p2, "CREATE TABLE loop_tbl (a)"))],
    );
    db2.write_interior_table_page(p2, &[(p3, 1)], p3);
    db2.write_interior_table_page(p3, &[(p2, 1)], p2);
    let cyclic_tree_bytes = db2.into_bytes();
    let reader2 = SqliteReader::open_bytes(&cyclic_tree_bytes).expect("header valid");
    let err2 = reader2
        .read_table_rows("loop_tbl")
        .expect_err("cyclic interior B-tree must be rejected");
    assert!(matches!(err2, MigrationError::Validation(_)));
}

#[test]
fn sqlite_reader_rejects_unsafe_urls_without_leaking_them() {
    let mut db = SyntheticSqliteDb::new(4096, TextEncoding::Utf8);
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
    db.write_leaf_table_page(
        tbl_page,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("http://169.254.169.254/latest/meta-data/?tok=secret".to_owned()),
                SqliteValue::Text("Metadata".to_owned()),
                SqliteValue::Int(1),
            ],
        )],
    );

    let bytes = db.into_bytes();
    let reader = SqliteReader::open_bytes(&bytes).expect("open");
    let err = reader
        .extract_chromium_history()
        .expect_err("SSRF metadata URL must be rejected");
    let msg = err.to_string();
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!msg.contains("169.254.169.254"));
    assert!(!msg.contains("tok=secret"));
}

#[test]
fn sqlite_reader_fuzz_malformed_and_truncated_inputs_never_panic() {
    // Reject short, invalid magic, invalid page size, invalid encoding
    assert!(matches!(
        SqliteReader::open_bytes(&[]),
        Err(MigrationError::UnsupportedFormat(_))
    ));
    assert!(matches!(
        SqliteReader::open_bytes(&[0u8; 512]),
        Err(MigrationError::UnsupportedFormat(_))
    ));

    // Build a valid base DB and systematically mutate/truncate it.
    let mut db = SyntheticSqliteDb::new(512, TextEncoding::Utf8);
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
    db.write_leaf_table_page(
        tbl_page,
        &[(
            1,
            vec![
                SqliteValue::Null,
                SqliteValue::Text("https://example.com/".to_owned()),
                SqliteValue::Text("Example".to_owned()),
                SqliteValue::Int(3),
            ],
        )],
    );
    let base = db.into_bytes();

    // Truncations
    for len in [0, 15, 16, 99, 100, 108, 256, 511, 512, 700] {
        if let Ok(reader) = SqliteReader::open_bytes(&base[..len]) {
            let _ = reader.list_tables();
            let _ = reader.read_table_rows("urls");
        }
    }

    // Deterministic byte mutations
    let mut seed: u64 = 0x514C_4954_4533_0001;
    for _ in 0..300 {
        let mut mutated = base.clone();
        for _ in 0..4 {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let idx = (seed as usize) % mutated.len();
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            mutated[idx] = (seed >> 56) as u8;
        }
        if let Ok(reader) = SqliteReader::open_bytes(&mutated) {
            let _ = reader.list_tables();
            let _ = reader.read_table_rows("urls");
            let _ = reader.extract_chromium_history();
        }
    }
}

// ---------------------------------------------------------------------------
// Netscape HTML Bookmarks & RFC 4180 CSV tests
// ---------------------------------------------------------------------------

#[test]
fn netscape_html_bookmarks_round_trip_with_folders_and_escaping() {
    let bookmarks = vec![
        PortableBookmark {
            title: "Root <Link> & \"Quotes\"".to_owned(),
            url: "https://example.com/search?a=1&b=2".to_owned(),
            folder: None,
        },
        PortableBookmark {
            title: "Rust Lang".to_owned(),
            url: "https://www.rust-lang.org/".to_owned(),
            folder: Some("Dev & Systems".to_owned()),
        },
        PortableBookmark {
            title: "Docs.rs".to_owned(),
            url: "https://docs.rs/".to_owned(),
            folder: Some("Dev & Systems".to_owned()),
        },
    ];

    let html = export_bookmarks_html(&bookmarks).expect("HTML export");
    assert!(html.starts_with("<!DOCTYPE NETSCAPE-Bookmark-file-1>"));
    assert!(html.contains("&amp;"));
    assert!(html.contains("&lt;Link&gt;"));

    let imported = import_bookmarks_html(&html).expect("HTML import");
    assert_eq!(imported, bookmarks);

    let bm_csv = export_bookmarks_csv(&bookmarks).expect("bookmarks CSV export");
    let imported_csv = import_bookmarks_csv(&bm_csv).expect("bookmarks CSV import");
    assert_eq!(imported_csv, bookmarks);
}

#[test]
fn netscape_html_and_csv_reject_unsafe_urls_with_redaction() {
    let bad_html = r#"<!DOCTYPE NETSCAPE-Bookmark-file-1>
<DL><p>
    <DT><A HREF="javascript:alert('secret-token')">Bad JS</A>
</DL><p>"#;
    let err = import_bookmarks_html(bad_html).expect_err("javascript: URL must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("secret-token"));

    let bad_bm_csv = "title,url,folder\r\nBad,file:///etc/passwd,\r\n";
    let err = import_bookmarks_csv(bad_bm_csv).expect_err("file:// URL must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("/etc/passwd"));

    let bad_hist_csv = "url,title,visit_count\r\nhttp://127.0.0.1:8080/secret,Local,4\r\n";
    let err = import_history_csv(bad_hist_csv).expect_err("loopback URL must be rejected");
    assert!(matches!(err, MigrationError::Validation(_)));
    assert!(!err.to_string().contains("127.0.0.1"));
    assert!(!err.to_string().contains("secret"));
}

#[test]
fn csv_history_round_trip_bom_and_size_caps() {
    let history = vec![
        PortableHistoryEntry {
            url: "https://www.rust-lang.org/".to_owned(),
            title: "Rust, \"Fast\" & Safe".to_owned(),
            visit_count: 42,
        },
        PortableHistoryEntry {
            url: "https://crates.io/".to_owned(),
            title: "crates.io\nRegistry".to_owned(),
            visit_count: 7,
        },
    ];

    let csv = export_history_csv(&history).expect("CSV export");
    let with_bom = format!("\u{FEFF}{csv}");
    let imported = import_history_csv(&with_bom).expect("CSV import with BOM");
    assert_eq!(imported, history);

    let oversized = "a".repeat(MAX_PORTABLE_BUNDLE_BYTES + 1);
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

#[cfg(feature = "desktop-profiles")]
#[test]
fn desktop_profile_sqlite_snapshot_enforces_authorization_and_filename_safety() {
    use browser_migrator::{
        DesktopBrowserKind, DesktopProfileLocation, ProfileScrapeAuthorization,
        allowed_profile_roots, read_profile_sqlite_snapshot,
    };

    let profile_path = allowed_profile_roots(DesktopBrowserKind::Firefox)
        .first()
        .map(|root| root.join("default-release").to_string_lossy().into_owned())
        .unwrap_or_else(|| "~/.mozilla/firefox/default-release".to_owned());
    let loc = DesktopProfileLocation {
        browser: DesktopBrowserKind::Firefox,
        profile_name: "default-release".to_owned(),
        profile_path,
    };

    // Missing authorization rejected
    assert!(matches!(
        read_profile_sqlite_snapshot(&loc, "places.sqlite", None),
        Err(MigrationError::Unauthorized(_))
    ));

    let auth = ProfileScrapeAuthorization::grant_explicit_user_consent(
        DesktopBrowserKind::Firefox,
        false,
        "User approved Firefox places.sqlite read",
    )
    .expect("valid auth");

    // Traversal / separator filenames rejected
    for bad_name in [
        "",
        ".",
        "..",
        "../places.sqlite",
        "sub/places.sqlite",
        "a\\b",
        "a\0b",
    ] {
        assert!(
            matches!(
                read_profile_sqlite_snapshot(&loc, bad_name, Some(&auth)),
                Err(MigrationError::InvalidProfilePath(_))
            ),
            "expected '{bad_name}' to be rejected"
        );
    }
}
