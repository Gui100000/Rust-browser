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
