use crate::portable::MigrationError;

use super::types::{SqliteValue, TextEncoding};
use super::{MAX_RECORD_COLUMNS, MAX_TABLE_DECODED_BYTES};

/// Decodes a SQLite big-endian variable-length integer (1..=9 bytes).
///
/// Returns `(decoded_value, bytes_consumed)`.
pub fn decode_varint(bytes: &[u8]) -> Result<(i64, usize), MigrationError> {
    if bytes.is_empty() {
        return Err(MigrationError::Validation(
            "unexpected end of input while decoding SQLite varint".to_owned(),
        ));
    }

    let mut value: u64 = 0;
    for (i, &byte) in bytes.iter().take(9).enumerate() {
        if i == 8 {
            value = (value << 8) | u64::from(byte);
            return Ok((value as i64, 9));
        }
        value = (value << 7) | u64::from(byte & 0x7F);
        if (byte & 0x80) == 0 {
            return Ok((value as i64, i + 1));
        }
    }

    Err(MigrationError::Validation(
        "truncated SQLite varint".to_owned(),
    ))
}

fn charge_decoded_bytes(decoded_bytes: &mut usize, add_bytes: usize) -> Result<(), MigrationError> {
    let next = decoded_bytes.saturating_add(add_bytes);
    if next > MAX_TABLE_DECODED_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: next,
            max_bytes: MAX_TABLE_DECODED_BYTES,
        });
    }
    *decoded_bytes = next;
    Ok(())
}

pub(super) fn parse_record_payload(
    payload: &[u8],
    encoding: TextEncoding,
    decoded_bytes: &mut usize,
) -> Result<Vec<SqliteValue>, MigrationError> {
    let (header_size_i64, header_len_bytes) = decode_varint(payload)?;
    let header_size = usize::try_from(header_size_i64).map_err(|_| {
        MigrationError::Validation(format!(
            "invalid SQLite record header size: {header_size_i64}"
        ))
    })?;
    if header_size < header_len_bytes || header_size > payload.len() {
        return Err(MigrationError::Validation(format!(
            "SQLite record header size {header_size} is out of bounds for payload of {} bytes",
            payload.len()
        )));
    }

    let mut values = Vec::new();
    let mut h_cursor = header_len_bytes;
    let mut b_cursor = header_size;

    while h_cursor < header_size {
        if values.len() >= MAX_RECORD_COLUMNS {
            return Err(MigrationError::Validation(format!(
                "SQLite record exceeds maximum supported column count of {MAX_RECORD_COLUMNS}"
            )));
        }

        let (st_i64, consumed) = decode_varint(&payload[h_cursor..header_size])?;
        let st = u64::try_from(st_i64).map_err(|_| {
            MigrationError::Validation(format!("negative SQLite serial type: {st_i64}"))
        })?;
        h_cursor += consumed;

        let value = match st {
            0 => SqliteValue::Null,
            1 => {
                let slice = take_slice(payload, &mut b_cursor, 1)?;
                SqliteValue::Int(i64::from(slice[0] as i8))
            }
            2 => {
                let slice = take_slice(payload, &mut b_cursor, 2)?;
                SqliteValue::Int(i64::from(i16::from_be_bytes([slice[0], slice[1]])))
            }
            3 => {
                let slice = take_slice(payload, &mut b_cursor, 3)?;
                let sign = if (slice[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Int(i64::from_be_bytes([
                    sign, sign, sign, sign, sign, slice[0], slice[1], slice[2],
                ]))
            }
            4 => {
                let slice = take_slice(payload, &mut b_cursor, 4)?;
                SqliteValue::Int(i64::from(i32::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3],
                ])))
            }
            5 => {
                let slice = take_slice(payload, &mut b_cursor, 6)?;
                let sign = if (slice[0] & 0x80) != 0 { 0xFF } else { 0x00 };
                SqliteValue::Int(i64::from_be_bytes([
                    sign, sign, slice[0], slice[1], slice[2], slice[3], slice[4], slice[5],
                ]))
            }
            6 => {
                let slice = take_slice(payload, &mut b_cursor, 8)?;
                SqliteValue::Int(i64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            7 => {
                let slice = take_slice(payload, &mut b_cursor, 8)?;
                SqliteValue::Float(f64::from_be_bytes([
                    slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
                ]))
            }
            8 => SqliteValue::Int(0),
            9 => SqliteValue::Int(1),
            10 | 11 => {
                return Err(MigrationError::UnsupportedFormat(format!(
                    "reserved SQLite internal serial type {st}"
                )));
            }
            n if n >= 12 && n % 2 == 0 => {
                let len = usize::try_from((n - 12) / 2).map_err(|_| {
                    MigrationError::Validation("SQLite BLOB serial type length overflow".to_owned())
                })?;
                let slice = take_slice(payload, &mut b_cursor, len)?;
                charge_decoded_bytes(
                    decoded_bytes,
                    std::mem::size_of::<SqliteValue>().saturating_add(len),
                )?;
                values.push(SqliteValue::Blob(slice.to_vec()));
                continue;
            }
            n => {
                let len = usize::try_from((n - 13) / 2).map_err(|_| {
                    MigrationError::Validation("SQLite TEXT serial type length overflow".to_owned())
                })?;
                let slice = take_slice(payload, &mut b_cursor, len)?;
                let text = decode_text(slice, encoding)?;
                charge_decoded_bytes(
                    decoded_bytes,
                    std::mem::size_of::<SqliteValue>().saturating_add(text.len()),
                )?;
                values.push(SqliteValue::Text(text));
                continue;
            }
        };

        charge_decoded_bytes(decoded_bytes, std::mem::size_of::<SqliteValue>())?;
        values.push(value);
    }

    Ok(values)
}

fn take_slice<'a>(
    buf: &'a [u8],
    cursor: &mut usize,
    len: usize,
) -> Result<&'a [u8], MigrationError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| MigrationError::Validation("SQLite record offset overflow".to_owned()))?;
    let slice = buf.get(*cursor..end).ok_or_else(|| {
        MigrationError::Validation("SQLite record payload truncated before column end".to_owned())
    })?;
    *cursor = end;
    Ok(slice)
}

fn decode_text(bytes: &[u8], encoding: TextEncoding) -> Result<String, MigrationError> {
    match encoding {
        TextEncoding::Utf8 => std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| {
            MigrationError::Validation("invalid UTF-8 in SQLite TEXT column".to_owned())
        }),
        TextEncoding::Utf16Le => decode_utf16(bytes, true),
        TextEncoding::Utf16Be => decode_utf16(bytes, false),
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> Result<String, MigrationError> {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(MigrationError::Validation(
            "odd byte count in SQLite UTF-16 TEXT column".to_owned(),
        ));
    }
    let units = chunks.iter().map(|&pair| {
        if little_endian {
            u16::from_le_bytes(pair)
        } else {
            u16::from_be_bytes(pair)
        }
    });
    let mut out = String::with_capacity(bytes.len() / 2);
    for ch in char::decode_utf16(units) {
        let ch = ch.map_err(|_| {
            MigrationError::Validation("invalid UTF-16 surrogate in SQLite TEXT column".to_owned())
        })?;
        out.push(ch);
    }
    Ok(out)
}
