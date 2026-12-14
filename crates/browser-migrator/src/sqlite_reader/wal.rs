//! 100% Pure-Rust read-only SQLite 3 Write-Ahead Log (`-wal`) frame overlay parser.
//!
//! Parses a SQLite 3 `-wal` companion buffer (`#![forbid(unsafe_code)]`) and builds a
//! page overlay map containing only frames belonging to valid, checksum-verified,
//! committed transactions matching the WAL header's salt generation.

use std::collections::BTreeMap;

use crate::portable::MigrationError;

use super::MAX_SQLITE_DB_BYTES;

/// Byte length of the SQLite 3 WAL file header.
pub const WAL_HEADER_LEN: usize = 32;

/// Byte length of each SQLite 3 WAL frame header.
pub const WAL_FRAME_HEADER_LEN: usize = 24;

/// WAL header magic indicating little-endian 32-bit checksum words.
pub const WAL_MAGIC_LE: u32 = 0x377F_0682;

/// WAL header magic indicating big-endian 32-bit checksum words.
pub const WAL_MAGIC_BE: u32 = 0x377F_0683;

/// SQLite 3 WAL format version (`3007000`).
pub const WAL_FORMAT_VERSION: u32 = 3_007_000;

/// Parsed overlay of committed SQLite 3 WAL pages ready to override base database pages.
#[derive(Debug, Clone, Default)]
pub(super) struct WalOverlay<'a> {
    /// Latest committed page image per 1-indexed page number.
    pub(super) pages: BTreeMap<u32, &'a [u8]>,
    /// Committed database size in pages from the final committed WAL frame, if any.
    pub(super) committed_db_size: Option<u32>,
}

/// Computes the SQLite 3 cumulative WAL checksum over an 8-byte-aligned slice.
pub(crate) fn wal_checksum(
    data: &[u8],
    init: (u32, u32),
    big_endian: bool,
) -> Result<(u32, u32), MigrationError> {
    if !data.len().is_multiple_of(8) {
        return Err(MigrationError::Validation(
            "WAL checksum input length must be a multiple of 8 bytes".to_owned(),
        ));
    }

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

    Ok((s0, s1))
}

/// Parses a SQLite 3 `-wal` companion buffer and extracts committed page overrides.
///
/// Uncommitted trailing transactions, stale frames from older salt generations, and
/// torn frames with mismatched checksums are safely ignored per the SQLite WAL spec.
pub(super) fn parse_wal_overlay<'a>(
    wal_bytes: &'a [u8],
    expected_page_size: usize,
) -> Result<WalOverlay<'a>, MigrationError> {
    if wal_bytes.len() > MAX_SQLITE_DB_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: wal_bytes.len(),
            max_bytes: MAX_SQLITE_DB_BYTES,
        });
    }

    if wal_bytes.is_empty() {
        return Ok(WalOverlay::default());
    }

    if wal_bytes.len() < WAL_HEADER_LEN {
        return Err(MigrationError::UnsupportedFormat(
            "WAL buffer is shorter than the 32-byte SQLite WAL header".to_owned(),
        ));
    }

    let magic = u32::from_be_bytes([wal_bytes[0], wal_bytes[1], wal_bytes[2], wal_bytes[3]]);
    let big_endian_checksum = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        other => {
            return Err(MigrationError::UnsupportedFormat(format!(
                "invalid SQLite WAL magic 0x{other:08X}"
            )));
        }
    };

    let format_version =
        u32::from_be_bytes([wal_bytes[4], wal_bytes[5], wal_bytes[6], wal_bytes[7]]);
    if format_version != WAL_FORMAT_VERSION {
        return Err(MigrationError::UnsupportedFormat(format!(
            "unsupported SQLite WAL format version {format_version}"
        )));
    }

    let wal_page_size = usize::try_from(u32::from_be_bytes([
        wal_bytes[8],
        wal_bytes[9],
        wal_bytes[10],
        wal_bytes[11],
    ]))
    .map_err(|_| MigrationError::Validation("SQLite WAL page size overflow".to_owned()))?;
    if wal_page_size != expected_page_size {
        return Err(MigrationError::Validation(format!(
            "SQLite WAL page size {wal_page_size} does not match database page size {expected_page_size}"
        )));
    }

    let header_salt1 =
        u32::from_be_bytes([wal_bytes[16], wal_bytes[17], wal_bytes[18], wal_bytes[19]]);
    let header_salt2 =
        u32::from_be_bytes([wal_bytes[20], wal_bytes[21], wal_bytes[22], wal_bytes[23]]);
    let expected_s0 =
        u32::from_be_bytes([wal_bytes[24], wal_bytes[25], wal_bytes[26], wal_bytes[27]]);
    let expected_s1 =
        u32::from_be_bytes([wal_bytes[28], wal_bytes[29], wal_bytes[30], wal_bytes[31]]);

    let computed_header_cksum = wal_checksum(&wal_bytes[0..24], (0, 0), big_endian_checksum)?;
    if computed_header_cksum != (expected_s0, expected_s1) {
        return Err(MigrationError::Validation(
            "SQLite WAL header checksum mismatch".to_owned(),
        ));
    }

    let frame_size = WAL_FRAME_HEADER_LEN
        .checked_add(expected_page_size)
        .ok_or_else(|| MigrationError::Validation("SQLite WAL frame size overflow".to_owned()))?;

    let mut overlay = WalOverlay::default();
    let mut pending_tx: Vec<(u32, &'a [u8])> = Vec::new();
    let mut running_cksum = (expected_s0, expected_s1);
    let mut offset = WAL_HEADER_LEN;

    while let Some(frame_end) = offset.checked_add(frame_size) {
        if frame_end > wal_bytes.len() {
            break;
        }
        let frame = &wal_bytes[offset..frame_end];
        let page_num = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let db_size_after_commit = u32::from_be_bytes([frame[4], frame[5], frame[6], frame[7]]);
        let frame_salt1 = u32::from_be_bytes([frame[8], frame[9], frame[10], frame[11]]);
        let frame_salt2 = u32::from_be_bytes([frame[12], frame[13], frame[14], frame[15]]);
        let frame_s0 = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
        let frame_s1 = u32::from_be_bytes([frame[20], frame[21], frame[22], frame[23]]);

        if page_num == 0 || frame_salt1 != header_salt1 || frame_salt2 != header_salt2 {
            // Reached stale frame from an earlier WAL generation; stop cleanly.
            break;
        }

        let page_data = &frame[WAL_FRAME_HEADER_LEN..];
        let c1 = wal_checksum(&frame[0..8], running_cksum, big_endian_checksum)?;
        let c2 = wal_checksum(page_data, c1, big_endian_checksum)?;
        if c2 != (frame_s0, frame_s1) {
            // Torn or stale frame; stop cleanly without applying uncommitted frames.
            break;
        }
        running_cksum = c2;

        pending_tx.push((page_num, page_data));

        if db_size_after_commit > 0 {
            for (pg, data) in pending_tx.drain(..) {
                overlay.pages.insert(pg, data);
            }
            overlay.pages.retain(|&pg, _| pg <= db_size_after_commit);
            overlay.committed_db_size = Some(db_size_after_commit);
        }

        offset = frame_end;
    }

    Ok(overlay)
}
