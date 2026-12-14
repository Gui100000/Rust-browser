use std::collections::HashSet;

use crate::portable::MigrationError;

use super::record::{decode_varint, parse_record_payload};
use super::types::SqliteRow;
use super::{
    MAX_BTREE_DEPTH, MAX_OVERFLOW_PAGES, MAX_RECORD_PAYLOAD_BYTES, MAX_TABLE_ROWS,
    PAGE_TYPE_INTERIOR_TABLE, PAGE_TYPE_LEAF_TABLE, SQLITE_HEADER_LEN, SqliteReader,
};

impl<'a> SqliteReader<'a> {
    fn page_slice(&self, page_num: u32) -> Result<&'a [u8], MigrationError> {
        if page_num == 0 || page_num > self.header.page_count {
            return Err(MigrationError::Validation(format!(
                "SQLite page number {page_num} is out of bounds (1..={})",
                self.header.page_count
            )));
        }
        if let Some(wal_page) = self.wal_pages.get(&page_num) {
            return Ok(wal_page);
        }
        let start = usize::try_from(page_num - 1)
            .ok()
            .and_then(|idx| idx.checked_mul(self.header.page_size))
            .ok_or_else(|| MigrationError::Validation("SQLite page offset overflow".to_owned()))?;
        let end = start
            .checked_add(self.header.page_size)
            .ok_or_else(|| MigrationError::Validation("SQLite page end overflow".to_owned()))?;
        self.bytes.get(start..end).ok_or_else(|| {
            MigrationError::Validation(format!(
                "SQLite page {page_num} extends beyond database buffer"
            ))
        })
    }

    pub(super) fn walk_table_btree(
        &self,
        page_num: u32,
        depth: usize,
        visited_pages: &mut HashSet<u32>,
        rows: &mut Vec<SqliteRow>,
    ) -> Result<(), MigrationError> {
        if depth > MAX_BTREE_DEPTH {
            return Err(MigrationError::Validation(format!(
                "SQLite B-tree depth exceeds maximum of {MAX_BTREE_DEPTH}"
            )));
        }
        if !visited_pages.insert(page_num) {
            return Err(MigrationError::Validation(format!(
                "cycle detected in SQLite B-tree at page {page_num}"
            )));
        }

        let page = self.page_slice(page_num)?;
        let header_offset = if page_num == 1 { SQLITE_HEADER_LEN } else { 0 };
        if header_offset + 8 > self.header.usable_size {
            return Err(MigrationError::Validation(format!(
                "SQLite page {page_num} header exceeds usable page size"
            )));
        }

        let page_type = page[header_offset];
        let cell_count = usize::from(u16::from_be_bytes([
            page[header_offset + 3],
            page[header_offset + 4],
        ]));

        match page_type {
            PAGE_TYPE_LEAF_TABLE => {
                let ptr_array_start = header_offset + 8;
                let ptr_array_end = ptr_array_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| {
                        MigrationError::Validation("cell pointer array overflow".to_owned())
                    })?;
                if ptr_array_end > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite leaf page {page_num} cell pointer array exceeds usable page size"
                    )));
                }

                for i in 0..cell_count {
                    if rows.len() >= MAX_TABLE_ROWS {
                        return Err(MigrationError::Validation(format!(
                            "SQLite table exceeds maximum supported row count of {MAX_TABLE_ROWS}"
                        )));
                    }
                    let ptr_pos = ptr_array_start + i * 2;
                    let cell_offset =
                        usize::from(u16::from_be_bytes([page[ptr_pos], page[ptr_pos + 1]]));
                    if cell_offset < ptr_array_end || cell_offset >= self.header.usable_size {
                        return Err(MigrationError::Validation(format!(
                            "SQLite leaf page {page_num} cell pointer {cell_offset} is out of bounds"
                        )));
                    }

                    let row = self.parse_leaf_table_cell(page, cell_offset)?;
                    rows.push(row);
                }
                Ok(())
            }
            PAGE_TYPE_INTERIOR_TABLE => {
                if header_offset + 12 > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite interior page {page_num} header exceeds usable page size"
                    )));
                }
                let right_most_page = u32::from_be_bytes([
                    page[header_offset + 8],
                    page[header_offset + 9],
                    page[header_offset + 10],
                    page[header_offset + 11],
                ]);
                let ptr_array_start = header_offset + 12;
                let ptr_array_end = ptr_array_start
                    .checked_add(cell_count.saturating_mul(2))
                    .ok_or_else(|| {
                        MigrationError::Validation("cell pointer array overflow".to_owned())
                    })?;
                if ptr_array_end > self.header.usable_size {
                    return Err(MigrationError::Validation(format!(
                        "SQLite interior page {page_num} cell pointer array exceeds usable page size"
                    )));
                }

                for i in 0..cell_count {
                    let ptr_pos = ptr_array_start + i * 2;
                    let cell_offset =
                        usize::from(u16::from_be_bytes([page[ptr_pos], page[ptr_pos + 1]]));
                    if cell_offset < ptr_array_end || cell_offset + 4 > self.header.usable_size {
                        return Err(MigrationError::Validation(format!(
                            "SQLite interior page {page_num} cell pointer {cell_offset} is out of bounds"
                        )));
                    }
                    let left_child_page = u32::from_be_bytes([
                        page[cell_offset],
                        page[cell_offset + 1],
                        page[cell_offset + 2],
                        page[cell_offset + 3],
                    ]);
                    // Validate that the trailing rowid varint is well-formed.
                    let _ = decode_varint(&page[cell_offset + 4..self.header.usable_size])?;
                    self.walk_table_btree(left_child_page, depth + 1, visited_pages, rows)?;
                }

                self.walk_table_btree(right_most_page, depth + 1, visited_pages, rows)
            }
            other => Err(MigrationError::UnsupportedFormat(format!(
                "unsupported SQLite B-tree page type 0x{other:02X} on page {page_num}"
            ))),
        }
    }

    fn parse_leaf_table_cell(
        &self,
        page: &'a [u8],
        cell_offset: usize,
    ) -> Result<SqliteRow, MigrationError> {
        let usable = &page[..self.header.usable_size];
        let mut cursor = cell_offset;

        let (payload_len_i64, n1) = decode_varint(&usable[cursor..])?;
        cursor += n1;
        let payload_len = usize::try_from(payload_len_i64).map_err(|_| {
            MigrationError::Validation(format!(
                "invalid negative or overflowing SQLite payload size: {payload_len_i64}"
            ))
        })?;
        if payload_len > MAX_RECORD_PAYLOAD_BYTES {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes: payload_len,
                max_bytes: MAX_RECORD_PAYLOAD_BYTES,
            });
        }

        let (rowid, n2) = decode_varint(&usable[cursor..])?;
        cursor += n2;

        // Compute local payload byte count according to the SQLite 3 file format spec.
        let u = self.header.usable_size;
        let x = u - 35;
        let m = ((u - 12) * 32 / 255) - 23;

        let payload_bytes: Vec<u8> = if payload_len <= x {
            let end = cursor.checked_add(payload_len).ok_or_else(|| {
                MigrationError::Validation("SQLite local payload offset overflow".to_owned())
            })?;
            let slice = usable.get(cursor..end).ok_or_else(|| {
                MigrationError::Validation(
                    "SQLite leaf cell local payload extends past usable page size".to_owned(),
                )
            })?;
            slice.to_vec()
        } else {
            let k = m + ((payload_len - m) % (u - 4));
            let local_len = if k <= x { k } else { m };
            let local_end = cursor.checked_add(local_len).ok_or_else(|| {
                MigrationError::Validation("SQLite local payload offset overflow".to_owned())
            })?;
            let overflow_ptr_end = local_end.checked_add(4).ok_or_else(|| {
                MigrationError::Validation("SQLite overflow pointer offset overflow".to_owned())
            })?;
            if overflow_ptr_end > usable.len() {
                return Err(MigrationError::Validation(
                    "SQLite leaf cell overflow pointer extends past usable page size".to_owned(),
                ));
            }

            let mut assembled = Vec::with_capacity(payload_len);
            assembled.extend_from_slice(&usable[cursor..local_end]);

            let first_overflow_page = u32::from_be_bytes([
                usable[local_end],
                usable[local_end + 1],
                usable[local_end + 2],
                usable[local_end + 3],
            ]);
            self.read_overflow_chain(first_overflow_page, payload_len, &mut assembled)?;
            assembled
        };

        let values = parse_record_payload(&payload_bytes, self.header.text_encoding)?;
        Ok(SqliteRow { rowid, values })
    }

    fn read_overflow_chain(
        &self,
        first_page: u32,
        total_payload_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), MigrationError> {
        let mut current_page = first_page;
        let mut visited = HashSet::new();
        let data_per_page = self.header.usable_size - 4;

        while out.len() < total_payload_len {
            if current_page == 0 {
                return Err(MigrationError::Validation(
                    "SQLite overflow chain terminated before full payload was read".to_owned(),
                ));
            }
            if visited.len() >= MAX_OVERFLOW_PAGES {
                return Err(MigrationError::Validation(format!(
                    "SQLite overflow chain exceeds maximum of {MAX_OVERFLOW_PAGES} pages"
                )));
            }
            if !visited.insert(current_page) {
                return Err(MigrationError::Validation(format!(
                    "cycle detected in SQLite overflow chain at page {current_page}"
                )));
            }

            let page = self.page_slice(current_page)?;
            let next_page = u32::from_be_bytes([page[0], page[1], page[2], page[3]]);
            let remaining = total_payload_len - out.len();
            let to_copy = remaining.min(data_per_page);
            out.extend_from_slice(&page[4..4 + to_copy]);
            current_page = next_page;
        }

        Ok(())
    }
}
