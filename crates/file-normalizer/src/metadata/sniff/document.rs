use std::io::Cursor;

use crate::bundle::NormalizedBundle;
use crate::converter::MediaFormat;

use super::super::{ArchiveMetadata, DocumentMetadata, MetadataInspectionConfig};

pub(super) fn inspect_text_document(
    bytes: &[u8],
    format: &MediaFormat,
    config: MetadataInspectionConfig,
) -> DocumentMetadata {
    let detail = match format {
        MediaFormat::Html => "html",
        MediaFormat::Markdown => "markdown",
        MediaFormat::PlainText => "plain_text",
        MediaFormat::Json => "json",
        MediaFormat::Csv => "csv",
        MediaFormat::FourChannelBundle => "four_channel_bundle",
        _ => "text",
    };

    let scan = &bytes[..bytes.len().min(config.max_input_bytes)];
    match std::str::from_utf8(scan) {
        Ok(text) => {
            let line_count = if text.is_empty() {
                0
            } else {
                text.lines().count()
            };
            let word_count = text.split_whitespace().count();
            let char_count = text.chars().count();
            let estimated_records = match format {
                MediaFormat::Json => {
                    serde_json::from_str::<serde_json::Value>(text)
                        .ok()
                        .map(|v| match v {
                            serde_json::Value::Array(arr) => arr.len(),
                            serde_json::Value::Object(map) => map.len(),
                            _ => 1,
                        })
                }
                MediaFormat::Csv => Some(line_count.saturating_sub(1)),
                MediaFormat::FourChannelBundle => serde_json::from_str::<NormalizedBundle>(text)
                    .ok()
                    .map(|b| b.code_blocks.len()),
                _ => None,
            };
            DocumentMetadata {
                is_valid_utf8: true,
                line_count: Some(line_count),
                word_count: Some(word_count),
                char_count: Some(char_count),
                estimated_records,
                estimated_pages: None,
                format_detail: detail.to_owned(),
            }
        }
        Err(_) => DocumentMetadata {
            is_valid_utf8: false,
            line_count: None,
            word_count: None,
            char_count: None,
            estimated_records: None,
            estimated_pages: None,
            format_detail: detail.to_owned(),
        },
    }
}

pub(super) fn inspect_pdf(
    bytes: &[u8],
    config: MetadataInspectionConfig,
    warnings: &mut Vec<String>,
) -> DocumentMetadata {
    if crate::diagnostics::has_pdf_encrypt_dictionary(bytes, config.max_embedded_scan_bytes) {
        warnings.push(crate::diagnostics::PDF_ENCRYPTED_WARNING.to_owned());
    }
    let scan = &bytes[..bytes.len().min(config.max_embedded_scan_bytes)];
    let mut page_count = 0u32;
    let needle = b"/Type";
    let mut i = 0usize;
    while i + needle.len() < scan.len() {
        if &scan[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < scan.len() && scan[j].is_ascii_whitespace() {
                j += 1;
            }
            if scan.get(j..j + 5) == Some(b"/Page") && scan.get(j + 5) != Some(&b's') {
                page_count = page_count.saturating_add(1);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    DocumentMetadata {
        is_valid_utf8: false,
        line_count: None,
        word_count: None,
        char_count: None,
        estimated_records: None,
        estimated_pages: (page_count > 0).then_some(page_count),
        format_detail: "pdf".to_owned(),
    }
}

pub(super) fn inspect_zip(
    bytes: &[u8],
    container: &str,
    warnings: &mut Vec<String>,
) -> ArchiveMetadata {
    const MAX_ZIP_ENTRIES_SCAN: usize = 4_096;
    let container = container.to_ascii_lowercase();

    let mut archive = match zip::ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(err) => {
            warnings.push(format!(
                "Unable to read ZIP archive directory (file may be malformed or truncated): {err}"
            ));
            return ArchiveMetadata {
                container,
                entry_count: None,
                estimated_uncompressed_bytes: None,
            };
        }
    };

    let total_entries = archive.len();
    let scan_limit = total_entries.min(MAX_ZIP_ENTRIES_SCAN);
    let mut entry_count = 0usize;
    let mut total_uncompressed = 0u64;

    for index in 0..scan_limit {
        match archive.by_index_raw(index) {
            Ok(entry) => {
                entry_count += 1;
                total_uncompressed = total_uncompressed.saturating_add(entry.size());
            }
            Err(err) => {
                warnings.push(format!(
                    "Stopped reading ZIP archive entries after encountering an invalid entry header: {err}"
                ));
                break;
            }
        }
    }

    if total_entries > MAX_ZIP_ENTRIES_SCAN {
        warnings.push(format!(
            "ZIP archive entry scan capped at {MAX_ZIP_ENTRIES_SCAN} of {total_entries} entries"
        ));
    }

    ArchiveMetadata {
        container,
        entry_count: Some(entry_count),
        estimated_uncompressed_bytes: Some(total_uncompressed),
    }
}
