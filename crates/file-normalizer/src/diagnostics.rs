#![forbid(unsafe_code)]
//! Bounded, non-panicking Pure-Rust scanners for DRM-protected/encrypted PDFs and legacy
//! binary OLE2 Office documents.
//!
//! These helpers are always compiled regardless of optional Cargo features so that
//! `--no-default-features` builds maintain full diagnostic parity.

use crate::normalizer::NormalizerError;

/// 8-byte Compound File Binary Format (OLE2) magic signature shared by legacy `.doc`, `.xls`,
/// and `.ppt` Office documents (`D0 CF 11 E0 A1 B1 1A E1`).
pub const OLE2_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Human-readable warning emitted by [`crate::FileMetadataInspector`] when a PDF contains an
/// `/Encrypt` dictionary.
pub const PDF_ENCRYPTED_WARNING: &str =
    "PDF contains an /Encrypt dictionary (password-protected or DRM-encrypted content)";

const PDF_ENCRYPT_MARKER: &[u8] = b"/Encrypt";

/// Returns `true` when `bytes` begins with the 8-byte OLE2 Compound File Binary magic header.
#[must_use]
pub fn is_ole2_legacy_office(bytes: &[u8]) -> bool {
    bytes.starts_with(&OLE2_MAGIC)
}

/// Classifies an OLE2 legacy Office payload into a concise format label (`"doc"`, `"xls"`,
/// `"ppt"`, or `"ole2"`) using the optional filename hint and MIME type.
#[must_use]
pub fn classify_ole2_format(filename_hint: Option<&str>, mime_type: &str) -> &'static str {
    if let Some(name) = filename_hint {
        let lower = name.trim().to_ascii_lowercase();
        if lower.ends_with(".doc") || lower.ends_with(".dot") {
            return "doc";
        }
        if lower.ends_with(".xls") || lower.ends_with(".xlt") {
            return "xls";
        }
        if lower.ends_with(".ppt") || lower.ends_with(".pot") || lower.ends_with(".pps") {
            return "ppt";
        }
    }

    let clean_mime = mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase();
    match clean_mime.as_str() {
        "application/msword" => "doc",
        "application/vnd.ms-excel" => "xls",
        "application/vnd.ms-powerpoint" => "ppt",
        _ => "ole2",
    }
}

/// Returns `true` if `bytes` contains a PDF `/Encrypt` dictionary entry within at most
/// `max_scan_bytes` inspected bytes.
///
/// When `bytes.len() > max_scan_bytes`, the scan budget is split evenly between the beginning
/// and end of the buffer so `/Encrypt` entries in either linearized headers or trailing PDF
/// `trailer` dictionaries are detected without exceeding the anti-DoS byte cap.
#[must_use]
pub fn has_pdf_encrypt_dictionary(bytes: &[u8], max_scan_bytes: usize) -> bool {
    if max_scan_bytes < PDF_ENCRYPT_MARKER.len() || bytes.len() < PDF_ENCRYPT_MARKER.len() {
        return false;
    }

    if bytes.len() <= max_scan_bytes {
        return contains_pdf_encrypt_token(bytes);
    }

    let head_len = max_scan_bytes / 2;
    let tail_len = max_scan_bytes.saturating_sub(head_len);
    let head = &bytes[..head_len];
    let tail_start = bytes.len().saturating_sub(tail_len);
    let tail = &bytes[tail_start..];
    contains_pdf_encrypt_token(head) || contains_pdf_encrypt_token(tail)
}

/// Builds a structured [`NormalizerError::DrmOrEncryptedContent`] for an encrypted PDF.
#[must_use]
pub fn pdf_encrypted_error() -> NormalizerError {
    NormalizerError::DrmOrEncryptedContent {
        format: "pdf".to_owned(),
        detail: "PDF contains an /Encrypt dictionary (password-protected or DRM-encrypted PDFs cannot be decrypted)".to_owned(),
    }
}

/// Builds a structured [`NormalizerError::LegacyFormatUnsupported`] for an OLE2 binary Office file.
#[must_use]
pub fn ole2_legacy_error(filename_hint: Option<&str>, mime_type: &str) -> NormalizerError {
    let format = classify_ole2_format(filename_hint, mime_type);
    NormalizerError::LegacyFormatUnsupported {
        format: format.to_owned(),
        detail: "legacy binary OLE2 Office format is not supported; convert to modern OOXML (.docx/.xlsx/.pptx) or PDF".to_owned(),
    }
}

fn contains_pdf_encrypt_token(slice: &[u8]) -> bool {
    if slice.len() < PDF_ENCRYPT_MARKER.len() {
        return false;
    }
    let last_start = slice.len().saturating_sub(PDF_ENCRYPT_MARKER.len());
    for i in 0..=last_start {
        if slice.get(i..i + PDF_ENCRYPT_MARKER.len()) == Some(PDF_ENCRYPT_MARKER) {
            let next = slice.get(i + PDF_ENCRYPT_MARKER.len()).copied();
            if is_pdf_token_boundary(next) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when the byte immediately following `/Encrypt` is a PDF whitespace or
/// delimiter byte (or end-of-slice), avoiding false positives on longer PDF names such as
/// `/Encrypted`.
const fn is_pdf_token_boundary(next: Option<u8>) -> bool {
    match next {
        None => true,
        Some(b) => {
            b.is_ascii_whitespace()
                || matches!(b, b'<' | b'>' | b'[' | b']' | b'(' | b')' | b'/' | b'%')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_ole2_magic_and_classifies_legacy_office_formats() {
        let mut ole2 = OLE2_MAGIC.to_vec();
        ole2.extend_from_slice(&[0u8; 32]);
        assert!(is_ole2_legacy_office(&ole2));
        assert!(!is_ole2_legacy_office(b"PK\x03\x04not-ole2"));
        assert!(!is_ole2_legacy_office(&[0xD0, 0xCF, 0x11]));

        assert_eq!(
            classify_ole2_format(Some("legacy.DOC"), "application/octet-stream"),
            "doc"
        );
        assert_eq!(
            classify_ole2_format(Some("sheet.xls"), "application/octet-stream"),
            "xls"
        );
        assert_eq!(
            classify_ole2_format(Some("deck.ppt"), "application/octet-stream"),
            "ppt"
        );
        assert_eq!(classify_ole2_format(None, "application/msword"), "doc");
        assert_eq!(
            classify_ole2_format(None, "application/vnd.ms-excel; charset=binary"),
            "xls"
        );
        assert_eq!(
            classify_ole2_format(None, "application/vnd.ms-powerpoint"),
            "ppt"
        );
        assert_eq!(
            classify_ole2_format(None, "application/octet-stream"),
            "ole2"
        );
    }

    #[test]
    fn detects_pdf_encrypt_in_head_and_tail_within_bounded_scan() {
        let small = b"%PDF-1.7\ntrailer << /Size 5 /Encrypt 4 0 R >>\n%%EOF";
        assert!(has_pdf_encrypt_dictionary(small, 1024));

        let inline_dict = b"%PDF-1.7\ntrailer <</Encrypt<</Filter/Standard>>>>\n%%EOF";
        assert!(has_pdf_encrypt_dictionary(inline_dict, 1024));

        // Longer PDF name `/Encrypted` must not trigger a false positive.
        let benign = b"%PDF-1.7\n1 0 obj << /Encrypted true /Title (Notes) >> endobj\n%%EOF";
        assert!(!has_pdf_encrypt_dictionary(benign, 1024));

        // Large payload with `/Encrypt` in the trailing trailer must be found under a bounded cap.
        let mut large = Vec::with_capacity(4096);
        large.extend_from_slice(b"%PDF-1.7\n");
        large.resize(3900, b'A');
        large.extend_from_slice(b"\ntrailer << /Encrypt 9 0 R >>\n%%EOF");
        assert!(has_pdf_encrypt_dictionary(&large, 512));

        // Zero or tiny scan caps return false without panicking.
        assert!(!has_pdf_encrypt_dictionary(small, 0));
        assert!(!has_pdf_encrypt_dictionary(small, 4));
    }
}
