use crate::bundle::NormalizedBundle;
use crate::converter::MediaFormat;
use crate::format_sniff::sniff_binary_magic_format;

use super::super::embedded::find_subslice;

/// Detects a [`MediaFormat`] strictly from payload magic bytes or structural header sniffing
/// (ignoring filename extensions so spoofing can be detected independently).
pub(in super::super) fn sniff_magic_format(bytes: &[u8]) -> Option<MediaFormat> {
    if let Some(fmt) = sniff_binary_magic_format(bytes) {
        return Some(fmt);
    }
    if bytes.len() >= 26 && &bytes[0..2] == b"BM" {
        return Some(MediaFormat::ExternalMedia("bmp".to_owned()));
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        let scan = &bytes[..bytes.len().min(4096)];
        if find_subslice(scan, b"word/").is_some() {
            return Some(MediaFormat::ExternalMedia("docx".to_owned()));
        }
        return Some(MediaFormat::ExternalMedia("zip".to_owned()));
    }

    // Structural UTF-8 text sniffing for HTML / SVG / JSON / 4CB.
    let head_len = bytes.len().min(4096);
    if let Ok(head) = std::str::from_utf8(&bytes[..head_len]) {
        let trimmed = head.trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
            return Some(MediaFormat::ExternalMedia("svg".to_owned()));
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return Some(MediaFormat::Html);
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && bytes.len() <= 1_048_576
            && let Ok(full) = std::str::from_utf8(bytes)
            && serde_json::from_str::<serde_json::Value>(full.trim_start()).is_ok()
        {
            if serde_json::from_str::<NormalizedBundle>(full.trim_start()).is_ok() {
                return Some(MediaFormat::FourChannelBundle);
            }
            return Some(MediaFormat::Json);
        }
    }

    None
}

/// Infers the filename extension format for metadata inspection, preserving legacy
/// `ExternalMedia("jpg")` reporting for `.jpg` extension-spoofing callers while mapping other
/// extensions via [`MediaFormat::from_extension`].
pub(in super::super) fn extension_format_for_metadata(
    filename_or_ext: &str,
) -> Option<MediaFormat> {
    let trimmed = filename_or_ext.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ext = trimmed
        .rsplit('.')
        .next()
        .unwrap_or(trimmed)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if ext == "jpg" {
        return Some(MediaFormat::ExternalMedia("jpg".to_owned()));
    }
    MediaFormat::from_extension(filename_or_ext)
}

/// Returns `true` when `magic` and `ext` formats disagree in a way that indicates extension
/// spoofing (allowing legitimate aliases such as `jpg`/`jpeg` and ZIP-backed containers like
/// `docx`/`epub`/`xlsx`/`pptx`).
pub(in super::super) fn is_extension_mismatch(magic: &MediaFormat, ext: &MediaFormat) -> bool {
    if magic == ext {
        return false;
    }
    match (magic, ext) {
        (MediaFormat::Jpeg, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Jpeg) => {
            normalize_ext_alias(&e.to_ascii_lowercase()) != "jpeg"
        }
        (MediaFormat::Webp, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Webp) => !e.eq_ignore_ascii_case("webp"),
        (MediaFormat::Gif, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Gif) => !e.eq_ignore_ascii_case("gif"),
        (MediaFormat::Mp3, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Mp3) => !e.eq_ignore_ascii_case("mp3"),
        (MediaFormat::Flac, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Flac) => !e.eq_ignore_ascii_case("flac"),
        (MediaFormat::Ogg, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Ogg) => {
            !matches!(e.to_ascii_lowercase().as_str(), "ogg" | "oga")
        }
        (MediaFormat::Aac, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Aac) => !e.eq_ignore_ascii_case("aac"),
        (MediaFormat::ExternalMedia(m), MediaFormat::ExternalMedia(e)) => {
            let m_norm = normalize_ext_alias(m);
            let e_norm = normalize_ext_alias(e);
            if m_norm == e_norm {
                return false;
            }
            // ZIP magic bytes legitimately back Office/EPUB/JAR/APK containers.
            if m_norm == "zip"
                && matches!(e_norm, "docx" | "xlsx" | "pptx" | "epub" | "odt" | "jar")
            {
                return false;
            }
            true
        }
        (MediaFormat::FourChannelBundle, MediaFormat::Json)
        | (MediaFormat::Json, MediaFormat::FourChannelBundle) => false,
        _ => true,
    }
}

fn normalize_ext_alias(ext: &str) -> &str {
    match ext {
        "jpg" | "jpe" => "jpeg",
        "tif" => "tiff",
        "htm" | "xhtml" => "html",
        "m4v" => "mp4",
        other => other,
    }
}

/// Canonical MIME type lookup covering extended sniffed formats (`jpeg`, `webp`, `gif`, `bmp`,
/// `svg`, `zip`, etc.) in addition to [`MediaFormat::mime_type`].
pub(in super::super) fn canonical_mime_type(format: &MediaFormat) -> String {
    if let MediaFormat::ExternalMedia(ext) = format {
        match ext.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => return "image/jpeg".to_owned(),
            "webp" => return "image/webp".to_owned(),
            "gif" => return "image/gif".to_owned(),
            "bmp" => return "image/bmp".to_owned(),
            "svg" => return "image/svg+xml".to_owned(),
            "zip" => return "application/zip".to_owned(),
            _ => {}
        }
    }
    format.mime_type()
}
