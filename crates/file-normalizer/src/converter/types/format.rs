use std::fmt;

use serde::{Deserialize, Serialize};

use crate::bundle::NormalizedBundle;
use crate::converter::fallback::sanitize_external_format_name;
use crate::format_sniff::sniff_binary_magic_format;

/// Supported document, structured data, image, and audio/video media formats.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaFormat {
    /// UTF-8 plain text (`text/plain`).
    PlainText,
    /// CommonMark/GFM Markdown (`text/markdown`).
    Markdown,
    /// HTML document (`text/html`).
    Html,
    /// UTF-8 JSON document (`application/json`).
    Json,
    /// RFC 4180 Comma-Separated Values (`text/csv`).
    Csv,
    /// JSON-serialized 4-channel [`NormalizedBundle`] (`application/vnd.rust-browser.4cb+json`).
    FourChannelBundle,
    /// Portable Network Graphics image (`image/png`).
    Png,
    /// JPEG raster image (`image/jpeg`).
    Jpeg,
    /// WebP raster image (`image/webp`).
    Webp,
    /// Graphics Interchange Format image (`image/gif`).
    Gif,
    /// Binary Portable Pixmap P6 RGB image (`image/x-portable-pixmap`).
    Ppm,
    /// Raw packed 8-bit-per-channel RGBA pixel buffer (`application/octet-stream`).
    RawRgba,
    /// Uncompressed PCM or 32-bit IEEE float RIFF/WAVE audio container (`audio/wav`).
    Wav,
    /// MPEG Layer III compressed audio (`audio/mpeg`).
    Mp3,
    /// Free Lossless Audio Codec (`audio/flac`).
    Flac,
    /// Ogg container carrying Vorbis/Opus/FLAC audio (`audio/ogg`).
    Ogg,
    /// Advanced Audio Coding ADTS stream (`audio/aac`).
    Aac,
    /// RIFF/AVI container carrying lossless `MPNG` PNG frames (`video/x-msvideo`).
    AviPng,
    /// Pure-Rust `PFS1` binary PNG frame sequence (`application/vnd.rust-browser.pfs1`).
    PngFrameSequence,
    /// External codec or container format requiring a desktop converter fallback
    /// (e.g. `"mp4"`, `"webm"`, `"pdf"`, `"docx"`).
    ExternalMedia(String),
}

impl MediaFormat {
    /// Detects a [`MediaFormat`] from payload magic bytes and/or an optional filename or extension.
    ///
    /// Magic-byte signatures take precedence over file extensions to prevent extension spoofing.
    #[must_use]
    pub fn detect(bytes: &[u8], filename_or_ext: Option<&str>) -> Option<Self> {
        // 1. Binary magic-byte inspection.
        if let Some(fmt) = sniff_binary_magic_format(bytes) {
            return Some(fmt);
        }
        if bytes.starts_with(b"PK\x03\x04") {
            if let Some(ext_fmt) = filename_or_ext.and_then(Self::from_extension) {
                return Some(ext_fmt);
            }
            return Some(Self::ExternalMedia("zip".to_owned()));
        }

        // 2. Filename / extension fallback.
        if let Some(ext_fmt) = filename_or_ext.and_then(Self::from_extension) {
            return Some(ext_fmt);
        }

        // 3. Conservative UTF-8 text sniffing.
        if let Ok(text) = std::str::from_utf8(bytes) {
            let trimmed = text.trim_start();
            let lower = trimmed.to_ascii_lowercase();
            if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
                return Some(Self::Html);
            }
            if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && serde_json::from_str::<serde_json::Value>(trimmed).is_ok()
            {
                if serde_json::from_str::<NormalizedBundle>(trimmed).is_ok() {
                    return Some(Self::FourChannelBundle);
                }
                return Some(Self::Json);
            }
        }

        None
    }

    /// Resolves a [`MediaFormat`] from a filename (e.g. `"clip.mp4"`) or extension (e.g. `"md"`).
    #[must_use]
    pub fn from_extension(filename_or_ext: &str) -> Option<Self> {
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
        if ext.is_empty() {
            return None;
        }
        match ext.as_str() {
            "txt" | "text" => Some(Self::PlainText),
            "md" | "markdown" => Some(Self::Markdown),
            "html" | "htm" | "xhtml" => Some(Self::Html),
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            "4cb" | "bundle" => Some(Self::FourChannelBundle),
            "png" => Some(Self::Png),
            "jpg" | "jpeg" | "jpe" => Some(Self::Jpeg),
            "webp" => Some(Self::Webp),
            "gif" => Some(Self::Gif),
            "ppm" => Some(Self::Ppm),
            "rgba" | "raw" => Some(Self::RawRgba),
            "wav" | "wave" => Some(Self::Wav),
            "mp3" => Some(Self::Mp3),
            "flac" => Some(Self::Flac),
            "ogg" | "oga" => Some(Self::Ogg),
            "aac" => Some(Self::Aac),
            "avi" => Some(Self::AviPng),
            "pfs" | "pfs1" => Some(Self::PngFrameSequence),
            other => sanitize_external_format_name(other)
                .ok()
                .map(Self::ExternalMedia),
        }
    }

    /// Returns the canonical MIME type for this format.
    #[must_use]
    pub fn mime_type(&self) -> String {
        match self {
            Self::PlainText => "text/plain".to_owned(),
            Self::Markdown => "text/markdown".to_owned(),
            Self::Html => "text/html".to_owned(),
            Self::Json => "application/json".to_owned(),
            Self::Csv => "text/csv".to_owned(),
            Self::FourChannelBundle => "application/vnd.rust-browser.4cb+json".to_owned(),
            Self::Png => "image/png".to_owned(),
            Self::Jpeg => "image/jpeg".to_owned(),
            Self::Webp => "image/webp".to_owned(),
            Self::Gif => "image/gif".to_owned(),
            Self::Ppm => "image/x-portable-pixmap".to_owned(),
            Self::RawRgba => "application/octet-stream".to_owned(),
            Self::Wav => "audio/wav".to_owned(),
            Self::Mp3 => "audio/mpeg".to_owned(),
            Self::Flac => "audio/flac".to_owned(),
            Self::Ogg => "audio/ogg".to_owned(),
            Self::Aac => "audio/aac".to_owned(),
            Self::AviPng => "video/x-msvideo".to_owned(),
            Self::PngFrameSequence => "application/vnd.rust-browser.pfs1".to_owned(),
            Self::ExternalMedia(ext) => match ext.to_ascii_lowercase().as_str() {
                "mp4" | "m4v" => "video/mp4".to_owned(),
                "webm" => "video/webm".to_owned(),
                "mkv" => "video/x-matroska".to_owned(),
                "mov" => "video/quicktime".to_owned(),
                "mp3" => "audio/mpeg".to_owned(),
                "ogg" => "audio/ogg".to_owned(),
                "flac" => "audio/flac".to_owned(),
                "aac" => "audio/aac".to_owned(),
                "jpg" | "jpeg" => "image/jpeg".to_owned(),
                "webp" => "image/webp".to_owned(),
                "gif" => "image/gif".to_owned(),
                "pdf" => "application/pdf".to_owned(),
                "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                    .to_owned(),
                _ => "application/octet-stream".to_owned(),
            },
        }
    }

    /// Returns the canonical lowercase file extension for this format.
    #[must_use]
    pub fn extension(&self) -> &str {
        match self {
            Self::PlainText => "txt",
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Json => "json",
            Self::Csv => "csv",
            Self::FourChannelBundle => "4cb",
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
            Self::Gif => "gif",
            Self::Ppm => "ppm",
            Self::RawRgba => "rgba",
            Self::Wav => "wav",
            Self::Mp3 => "mp3",
            Self::Flac => "flac",
            Self::Ogg => "ogg",
            Self::Aac => "aac",
            Self::AviPng => "avi",
            Self::PngFrameSequence => "pfs1",
            Self::ExternalMedia(ext) => ext.as_str(),
        }
    }

    /// Returns `true` if this format is an external codec not decoded in-process.
    #[must_use]
    pub const fn is_external(&self) -> bool {
        matches!(self, Self::ExternalMedia(_))
    }
}

impl fmt::Display for MediaFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PlainText => f.write_str("plain text"),
            Self::Markdown => f.write_str("markdown"),
            Self::Html => f.write_str("html"),
            Self::Json => f.write_str("json"),
            Self::Csv => f.write_str("csv"),
            Self::FourChannelBundle => f.write_str("4-channel bundle"),
            Self::Png => f.write_str("png"),
            Self::Jpeg => f.write_str("jpeg"),
            Self::Webp => f.write_str("webp"),
            Self::Gif => f.write_str("gif"),
            Self::Ppm => f.write_str("ppm"),
            Self::RawRgba => f.write_str("raw rgba"),
            Self::Wav => f.write_str("wav"),
            Self::Mp3 => f.write_str("mp3"),
            Self::Flac => f.write_str("flac"),
            Self::Ogg => f.write_str("ogg"),
            Self::Aac => f.write_str("aac"),
            Self::AviPng => f.write_str("avi png"),
            Self::PngFrameSequence => f.write_str("png frame sequence"),
            Self::ExternalMedia(ext) => {
                let trimmed = ext.trim();
                if trimmed.is_empty() {
                    f.write_str("external media")
                } else {
                    f.write_str(&trimmed.to_ascii_lowercase())
                }
            }
        }
    }
}
