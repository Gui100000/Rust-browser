#![forbid(unsafe_code)]
//! Canonical Pure-Rust binary magic-byte format classifier shared by
//! [`crate::converter::MediaFormat::detect`] and [`crate::metadata::FileMetadataInspector`].

use web_engine::recorder::PFS_MAGIC;

use crate::converter::MediaFormat;

/// Standard 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
pub(crate) const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Classifies binary payload magic bytes into a canonical [`MediaFormat`].
///
/// Covers native raster images (`Png`, `Webp`, `Jpeg`, `Gif`, `Ppm`), native video containers
/// (`PngFrameSequence`, `AviPng`), native audio formats (`Wav`, `Flac`, `Ogg`, `Mp3`, `Aac`),
/// and well-known external binary containers (`mp4`, `mkv`, `webm`, `pdf`).
///
/// Callers remain responsible for container-specific or extension-assisted classification such as
/// ZIP/DOCX, BMP, SVG, and UTF-8 text formats (HTML, JSON, 4CB).
#[must_use]
pub(crate) fn sniff_binary_magic_format(bytes: &[u8]) -> Option<MediaFormat> {
    if bytes.starts_with(&PNG_SIGNATURE) {
        return Some(MediaFormat::Png);
    }
    if bytes.starts_with(PFS_MAGIC) {
        return Some(MediaFormat::PngFrameSequence);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        if &bytes[8..12] == b"WAVE" {
            return Some(MediaFormat::Wav);
        }
        if &bytes[8..12] == b"AVI " {
            return Some(MediaFormat::AviPng);
        }
        if &bytes[8..12] == b"WEBP" {
            return Some(MediaFormat::Webp);
        }
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(MediaFormat::Jpeg);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(MediaFormat::Gif);
    }
    if bytes.len() >= 3 && &bytes[0..2] == b"P6" && bytes[2].is_ascii_whitespace() {
        return Some(MediaFormat::Ppm);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some(MediaFormat::ExternalMedia("mp4".to_owned()));
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let head = &bytes[..bytes.len().min(64)];
        if head.windows(8).any(|w| w == b"matroska") {
            return Some(MediaFormat::ExternalMedia("mkv".to_owned()));
        }
        return Some(MediaFormat::ExternalMedia("webm".to_owned()));
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(MediaFormat::ExternalMedia("pdf".to_owned()));
    }
    if bytes.starts_with(b"fLaC") {
        return Some(MediaFormat::Flac);
    }
    if bytes.starts_with(b"OggS") {
        return Some(MediaFormat::Ogg);
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2
            && bytes[0] == 0xFF
            && matches!(bytes[1] & 0xE0, 0xE0)
            && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA))
    {
        return Some(MediaFormat::Mp3);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xF1 | 0xF9) {
        return Some(MediaFormat::Aac);
    }
    None
}
