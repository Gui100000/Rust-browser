use std::fmt;

use browser_core::{DeviceFormFactor, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::recorder::PFS_MAGIC;

use crate::bundle::NormalizedBundle;

#[cfg(doc)]
use super::BidirectionalFormatConverter;
use super::fallback::sanitize_external_format_name;

/// Hard upper bound on input payload size accepted by [`BidirectionalFormatConverter`] (32 MiB).
pub const MAX_CONVERSION_INPUT_BYTES: usize = 32 * 1024 * 1024;

/// Hard upper bound on output payload size produced by [`BidirectionalFormatConverter`] (64 MiB).
pub const MAX_CONVERSION_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// Hard upper bound on image or video frame width/height in pixels (`4096x4096`).
pub const MAX_IMAGE_DIMENSION: u32 = 4096;

/// Hard upper bound on frame count in `PFS1` and `RIFF/AVI MPNG` video containers.
pub const MAX_MEDIA_FRAMES: usize = 1_800;

/// Hard upper bound on CSV rows parsed or emitted during `Json <-> Csv` conversion.
pub const MAX_CSV_ROWS: usize = 100_000;

/// Hard upper bound on CSV columns parsed or emitted during `Json <-> Csv` conversion.
pub const MAX_CSV_COLUMNS: usize = 1_024;

/// Minimum supported PCM WAV sample rate in Hz.
pub const MIN_WAV_SAMPLE_RATE: u32 = 8_000;

/// Maximum supported PCM WAV sample rate in Hz.
pub const MAX_WAV_SAMPLE_RATE: u32 = 384_000;

/// Maximum supported PCM WAV channel count.
pub const MAX_WAV_CHANNELS: u16 = 8;

/// Maximum length of a sanitized external codec identifier (e.g. `"mp4"`, `"docx"`).
pub const MAX_EXTERNAL_FORMAT_LEN: usize = 32;

/// Standard 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
pub(super) const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

const fn default_true() -> bool {
    true
}

/// Target device class governing fallback policy for external/unsupported codecs.
///
/// External codec fallback descriptors are permitted **only** on [`DeviceClass::Desktop`];
/// [`DeviceClass::Tablet`] and [`DeviceClass::Phone`] fail closed with
/// [`ConversionError::MobileFallbackDenied`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    /// Traditional desktop or laptop environment where HITL-gated terminal runners may exist.
    #[default]
    Desktop,
    /// Tablet environment (no desktop OS terminal fallback permitted).
    Tablet,
    /// Mobile phone environment (no desktop OS terminal fallback permitted).
    Phone,
}

impl DeviceClass {
    /// Returns `true` when this device class must fail closed for external codec fallbacks.
    #[must_use]
    pub const fn is_mobile_or_tablet(self) -> bool {
        matches!(self, Self::Phone | Self::Tablet)
    }
}

impl fmt::Display for DeviceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Desktop => "desktop",
            Self::Tablet => "tablet",
            Self::Phone => "phone",
        };
        f.write_str(label)
    }
}

impl From<DeviceFormFactor> for DeviceClass {
    fn from(value: DeviceFormFactor) -> Self {
        match value {
            DeviceFormFactor::Desktop => Self::Desktop,
            DeviceFormFactor::Tablet => Self::Tablet,
            DeviceFormFactor::Phone => Self::Phone,
        }
    }
}

impl From<DeviceClass> for DeviceFormFactor {
    fn from(value: DeviceClass) -> Self {
        match value {
            DeviceClass::Desktop => Self::Desktop,
            DeviceClass::Tablet => Self::Tablet,
            DeviceClass::Phone => Self::Phone,
        }
    }
}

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
        if bytes.starts_with(&PNG_SIGNATURE) {
            return Some(Self::Png);
        }
        if bytes.starts_with(PFS_MAGIC) {
            return Some(Self::PngFrameSequence);
        }
        if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
            if &bytes[8..12] == b"WAVE" {
                return Some(Self::Wav);
            }
            if &bytes[8..12] == b"AVI " {
                return Some(Self::AviPng);
            }
            if &bytes[8..12] == b"WEBP" {
                return Some(Self::Webp);
            }
        }
        if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
            return Some(Self::Jpeg);
        }
        if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
            return Some(Self::Gif);
        }
        if bytes.len() >= 3 && &bytes[0..2] == b"P6" && bytes[2].is_ascii_whitespace() {
            return Some(Self::Ppm);
        }
        if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
            return Some(Self::ExternalMedia("mp4".to_owned()));
        }
        if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
            let head = &bytes[..bytes.len().min(64)];
            if head.windows(8).any(|w| w == b"matroska") {
                return Some(Self::ExternalMedia("mkv".to_owned()));
            }
            return Some(Self::ExternalMedia("webm".to_owned()));
        }
        if bytes.starts_with(b"%PDF-") {
            return Some(Self::ExternalMedia("pdf".to_owned()));
        }
        if bytes.starts_with(b"fLaC") {
            return Some(Self::Flac);
        }
        if bytes.starts_with(b"OggS") {
            return Some(Self::Ogg);
        }
        if bytes.starts_with(b"ID3")
            || (bytes.len() >= 2
                && bytes[0] == 0xFF
                && matches!(bytes[1] & 0xE0, 0xE0)
                && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA))
        {
            return Some(Self::Mp3);
        }
        if bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xF1 | 0xF9) {
            return Some(Self::Aac);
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

/// Direction of a bidirectional conversion request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversionDirection {
    /// Convert from `source_format` to `target_format`.
    #[default]
    Forward,
    /// Convert in the reverse direction (from `target_format` back to `source_format`).
    Reverse,
}

/// Optional media metadata supplied with a [`ConversionRequest`] and preserved or enriched on a
/// [`ConversionResult`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MediaMetadata {
    /// Image or video width in pixels (required when converting from [`MediaFormat::RawRgba`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Image or video height in pixels (required when converting from [`MediaFormat::RawRgba`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Video frames-per-second for `PFS1` and `RIFF/AVI MPNG` containers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<u8>,
    /// Number of frames contained in a video frame sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u32>,
    /// Audio sample rate in Hz (e.g. `44_100` or `48_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate: Option<u32>,
    /// Number of audio channels (e.g. `1` for mono, `2` for stereo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u16>,
    /// Audio PCM bits per sample (e.g. `8`, `16`, `24`, `32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits_per_sample: Option<u16>,
    /// Optional source URI associated with the document or media payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_uri: Option<String>,
    /// Optional original filename hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
}

/// Configurable resource limits enforced by [`BidirectionalFormatConverter`].
///
/// All fields are clamped against hard compile-time ceilings ([`MAX_CONVERSION_INPUT_BYTES`],
/// [`MAX_CONVERSION_OUTPUT_BYTES`], [`MAX_IMAGE_DIMENSION`], [`MAX_MEDIA_FRAMES`], etc.) to
/// prevent decompression bombs or allocation DoS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionLimits {
    /// Maximum accepted input payload size in bytes.
    pub max_input_bytes: usize,
    /// Maximum produced output payload size in bytes.
    pub max_output_bytes: usize,
    /// Maximum image or video frame width/height in pixels.
    pub max_dimension: u32,
    /// Maximum number of frames in `PFS1` / `AviPng` containers.
    pub max_frames: usize,
    /// Maximum number of CSV rows parsed or emitted.
    pub max_csv_rows: usize,
    /// Maximum number of CSV columns parsed or emitted.
    pub max_csv_columns: usize,
}

impl Default for ConversionLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_CONVERSION_INPUT_BYTES,
            max_output_bytes: MAX_CONVERSION_OUTPUT_BYTES,
            max_dimension: MAX_IMAGE_DIMENSION,
            max_frames: MAX_MEDIA_FRAMES,
            max_csv_rows: MAX_CSV_ROWS,
            max_csv_columns: MAX_CSV_COLUMNS,
        }
    }
}

impl ConversionLimits {
    /// Clamps every limit to the hard compile-time safety ceilings.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            max_input_bytes: self.max_input_bytes.min(MAX_CONVERSION_INPUT_BYTES),
            max_output_bytes: self.max_output_bytes.min(MAX_CONVERSION_OUTPUT_BYTES),
            max_dimension: self.max_dimension.clamp(1, MAX_IMAGE_DIMENSION),
            max_frames: self.max_frames.clamp(1, MAX_MEDIA_FRAMES),
            max_csv_rows: self.max_csv_rows.clamp(1, MAX_CSV_ROWS),
            max_csv_columns: self.max_csv_columns.clamp(1, MAX_CSV_COLUMNS),
        }
    }
}

/// Request submitted to [`BidirectionalFormatConverter::convert`].
///
/// The [`fmt::Debug`] implementation summarizes `payload` by byte length instead of dumping raw
/// unbounded binary payloads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionRequest {
    /// Source media format (or target format when `direction == ConversionDirection::Reverse`).
    pub source_format: MediaFormat,
    /// Target media format (or source format when `direction == ConversionDirection::Reverse`).
    pub target_format: MediaFormat,
    /// Conversion direction (`Forward` converts `source_format -> target_format`; `Reverse` swaps).
    #[serde(default)]
    pub direction: ConversionDirection,
    /// Bounded raw input payload bytes.
    pub payload: Vec<u8>,
    /// Optional dimension, frame-rate, or audio metadata.
    #[serde(default)]
    pub metadata: MediaMetadata,
    /// When `true` (default), `<pre>`/`<code>` and fenced code blocks preserve 100% indentation.
    #[serde(default = "default_true")]
    pub preserve_code_indentation: bool,
    /// Mandatory taint classification propagated to [`ConversionResult::trust`].
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Provenance tag identifying where the input payload originated.
    #[serde(default)]
    pub provenance: String,
    /// Target device class governing external codec fallback policy.
    #[serde(default)]
    pub device_class: DeviceClass,
}

impl ConversionRequest {
    /// Constructs a new fail-closed (`TrustLevel::UntrustedWebContent`) forward conversion request.
    #[must_use]
    pub fn new(source_format: MediaFormat, target_format: MediaFormat, payload: Vec<u8>) -> Self {
        Self {
            source_format,
            target_format,
            direction: ConversionDirection::Forward,
            payload,
            metadata: MediaMetadata::default(),
            preserve_code_indentation: true,
            trust: TrustLevel::UntrustedWebContent,
            provenance: "converter:untrusted".to_owned(),
            device_class: DeviceClass::Desktop,
        }
    }

    /// Returns the effective `(source, target)` formats after applying [`Self::direction`].
    #[must_use]
    pub fn effective_formats(&self) -> (&MediaFormat, &MediaFormat) {
        match self.direction {
            ConversionDirection::Forward => (&self.source_format, &self.target_format),
            ConversionDirection::Reverse => (&self.target_format, &self.source_format),
        }
    }
}

impl fmt::Debug for ConversionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversionRequest")
            .field("source_format", &self.source_format)
            .field("target_format", &self.target_format)
            .field("direction", &self.direction)
            .field("payload_bytes", &self.payload.len())
            .field("metadata", &self.metadata)
            .field("preserve_code_indentation", &self.preserve_code_indentation)
            .field("trust", &self.trust)
            .field("provenance", &self.provenance)
            .field("device_class", &self.device_class)
            .finish()
    }
}

/// Execution route chosen by [`BidirectionalFormatConverter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversionRoute {
    /// Conversion completed deterministically in-process using 100% Pure Rust.
    PureRustInProcess,
    /// Format requires an external desktop converter binary.
    ///
    /// This variant is **never** executed automatically; desktop callers must obtain explicit
    /// human-in-the-loop (HITL) approval before invoking `DesktopOsTerminalRunner` with
    /// `suggested_argv`. `suggested_argv` is strictly tokenized without shell interpolation.
    RequiresDesktopConverterFallback {
        /// Shell-free argument vector (`argv[0]` is the executable name, followed by literal args).
        suggested_argv: Vec<String>,
        /// Human-readable explanation of why an external desktop converter is required.
        reason: String,
    },
}

/// Result returned by [`BidirectionalFormatConverter::convert`].
///
/// The [`fmt::Debug`] implementation summarizes `output_bytes` by length instead of dumping raw
/// binary buffers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversionResult {
    /// Converted output payload bytes (empty when `route` is
    /// [`ConversionRoute::RequiresDesktopConverterFallback`]).
    pub output_bytes: Vec<u8>,
    /// Effective source format of the conversion.
    pub source_format: MediaFormat,
    /// Effective target format of the conversion.
    pub target_format: MediaFormat,
    /// Execution route taken (`PureRustInProcess` vs `RequiresDesktopConverterFallback`).
    pub route: ConversionRoute,
    /// Preserved and enriched media metadata.
    pub metadata: MediaMetadata,
    /// Input payload byte length.
    pub input_byte_count: usize,
    /// Output payload byte length.
    pub output_byte_count: usize,
    /// Propagated [`TrustLevel`] ensuring untrusted inputs remain tainted after conversion.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Propagated provenance string from the conversion request.
    #[serde(default)]
    pub provenance: String,
}

impl ConversionResult {
    /// Consumes this result and wraps its converted bytes in an immutable [`TaintedValue`].
    #[must_use]
    pub fn into_tainted_bytes(self) -> TaintedValue<Vec<u8>> {
        TaintedValue::new(self.output_bytes, self.trust, self.provenance)
    }

    /// Inspects the converted output bytes and returns a [`crate::FileMetadataReport`] preserving
    /// monotonic taint and provenance.
    #[must_use]
    pub fn inspect_output_metadata(&self) -> crate::metadata::FileMetadataReport {
        crate::metadata::FileMetadataInspector::new().inspect_with_format(
            &self.output_bytes,
            Some(&self.target_format),
            self.metadata.filename.as_deref(),
            Some(&self.metadata),
            self.trust,
            self.provenance.clone(),
        )
    }
}

impl fmt::Debug for ConversionResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversionResult")
            .field("source_format", &self.source_format)
            .field("target_format", &self.target_format)
            .field("route", &self.route)
            .field("metadata", &self.metadata)
            .field("input_byte_count", &self.input_byte_count)
            .field("output_byte_count", &self.output_byte_count)
            .field("trust", &self.trust)
            .field("provenance", &self.provenance)
            .finish()
    }
}

/// Errors returned by [`BidirectionalFormatConverter`].
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConversionError {
    /// Input payload exceeded configured or hard input byte limits.
    #[error("conversion input size {actual} bytes exceeds limit of {max} bytes")]
    InputTooLarge {
        /// Actual input payload size in bytes.
        actual: usize,
        /// Configured maximum input size in bytes.
        max: usize,
    },

    /// Output payload would exceed configured or hard output byte limits.
    #[error("conversion output size {actual} bytes exceeds limit of {max} bytes")]
    OutputTooLarge {
        /// Actual or required output payload size in bytes.
        actual: usize,
        /// Configured maximum output size in bytes.
        max: usize,
    },

    /// Image or video dimensions were missing, zero, overflowing, or exceeded limits.
    #[error("invalid media dimensions {width}x{height}: {reason}")]
    InvalidDimensions {
        /// Supplied or parsed width in pixels.
        width: u32,
        /// Supplied or parsed height in pixels.
        height: u32,
        /// Explanation of why the dimensions were rejected.
        reason: String,
    },

    /// Container declared more frames than allowed by [`ConversionLimits::max_frames`].
    #[error("media frame count {actual} exceeds limit of {max}")]
    FrameLimitExceeded {
        /// Declared or encountered frame count.
        actual: usize,
        /// Configured maximum frame count.
        max: usize,
    },

    /// Input bytes did not conform to the declared format header or structure.
    #[error("malformed input payload: {0}")]
    MalformedInput(String),

    /// Text-based format payload was not valid UTF-8.
    #[error("invalid UTF-8 text payload: {0}")]
    InvalidUtf8(String),

    /// Requested conversion pair is not supported in-process.
    #[error("unsupported conversion from {source_format} to {target_format}: {reason}")]
    UnsupportedConversion {
        /// Effective source format.
        source_format: MediaFormat,
        /// Effective target format.
        target_format: MediaFormat,
        /// Explanation of why this pair is unsupported.
        reason: String,
    },

    /// External codec fallback is unconditionally denied on mobile and tablet targets.
    #[error(
        "external converter fallback from {source_format} to {target_format} denied on {device_class}: {reason}"
    )]
    MobileFallbackDenied {
        /// Effective source format.
        source_format: MediaFormat,
        /// Effective target format.
        target_format: MediaFormat,
        /// Device class that triggered fail-closed denial.
        device_class: DeviceClass,
        /// Explanation of why fallback was denied.
        reason: String,
    },
}

/// Validated PCM or 32-bit IEEE float RIFF/WAVE audio header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WavHeader {
    /// Audio format code (`1` = linear PCM, `3` = 32-bit IEEE float).
    pub audio_format: u16,
    /// Number of interleaved audio channels (`1..=8`).
    pub channels: u16,
    /// Sample rate in Hz (`8_000..=384_000`).
    pub sample_rate: u32,
    /// Bytes per second (`sample_rate * block_align`).
    pub byte_rate: u32,
    /// Bytes per sample frame (`channels * (bits_per_sample / 8)`).
    pub block_align: u16,
    /// Bits per sample (`8`, `16`, `24`, or `32`).
    pub bits_per_sample: u16,
    /// Byte length of the `data` chunk.
    pub data_bytes: u32,
}

/// Decoded PCM RIFF/WAVE container pairing its validated [`WavHeader`] with raw PCM sample bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedWav {
    /// Validated PCM WAV header fields.
    pub header: WavHeader,
    /// Raw PCM sample bytes from the `data` chunk.
    pub pcm_data: Vec<u8>,
}

impl fmt::Debug for ParsedWav {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedWav")
            .field("header", &self.header)
            .field("pcm_data_bytes", &self.pcm_data.len())
            .finish()
    }
}

/// Validated PNG frame extracted from a `PFS1` or `RIFF/AVI MPNG` video container.
#[derive(Clone, PartialEq, Eq)]
pub struct ExtractedMediaFrame {
    /// Frame timestamp in milliseconds (synthesized from FPS when decoded from AVI).
    pub timestamp_ms: u64,
    /// Frame display duration in milliseconds.
    pub duration_ms: u64,
    /// Semantic DOM root hash stored in `PFS1` (`0` when decoded from AVI).
    pub semantic_root_hash: u64,
    /// Pixel content hash stored in `PFS1` (`0` when decoded from AVI).
    pub pixel_hash: u64,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Set-of-Mark overlay marker count stored in `PFS1` (`0` when decoded from AVI).
    pub som_marker_count: u32,
    /// Validated PNG payload bytes (guaranteed to start with `\x89PNG\r\n\x1a\n`).
    pub png_bytes: Vec<u8>,
}

impl fmt::Debug for ExtractedMediaFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtractedMediaFrame")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("duration_ms", &self.duration_ms)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("som_marker_count", &self.som_marker_count)
            .field("png_bytes_len", &self.png_bytes.len())
            .finish()
    }
}
