#![forbid(unsafe_code)]
//! 100% Pure-Rust **Bidirectional Media & File Format Conversion Pipeline**.
//!
//! Provides deterministic, resource-bounded, in-process conversions across documents,
//! structured data, images, and audio/video containers without external C/C++ libraries:
//!
//! - **Documents & Text:** `Markdown <-> Html <-> PlainText` (preserving 100% `<pre>`/`<code>`
//!   indentation when `preserve_code_indentation` is enabled) and `FourChannelBundle` interop.
//! - **Tabular Data:** `Json <-> Csv` for tabular arrays of objects with full RFC 4180 quoting
//!   and escaping.
//! - **Images:** `RawRgba <-> Ppm` (P6 binary PPM) and `RawRgba <-> Png` / `Ppm <-> Png`
//!   (Pure-Rust CRC-32, Adler-32, and stored-block zlib PNG codec).
//! - **Video Containers:** `PngFrameSequence` (`PFS1`) `<->` `AviPng` (`RIFF/AVI MPNG`) matching
//!   `web-engine`'s Pure-Rust recorder formats byte-for-byte, plus validated single-frame
//!   extraction.
//! - **Audio Containers:** `Wav` PCM (`RIFF/WAVE`) header encode/decode validation and metadata
//!   extraction.
//! - **External Codecs (`mp4`, `webm`, `mp3`, `pdf`, `docx`, etc.):** Fail closed on
//!   [`DeviceClass::Phone`] and [`DeviceClass::Tablet`]; on [`DeviceClass::Desktop`], return a
//!   structured, shell-free [`ConversionRoute::RequiresDesktopConverterFallback`] descriptor so
//!   callers can route execution through `DesktopOsTerminalRunner` only after explicit
//!   human-in-the-loop (HITL) approval.

use std::collections::BTreeSet;
use std::fmt;

use browser_core::{DeviceFormFactor, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use web_engine::recorder::PFS_MAGIC;

use crate::bundle::NormalizedBundle;
use crate::html::HtmlNormalizer;
use crate::normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};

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
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Fixed byte length of a `PFS1` container header.
const PFS_HEADER_BYTES: usize = 24;

/// Fixed byte length of a `PFS1` per-frame record header.
const PFS_PER_FRAME_HEADER_BYTES: usize = 48;

/// Standard AVI main header flag indicating an `idx1` index chunk is present (`AVIF_HASINDEX`).
const AVIF_HASINDEX: u32 = 0x0000_0010;

/// Standard AVI index entry flag marking an intra-coded keyframe (`AVIIF_KEYFRAME`).
const AVIIF_KEYFRAME: u32 = 0x0000_0010;

/// Maximum payload length for a single RFC 1951 Deflate stored block (`u16::MAX`).
const MAX_DEFLATE_STORED_BLOCK: usize = 65_535;

/// Adler-32 prime modulus (RFC 1950).
const ADLER32_MOD: u32 = 65_521;

/// Safe synthetic fallback provenance URI for internal normalizer calls when a caller omits one.
const INTERNAL_CONVERTER_URI: &str = "https://example.org/file-normalizer/converter";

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
    /// Binary Portable Pixmap P6 RGB image (`image/x-portable-pixmap`).
    Ppm,
    /// Raw packed 8-bit-per-channel RGBA pixel buffer (`application/octet-stream`).
    RawRgba,
    /// Uncompressed PCM RIFF/WAVE audio container (`audio/wav`).
    Wav,
    /// RIFF/AVI container carrying lossless `MPNG` PNG frames (`video/x-msvideo`).
    AviPng,
    /// Pure-Rust `PFS1` binary PNG frame sequence (`application/vnd.rust-browser.pfs1`).
    PngFrameSequence,
    /// External codec or container format requiring a desktop converter fallback
    /// (e.g. `"mp4"`, `"webm"`, `"mp3"`, `"pdf"`, `"docx"`).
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
        if bytes.starts_with(b"ID3")
            || (bytes.len() >= 2
                && bytes[0] == 0xFF
                && matches!(bytes[1] & 0xE0, 0xE0)
                && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA))
        {
            return Some(Self::ExternalMedia("mp3".to_owned()));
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
            "ppm" => Some(Self::Ppm),
            "rgba" | "raw" => Some(Self::RawRgba),
            "wav" | "wave" => Some(Self::Wav),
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
            Self::Ppm => "image/x-portable-pixmap".to_owned(),
            Self::RawRgba => "application/octet-stream".to_owned(),
            Self::Wav => "audio/wav".to_owned(),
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
            Self::Ppm => "ppm",
            Self::RawRgba => "rgba",
            Self::Wav => "wav",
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
    #[error("unsupported conversion from {source_format:?} to {target_format:?}: {reason}")]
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
        "external converter fallback from {source_format:?} to {target_format:?} denied on {device_class:?}: {reason}"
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

/// Validated PCM RIFF/WAVE audio header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WavHeader {
    /// Audio format code (`1` = linear PCM).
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

/// Pure-Rust bidirectional document, image, and media format converter with strict resource caps,
/// taint propagation, and device-aware external fallback policy.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     BidirectionalFormatConverter, ConversionRequest, ConversionRoute, MediaFormat,
/// };
///
/// let converter = BidirectionalFormatConverter::new();
/// let md = b"# Hello\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n".to_vec();
/// let req = ConversionRequest::new(MediaFormat::Markdown, MediaFormat::Html, md);
/// let res = converter.convert(&req).expect("Markdown -> Html succeeds");
///
/// assert_eq!(res.route, ConversionRoute::PureRustInProcess);
/// let html = String::from_utf8(res.output_bytes).expect("valid UTF-8");
/// assert!(html.contains("<pre><code class=\"language-rust\">"));
/// assert!(html.contains("    println!"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BidirectionalFormatConverter {
    limits: ConversionLimits,
}

impl Default for BidirectionalFormatConverter {
    fn default() -> Self {
        Self::new()
    }
}

impl BidirectionalFormatConverter {
    /// Creates a new converter using the default hard resource ceilings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            limits: ConversionLimits::default(),
        }
    }

    /// Creates a new converter with custom resource limits (clamped to hard compile-time ceilings).
    #[must_use]
    pub fn with_limits(limits: ConversionLimits) -> Self {
        Self {
            limits: limits.sanitized(),
        }
    }

    /// Returns the active sanitized [`ConversionLimits`].
    #[must_use]
    pub const fn limits(&self) -> ConversionLimits {
        self.limits
    }

    /// Returns `true` if `source -> target` is handled deterministically in-process in Pure Rust.
    #[must_use]
    pub fn can_convert_in_process(source: &MediaFormat, target: &MediaFormat) -> bool {
        if source.is_external() || target.is_external() {
            return false;
        }
        matches!(
            (source, target),
            (
                MediaFormat::PlainText
                    | MediaFormat::Markdown
                    | MediaFormat::Html
                    | MediaFormat::FourChannelBundle,
                MediaFormat::PlainText
                    | MediaFormat::Markdown
                    | MediaFormat::Html
                    | MediaFormat::FourChannelBundle,
            ) | (MediaFormat::FourChannelBundle, MediaFormat::Json)
                | (MediaFormat::Json, MediaFormat::Json | MediaFormat::Csv)
                | (MediaFormat::Csv, MediaFormat::Csv | MediaFormat::Json)
                | (
                    MediaFormat::RawRgba | MediaFormat::Ppm | MediaFormat::Png,
                    MediaFormat::RawRgba | MediaFormat::Ppm | MediaFormat::Png,
                )
                | (
                    MediaFormat::PngFrameSequence | MediaFormat::AviPng | MediaFormat::Png,
                    MediaFormat::PngFrameSequence | MediaFormat::AviPng | MediaFormat::Png,
                )
                | (MediaFormat::Wav, MediaFormat::Wav | MediaFormat::Json)
        )
    }

    /// Converts `request` according to its effective `(source, target)` formats, enforcing resource
    /// caps, indentation preservation, taint propagation, and device-aware external fallback policy.
    pub fn convert(
        &self,
        request: &ConversionRequest,
    ) -> Result<ConversionResult, ConversionError> {
        let input_len = request.payload.len();
        if input_len > self.limits.max_input_bytes {
            return Err(ConversionError::InputTooLarge {
                actual: input_len,
                max: self.limits.max_input_bytes,
            });
        }

        let (source, target) = request.effective_formats();

        // External / unsupported codecs: fail closed on Phone/Tablet, structured fallback on Desktop.
        if source.is_external() || target.is_external() {
            return self.handle_external_codec(request, source, target);
        }

        let mut out_meta = request.metadata.clone();
        let mut out_trust = request.trust;

        let output_bytes = match (source, target) {
            // --- Documents & Text: Markdown <-> Html <-> PlainText <-> FourChannelBundle ---
            (MediaFormat::PlainText, MediaFormat::PlainText) => {
                let text = require_utf8(&request.payload)?;
                normalize_line_endings(text).into_bytes()
            }
            (MediaFormat::Markdown, MediaFormat::Markdown) => {
                let text = require_utf8(&request.payload)?;
                if request.preserve_code_indentation {
                    normalize_line_endings(text).into_bytes()
                } else {
                    strip_fenced_code_indentation(&normalize_line_endings(text)).into_bytes()
                }
            }
            (MediaFormat::Html, MediaFormat::Html) => {
                let text = require_utf8(&request.payload)?;
                text.as_bytes().to_vec()
            }
            (MediaFormat::Markdown, MediaFormat::Html) => {
                let md = require_utf8(&request.payload)?;
                markdown_to_html(md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::Html, MediaFormat::Markdown) => {
                let html = require_utf8(&request.payload)?;
                html_to_markdown(html, &request.provenance, request.preserve_code_indentation)?
                    .into_bytes()
            }
            (MediaFormat::Markdown, MediaFormat::PlainText) => {
                let md = require_utf8(&request.payload)?;
                markdown_to_plain_text(md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::PlainText, MediaFormat::Markdown) => {
                let text = require_utf8(&request.payload)?;
                normalize_line_endings(text).into_bytes()
            }
            (MediaFormat::Html, MediaFormat::PlainText) => {
                let html = require_utf8(&request.payload)?;
                let md =
                    html_to_markdown(html, &request.provenance, request.preserve_code_indentation)?;
                markdown_to_plain_text(&md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::PlainText, MediaFormat::Html) => {
                let text = require_utf8(&request.payload)?;
                plain_text_to_html(text, request.preserve_code_indentation).into_bytes()
            }
            (
                MediaFormat::PlainText | MediaFormat::Markdown | MediaFormat::Html,
                MediaFormat::FourChannelBundle,
            ) => {
                let text = require_utf8(&request.payload)?;
                let mut bundle = match source {
                    MediaFormat::Html => {
                        HtmlNormalizer
                            .normalize_four_channel_with_provenance(
                                non_empty_provenance(&request.provenance, &request.metadata),
                                "text/html",
                                text,
                            )
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
                            .bundle
                    }
                    MediaFormat::Markdown | MediaFormat::PlainText => {
                        let input = NormalizationInput {
                            source_uri: INTERNAL_CONVERTER_URI.to_owned(),
                            mime_type: source.mime_type(),
                            content: text.to_owned(),
                        };
                        let mut b = PlainTextNormalizer
                            .normalize(&input)
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
                        if !request.provenance.is_empty() {
                            b.provenance.clone_from(&request.provenance);
                        }
                        b
                    }
                    _ => unreachable!(),
                };
                // Never upgrade trust: preserve the lowest (most-tainted) level.
                bundle.trust = bundle.trust.min(request.trust);
                serde_json::to_vec(&bundle)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }
            (
                MediaFormat::FourChannelBundle,
                MediaFormat::FourChannelBundle
                | MediaFormat::Markdown
                | MediaFormat::Html
                | MediaFormat::PlainText
                | MediaFormat::Json,
            ) => {
                let bundle: NormalizedBundle = serde_json::from_slice(&request.payload)
                    .map_err(|e| ConversionError::MalformedInput(format!("invalid bundle: {e}")))?;
                // Preserve taint monotonically across bundle unpacking.
                out_trust = request.trust.min(bundle.trust);
                match target {
                    MediaFormat::FourChannelBundle | MediaFormat::Json => {
                        let mut propagated = bundle;
                        propagated.trust = out_trust;
                        serde_json::to_vec(&propagated)
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
                    }
                    MediaFormat::Markdown => {
                        if request.preserve_code_indentation {
                            bundle.markdown.into_bytes()
                        } else {
                            strip_fenced_code_indentation(&bundle.markdown).into_bytes()
                        }
                    }
                    MediaFormat::Html => {
                        markdown_to_html(&bundle.markdown, request.preserve_code_indentation)
                            .into_bytes()
                    }
                    MediaFormat::PlainText => {
                        markdown_to_plain_text(&bundle.markdown, request.preserve_code_indentation)
                            .into_bytes()
                    }
                    _ => unreachable!(),
                }
            }

            // --- Tabular Data: Json <-> Csv ---
            (MediaFormat::Json, MediaFormat::Json) => {
                let val: serde_json::Value = serde_json::from_slice(&request.payload)
                    .map_err(|e| ConversionError::MalformedInput(format!("invalid JSON: {e}")))?;
                serde_json::to_vec(&val)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }
            (MediaFormat::Json, MediaFormat::Csv) => {
                let csv = json_to_csv(&request.payload, self.limits)?;
                csv.into_bytes()
            }
            (MediaFormat::Csv, MediaFormat::Json) => {
                let csv = require_utf8(&request.payload)?;
                csv_to_json(csv, self.limits)?
            }
            (MediaFormat::Csv, MediaFormat::Csv) => {
                let csv = require_utf8(&request.payload)?;
                let rows = parse_rfc4180_csv(csv, self.limits)?;
                format_rfc4180_csv(&rows).into_bytes()
            }

            // --- Images: RawRgba <-> Ppm <-> Png ---
            (MediaFormat::RawRgba, MediaFormat::RawRgba) => {
                let (w, h) = self.require_rgba_dimensions(&request.metadata, &request.payload)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                request.payload.clone()
            }
            (MediaFormat::RawRgba, MediaFormat::Ppm) => {
                let (w, h) = self.require_rgba_dimensions(&request.metadata, &request.payload)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba_to_ppm(w, h, &request.payload, self.limits)?
            }
            (MediaFormat::Ppm, MediaFormat::RawRgba) => {
                let (w, h, rgba) = ppm_to_rgba(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba
            }
            (MediaFormat::Ppm, MediaFormat::Ppm) => {
                let (w, h, rgba) = ppm_to_rgba(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba_to_ppm(w, h, &rgba, self.limits)?
            }
            (MediaFormat::RawRgba, MediaFormat::Png) => {
                let (w, h) = self.require_rgba_dimensions(&request.metadata, &request.payload)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                encode_rgba_png(w, h, &request.payload, self.limits)?
            }
            (MediaFormat::Ppm, MediaFormat::Png) => {
                let (w, h, rgba) = ppm_to_rgba(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                encode_rgba_png(w, h, &rgba, self.limits)?
            }
            (MediaFormat::Png, MediaFormat::RawRgba) => {
                let (w, h, rgba) = decode_png_to_rgba(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba
            }
            (MediaFormat::Png, MediaFormat::Ppm) => {
                let (w, h, rgba) = decode_png_to_rgba(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba_to_ppm(w, h, &rgba, self.limits)?
            }
            (MediaFormat::Png, MediaFormat::Png) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                request.payload.clone()
            }

            // --- Video Frame Containers: PFS1 <-> AviPng <-> Png ---
            (MediaFormat::PngFrameSequence, MediaFormat::AviPng) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_avi_png(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::AviPng, MediaFormat::PngFrameSequence) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_pfs1(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    0,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::PngFrameSequence, MediaFormat::PngFrameSequence) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_pfs1(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    parsed.deduplicated_frame_count,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::AviPng, MediaFormat::AviPng) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_avi_png(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::PngFrameSequence, MediaFormat::Png) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                let first = parsed.frames.into_iter().next().ok_or_else(|| {
                    ConversionError::MalformedInput("PFS1 container has zero frames".to_owned())
                })?;
                out_meta.width = Some(first.width);
                out_meta.height = Some(first.height);
                out_meta.frame_count = Some(1);
                first.png_bytes
            }
            (MediaFormat::AviPng, MediaFormat::Png) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                let first = parsed.frames.into_iter().next().ok_or_else(|| {
                    ConversionError::MalformedInput("AVI MPNG container has zero frames".to_owned())
                })?;
                out_meta.width = Some(first.width);
                out_meta.height = Some(first.height);
                out_meta.frame_count = Some(1);
                first.png_bytes
            }
            (MediaFormat::Png, MediaFormat::PngFrameSequence) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                let fps = request.metadata.fps.unwrap_or(1).clamp(1, 60);
                let frame = ExtractedMediaFrame {
                    timestamp_ms: 0,
                    duration_ms: 1_000 / u64::from(fps),
                    semantic_root_hash: 0,
                    pixel_hash: 0,
                    width: w,
                    height: h,
                    som_marker_count: 0,
                    png_bytes: request.payload.clone(),
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                out_meta.fps = Some(fps);
                out_meta.frame_count = Some(1);
                encode_pfs1(w, h, fps, 0, &[frame], self.limits)?
            }
            (MediaFormat::Png, MediaFormat::AviPng) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                let fps = request.metadata.fps.unwrap_or(1).clamp(1, 60);
                let frame = ExtractedMediaFrame {
                    timestamp_ms: 0,
                    duration_ms: 1_000 / u64::from(fps),
                    semantic_root_hash: 0,
                    pixel_hash: 0,
                    width: w,
                    height: h,
                    som_marker_count: 0,
                    png_bytes: request.payload.clone(),
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                out_meta.fps = Some(fps);
                out_meta.frame_count = Some(1);
                encode_avi_png(w, h, fps, &[frame], self.limits)?
            }

            // --- Audio: Wav PCM validation & metadata ---
            (MediaFormat::Wav, MediaFormat::Wav) => {
                let parsed = decode_wav_pcm(&request.payload, self.limits)?;
                out_meta.sample_rate = Some(parsed.header.sample_rate);
                out_meta.channels = Some(parsed.header.channels);
                out_meta.bits_per_sample = Some(parsed.header.bits_per_sample);
                encode_wav_pcm(
                    parsed.header.sample_rate,
                    parsed.header.channels,
                    parsed.header.bits_per_sample,
                    &parsed.pcm_data,
                    self.limits,
                )?
            }
            (MediaFormat::Wav, MediaFormat::Json) => {
                let parsed = decode_wav_pcm(&request.payload, self.limits)?;
                out_meta.sample_rate = Some(parsed.header.sample_rate);
                out_meta.channels = Some(parsed.header.channels);
                out_meta.bits_per_sample = Some(parsed.header.bits_per_sample);
                serde_json::to_vec(&parsed.header)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }

            // --- Unsupported in-process pair ---
            (src, dst) => {
                return Err(ConversionError::UnsupportedConversion {
                    source_format: src.clone(),
                    target_format: dst.clone(),
                    reason: format!(
                        "no Pure-Rust in-process converter is defined for {} -> {}",
                        src.extension(),
                        dst.extension()
                    ),
                });
            }
        };

        if output_bytes.len() > self.limits.max_output_bytes {
            return Err(ConversionError::OutputTooLarge {
                actual: output_bytes.len(),
                max: self.limits.max_output_bytes,
            });
        }

        let output_byte_count = output_bytes.len();
        Ok(ConversionResult {
            output_bytes,
            source_format: source.clone(),
            target_format: target.clone(),
            route: ConversionRoute::PureRustInProcess,
            metadata: out_meta,
            input_byte_count: input_len,
            output_byte_count,
            trust: out_trust,
            provenance: request.provenance.clone(),
        })
    }

    /// Extracts and validates all PNG frames from a `PFS1` or `RIFF/AVI MPNG` container.
    pub fn extract_frames(
        &self,
        format: &MediaFormat,
        bytes: &[u8],
    ) -> Result<Vec<ExtractedMediaFrame>, ConversionError> {
        if bytes.len() > self.limits.max_input_bytes {
            return Err(ConversionError::InputTooLarge {
                actual: bytes.len(),
                max: self.limits.max_input_bytes,
            });
        }
        match format {
            MediaFormat::PngFrameSequence => Ok(decode_pfs1(bytes, self.limits)?.frames),
            MediaFormat::AviPng => Ok(decode_avi_png(bytes, self.limits)?.frames),
            other => Err(ConversionError::UnsupportedConversion {
                source_format: other.clone(),
                target_format: MediaFormat::Png,
                reason: "frame extraction only supports PngFrameSequence (PFS1) and AviPng"
                    .to_owned(),
            }),
        }
    }

    fn require_rgba_dimensions(
        &self,
        metadata: &MediaMetadata,
        payload: &[u8],
    ) -> Result<(u32, u32), ConversionError> {
        let width = metadata
            .width
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width: 0,
                height: metadata.height.unwrap_or(0),
                reason: "RawRgba conversion requires metadata.width".to_owned(),
            })?;
        let height = metadata
            .height
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width,
                height: 0,
                reason: "RawRgba conversion requires metadata.height".to_owned(),
            })?;
        validate_dimensions(width, height, self.limits.max_dimension)?;
        let expected = checked_pixel_bytes(width, height, 4, self.limits.max_dimension)?;
        if payload.len() != expected {
            return Err(ConversionError::MalformedInput(format!(
                "RawRgba payload length {} does not match {}x{}x4 ({expected} bytes)",
                payload.len(),
                width,
                height
            )));
        }
        Ok((width, height))
    }

    fn handle_external_codec(
        &self,
        request: &ConversionRequest,
        source: &MediaFormat,
        target: &MediaFormat,
    ) -> Result<ConversionResult, ConversionError> {
        // Validate external format identifiers to ensure no shell metacharacters or path traversal.
        if let MediaFormat::ExternalMedia(ext) = source {
            sanitize_external_format_name(ext)?;
        }
        if let MediaFormat::ExternalMedia(ext) = target {
            sanitize_external_format_name(ext)?;
        }

        if request.device_class.is_mobile_or_tablet() {
            return Err(ConversionError::MobileFallbackDenied {
                source_format: source.clone(),
                target_format: target.clone(),
                device_class: request.device_class,
                reason: "external desktop converter binaries are forbidden on mobile and tablet targets; fail-closed policy applied".to_owned(),
            });
        }

        let suggested_argv = build_safe_desktop_fallback_argv(source, target)?;
        let reason = format!(
            "format conversion {} -> {} requires an external desktop converter; route via DesktopOsTerminalRunner only after explicit human-in-the-loop (HITL) approval",
            source.extension(),
            target.extension()
        );

        Ok(ConversionResult {
            output_bytes: Vec::new(),
            source_format: source.clone(),
            target_format: target.clone(),
            route: ConversionRoute::RequiresDesktopConverterFallback {
                suggested_argv,
                reason,
            },
            metadata: request.metadata.clone(),
            input_byte_count: request.payload.len(),
            output_byte_count: 0,
            trust: request.trust,
            provenance: request.provenance.clone(),
        })
    }
}

/// Encodes raw PCM audio samples into a canonical 44-byte-header RIFF/WAVE PCM container.
pub fn encode_wav_pcm(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    pcm_data: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let limits = limits.sanitized();
    validate_wav_params(sample_rate, channels, bits_per_sample)?;
    let bytes_per_sample = bits_per_sample / 8;
    let block_align = channels
        .checked_mul(bytes_per_sample)
        .ok_or_else(|| ConversionError::MalformedInput("WAV block_align overflow".to_owned()))?;
    if !pcm_data.len().is_multiple_of(usize::from(block_align)) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV PCM data length {} is not a multiple of block_align {}",
            pcm_data.len(),
            block_align
        )));
    }
    let total_len = 44usize
        .checked_add(pcm_data.len())
        .ok_or_else(|| ConversionError::MalformedInput("WAV output size overflow".to_owned()))?;
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }
    let data_len_u32 = u32::try_from(pcm_data.len())
        .map_err(|_| ConversionError::MalformedInput("WAV data chunk exceeds u32".to_owned()))?;
    let riff_len_u32 = 36u32
        .checked_add(data_len_u32)
        .ok_or_else(|| ConversionError::MalformedInput("WAV RIFF size exceeds u32".to_owned()))?;
    let byte_rate = sample_rate
        .checked_mul(u32::from(block_align))
        .ok_or_else(|| ConversionError::MalformedInput("WAV byte_rate overflow".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_len_u32.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes()); // PCM fmt chunk size
    out.extend_from_slice(&1u16.to_le_bytes()); // AudioFormat = 1 (PCM)
    out.extend_from_slice(&channels.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&bits_per_sample.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len_u32.to_le_bytes());
    out.extend_from_slice(pcm_data);
    Ok(out)
}

/// Validates and decodes a PCM RIFF/WAVE audio container.
pub fn decode_wav_pcm(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedWav, ConversionError> {
    let limits = limits.sanitized();
    if bytes.len() > limits.max_input_bytes {
        return Err(ConversionError::InputTooLarge {
            actual: bytes.len(),
            max: limits.max_input_bytes,
        });
    }
    if bytes.len() < 44 {
        return Err(ConversionError::MalformedInput(
            "WAV payload too short for RIFF/WAVE header".to_owned(),
        ));
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(ConversionError::MalformedInput(
            "missing RIFF/WAVE header magic".to_owned(),
        ));
    }
    let riff_size = read_u32_le(bytes, 4)? as usize;
    let riff_end = 8usize
        .checked_add(riff_size)
        .ok_or_else(|| ConversionError::MalformedInput("WAV RIFF size overflow".to_owned()))?;
    if riff_end > bytes.len() {
        return Err(ConversionError::MalformedInput(format!(
            "WAV RIFF declared length {riff_end} exceeds buffer length {}",
            bytes.len()
        )));
    }

    let mut offset = 12usize;
    let mut fmt_header: Option<(u16, u16, u32, u32, u16, u16)> = None;
    let mut pcm_data: Option<Vec<u8>> = None;

    while offset < riff_end {
        if offset.saturating_add(8) > riff_end {
            return Err(ConversionError::MalformedInput(
                "truncated WAV chunk header".to_owned(),
            ));
        }
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_len = read_u32_le(bytes, offset + 4)? as usize;
        let data_start = offset + 8;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| ConversionError::MalformedInput("WAV chunk size overflow".to_owned()))?;
        if data_end > riff_end {
            return Err(ConversionError::MalformedInput(
                "WAV chunk extends past RIFF boundary".to_owned(),
            ));
        }

        if chunk_id == b"fmt " {
            if chunk_len < 16 {
                return Err(ConversionError::MalformedInput(
                    "WAV fmt chunk shorter than 16 bytes".to_owned(),
                ));
            }
            let audio_format = read_u16_le(bytes, data_start)?;
            let channels = read_u16_le(bytes, data_start + 2)?;
            let sample_rate = read_u32_le(bytes, data_start + 4)?;
            let byte_rate = read_u32_le(bytes, data_start + 8)?;
            let block_align = read_u16_le(bytes, data_start + 12)?;
            let bits_per_sample = read_u16_le(bytes, data_start + 14)?;
            if audio_format != 1 {
                return Err(ConversionError::MalformedInput(format!(
                    "unsupported WAV audio_format {audio_format}; only linear PCM (1) is supported"
                )));
            }
            validate_wav_params(sample_rate, channels, bits_per_sample)?;
            let expected_block_align = channels.saturating_mul(bits_per_sample / 8);
            let expected_byte_rate = sample_rate.saturating_mul(u32::from(expected_block_align));
            if block_align != expected_block_align {
                return Err(ConversionError::MalformedInput(format!(
                    "WAV block_align {block_align} does not match expected {expected_block_align}"
                )));
            }
            if byte_rate != expected_byte_rate {
                return Err(ConversionError::MalformedInput(format!(
                    "WAV byte_rate {byte_rate} does not match expected {expected_byte_rate}"
                )));
            }
            fmt_header = Some((
                audio_format,
                channels,
                sample_rate,
                byte_rate,
                block_align,
                bits_per_sample,
            ));
        } else if chunk_id == b"data" {
            if chunk_len > limits.max_output_bytes {
                return Err(ConversionError::OutputTooLarge {
                    actual: chunk_len,
                    max: limits.max_output_bytes,
                });
            }
            pcm_data = Some(bytes[data_start..data_end].to_vec());
        }

        // RIFF chunks are padded to an even byte boundary.
        let padded_end = data_end.saturating_add(chunk_len & 1);
        offset = padded_end.min(riff_end);
    }

    let (audio_format, channels, sample_rate, byte_rate, block_align, bits_per_sample) = fmt_header
        .ok_or_else(|| ConversionError::MalformedInput("WAV missing fmt chunk".to_owned()))?;
    let pcm_data = pcm_data
        .ok_or_else(|| ConversionError::MalformedInput("WAV missing data chunk".to_owned()))?;
    if !pcm_data.len().is_multiple_of(usize::from(block_align)) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV data length {} is not aligned to block_align {block_align}",
            pcm_data.len()
        )));
    }
    let data_bytes = u32::try_from(pcm_data.len())
        .map_err(|_| ConversionError::MalformedInput("WAV data size exceeds u32".to_owned()))?;

    Ok(ParsedWav {
        header: WavHeader {
            audio_format,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
            data_bytes,
        },
        pcm_data,
    })
}

fn validate_wav_params(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
) -> Result<(), ConversionError> {
    if !(MIN_WAV_SAMPLE_RATE..=MAX_WAV_SAMPLE_RATE).contains(&sample_rate) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV sample_rate {sample_rate} outside allowed range {MIN_WAV_SAMPLE_RATE}..={MAX_WAV_SAMPLE_RATE}"
        )));
    }
    if channels == 0 || channels > MAX_WAV_CHANNELS {
        return Err(ConversionError::MalformedInput(format!(
            "WAV channels {channels} outside allowed range 1..={MAX_WAV_CHANNELS}"
        )));
    }
    if !matches!(bits_per_sample, 8 | 16 | 24 | 32) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV bits_per_sample {bits_per_sample} must be 8, 16, 24, or 32"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// External codec sanitization & safe desktop argv builder
// ---------------------------------------------------------------------------

fn sanitize_external_format_name(raw: &str) -> Result<String, ConversionError> {
    let trimmed = raw.trim().trim_start_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_EXTERNAL_FORMAT_LEN {
        return Err(ConversionError::MalformedInput(format!(
            "invalid external format identifier length: {}",
            trimmed.len()
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ConversionError::MalformedInput(
            "external format identifier contains disallowed characters".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn build_safe_desktop_fallback_argv(
    source: &MediaFormat,
    target: &MediaFormat,
) -> Result<Vec<String>, ConversionError> {
    let src_ext = sanitize_external_format_name(source.extension())?;
    let dst_ext = sanitize_external_format_name(target.extension())?;
    let input_placeholder = format!("<input.{src_ext}>");
    let output_placeholder = format!("<output.{dst_ext}>");

    let is_document = matches!(
        src_ext.as_str(),
        "pdf" | "docx" | "odt" | "rtf" | "epub" | "md" | "html" | "txt"
    ) && matches!(
        dst_ext.as_str(),
        "pdf" | "docx" | "odt" | "rtf" | "epub" | "md" | "html" | "txt"
    );

    if is_document {
        Ok(vec![
            "pandoc".to_owned(),
            "--sandbox".to_owned(),
            format!("--from={src_ext}"),
            format!("--to={dst_ext}"),
            format!("--output={output_placeholder}"),
            input_placeholder,
        ])
    } else if matches!(
        src_ext.as_str(),
        "webp" | "jpg" | "jpeg" | "gif" | "avif" | "tiff" | "png" | "ppm"
    ) && matches!(
        dst_ext.as_str(),
        "webp" | "jpg" | "jpeg" | "gif" | "avif" | "tiff" | "png" | "ppm"
    ) {
        Ok(vec![
            "magick".to_owned(),
            input_placeholder,
            output_placeholder,
        ])
    } else {
        Ok(vec![
            "ffmpeg".to_owned(),
            "-nostdin".to_owned(),
            "-hide_banner".to_owned(),
            "-y".to_owned(),
            "-i".to_owned(),
            input_placeholder,
            output_placeholder,
        ])
    }
}

// ---------------------------------------------------------------------------
// Text & Document Conversions: Markdown <-> Html <-> PlainText
// ---------------------------------------------------------------------------

fn require_utf8(bytes: &[u8]) -> Result<&str, ConversionError> {
    std::str::from_utf8(bytes).map_err(|e| ConversionError::InvalidUtf8(e.to_string()))
}

fn normalize_line_endings(input: &str) -> String {
    input.replace("\r\n", "\n").replace('\r', "\n")
}

fn non_empty_provenance(provenance: &str, metadata: &MediaMetadata) -> String {
    if !provenance.is_empty() {
        provenance.to_owned()
    } else if let Some(uri) = &metadata.source_uri {
        uri.clone()
    } else {
        INTERNAL_CONVERTER_URI.to_owned()
    }
}

fn html_to_markdown(
    html: &str,
    provenance: &str,
    preserve_code_indentation: bool,
) -> Result<String, ConversionError> {
    let prov = if provenance.is_empty() {
        INTERNAL_CONVERTER_URI.to_owned()
    } else {
        provenance.to_owned()
    };
    let four_channel = HtmlNormalizer
        .normalize_four_channel_with_provenance(prov, "text/html", html)
        .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
    let md = normalize_line_endings(&four_channel.bundle.markdown);
    if preserve_code_indentation {
        Ok(md)
    } else {
        Ok(strip_fenced_code_indentation(&md))
    }
}

fn strip_fenced_code_indentation(md: &str) -> String {
    let mut out = String::with_capacity(md.len());
    let mut in_fence: Option<(char, usize)> = None;
    for (idx, line) in md.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some((delim, len)) = in_fence {
            if is_closing_fence_line(line, delim, len) {
                in_fence = None;
                out.push_str(line);
            } else {
                out.push_str(line.trim_start());
            }
        } else if let Some((delim, len, _lang)) = parse_opening_fence_line(line) {
            in_fence = Some((delim, len));
            out.push_str(line);
        } else {
            out.push_str(line);
        }
    }
    out
}

fn parse_opening_fence_line(line: &str) -> Option<(char, usize, &str)> {
    let trimmed = line.trim_start_matches(' ');
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let rest = trimmed[count..].trim();
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((first, count, rest))
}

fn is_closing_fence_line(line: &str, delim: char, min_len: usize) -> bool {
    let trimmed = line.trim_start_matches(' ');
    let count = trimmed.chars().take_while(|&c| c == delim).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn is_safe_markdown_href(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    !(lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:"))
}

fn render_inline_markdown_to_html(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // Inline code span `...`
        if bytes[i] == b'`'
            && let Some(end_rel) = line[i + 1..].find('`')
        {
            let code = &line[i + 1..i + 1 + end_rel];
            out.push_str("<code>");
            out.push_str(&escape_html(code));
            out.push_str("</code>");
            i += end_rel + 2;
            continue;
        }
        // Bold **...**
        if line[i..].starts_with("**")
            && let Some(end_rel) = line[i + 2..].find("**")
        {
            let inner = &line[i + 2..i + 2 + end_rel];
            out.push_str("<strong>");
            out.push_str(&escape_html(inner));
            out.push_str("</strong>");
            i += end_rel + 4;
            continue;
        }
        // Link [label](url)
        if bytes[i] == b'['
            && let Some(close_bracket) = line[i + 1..].find("](")
        {
            let label = &line[i + 1..i + 1 + close_bracket];
            let url_start = i + 1 + close_bracket + 2;
            if let Some(close_paren) = line[url_start..].find(')') {
                let url = &line[url_start..url_start + close_paren];
                if is_safe_markdown_href(url) {
                    out.push_str("<a href=\"");
                    out.push_str(&escape_html(url));
                    out.push_str("\">");
                    out.push_str(&escape_html(label));
                    out.push_str("</a>");
                } else {
                    out.push_str(&escape_html(label));
                }
                i = url_start + close_paren + 1;
                continue;
            }
        }
        // Single UTF-8 char
        let ch = line[i..].chars().next().unwrap_or('\0');
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    out
}

fn markdown_to_html(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut out = String::from("<!DOCTYPE html><html><body>");
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];

        // Fenced code block.
        if let Some((delim, len, lang)) = parse_opening_fence_line(line) {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !is_closing_fence_line(lines[i], delim, len) {
                if preserve_code_indentation {
                    code_lines.push(lines[i]);
                } else {
                    code_lines.push(lines[i].trim_start());
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1; // consume closing fence
            }
            let safe_lang: String = lang
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '+')
                .collect();
            if safe_lang.is_empty() {
                out.push_str("<pre><code>");
            } else {
                out.push_str("<pre><code class=\"language-");
                out.push_str(&safe_lang);
                out.push_str("\">");
            }
            out.push_str(&escape_html(&code_lines.join("\n")));
            out.push_str("</code></pre>");
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // ATX Heading (# .. ######).
        let hash_count = trimmed.chars().take_while(|&c| c == '#').count();
        if (1..=6).contains(&hash_count) && trimmed[hash_count..].starts_with(' ') {
            let text = trimmed[hash_count + 1..].trim();
            out.push_str(&format!(
                "<h{hash_count}>{}</h{hash_count}>",
                render_inline_markdown_to_html(text)
            ));
            i += 1;
            continue;
        }

        // Horizontal rule.
        if trimmed == "---" || trimmed == "***" || trimmed == "___" {
            out.push_str("<hr>");
            i += 1;
            continue;
        }

        // Blockquote.
        if let Some(rest) = trimmed.strip_prefix("> ") {
            out.push_str("<blockquote><p>");
            out.push_str(&render_inline_markdown_to_html(rest));
            out.push_str("</p></blockquote>");
            i += 1;
            continue;
        }

        // Unordered list.
        if trimmed.starts_with("- ") || trimmed.starts_with("* ") {
            out.push_str("<ul>");
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(item) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
                    out.push_str("<li>");
                    out.push_str(&render_inline_markdown_to_html(item));
                    out.push_str("</li>");
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ul>");
            continue;
        }

        // Paragraph.
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if t.is_empty()
                || parse_opening_fence_line(lines[i]).is_some()
                || t.starts_with('#')
                || t.starts_with("- ")
                || t.starts_with("* ")
                || t.starts_with("> ")
            {
                break;
            }
            para.push(render_inline_markdown_to_html(t));
            i += 1;
        }
        out.push_str("<p>");
        out.push_str(&para.join(" "));
        out.push_str("</p>");
    }

    out.push_str("</body></html>");
    out
}

fn markdown_to_plain_text(md: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(md);
    let mut out_lines = Vec::new();
    let mut in_fence: Option<(char, usize)> = None;

    for line in normalized.split('\n') {
        if let Some((delim, len)) = in_fence {
            if is_closing_fence_line(line, delim, len) {
                in_fence = None;
            } else if preserve_code_indentation {
                out_lines.push(line.to_owned());
            } else {
                out_lines.push(line.trim_start().to_owned());
            }
            continue;
        }
        if let Some((delim, len, _lang)) = parse_opening_fence_line(line) {
            in_fence = Some((delim, len));
            continue;
        }
        let trimmed = line.trim_start();
        let stripped = if let Some(rest) = strip_atx_heading(trimmed) {
            rest
        } else if let Some(rest) = trimmed.strip_prefix("> ") {
            rest
        } else {
            line
        };
        out_lines.push(strip_inline_markdown(stripped));
    }

    out_lines.join("\n")
}

fn strip_atx_heading(trimmed: &str) -> Option<&str> {
    let count = trimmed.chars().take_while(|&c| c == '#').count();
    if (1..=6).contains(&count) && trimmed[count..].starts_with(' ') {
        Some(trimmed[count + 1..].trim())
    } else {
        None
    }
}

fn strip_inline_markdown(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`'
            && let Some(end_rel) = line[i + 1..].find('`')
        {
            out.push_str(&line[i + 1..i + 1 + end_rel]);
            i += end_rel + 2;
            continue;
        }
        if line[i..].starts_with("**")
            && let Some(end_rel) = line[i + 2..].find("**")
        {
            out.push_str(&line[i + 2..i + 2 + end_rel]);
            i += end_rel + 4;
            continue;
        }
        if bytes[i] == b'['
            && let Some(close_bracket) = line[i + 1..].find("](")
        {
            let label = &line[i + 1..i + 1 + close_bracket];
            let url_start = i + 1 + close_bracket + 2;
            if let Some(close_paren) = line[url_start..].find(')') {
                out.push_str(label);
                i = url_start + close_paren + 1;
                continue;
            }
        }
        let ch = line[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn plain_text_to_html(text: &str, preserve_code_indentation: bool) -> String {
    let normalized = normalize_line_endings(text);
    let mut out = String::from("<!DOCTYPE html><html><body>");
    for block in normalized.split("\n\n") {
        if block.is_empty() {
            continue;
        }
        let has_indentation = block
            .lines()
            .any(|l| l.starts_with("  ") || l.starts_with('\t'));
        if preserve_code_indentation && has_indentation {
            out.push_str("<pre><code>");
            out.push_str(&escape_html(block));
            out.push_str("</code></pre>");
        } else {
            out.push_str("<p>");
            out.push_str(&escape_html(block));
            out.push_str("</p>");
        }
    }
    out.push_str("</body></html>");
    out
}

// ---------------------------------------------------------------------------
// Tabular Conversions: Json <-> Csv (RFC 4180)
// ---------------------------------------------------------------------------

fn json_to_csv(payload: &[u8], limits: ConversionLimits) -> Result<String, ConversionError> {
    let value: serde_json::Value = serde_json::from_slice(payload)
        .map_err(|e| ConversionError::MalformedInput(format!("invalid JSON: {e}")))?;
    let array = value.as_array().ok_or_else(|| {
        ConversionError::MalformedInput(
            "Json -> Csv requires a top-level JSON array of objects".to_owned(),
        )
    })?;
    if array.len() > limits.max_csv_rows {
        return Err(ConversionError::MalformedInput(format!(
            "JSON row count {} exceeds CSV row limit {}",
            array.len(),
            limits.max_csv_rows
        )));
    }
    if array.is_empty() {
        return Ok(String::new());
    }

    let mut headers_set = BTreeSet::new();
    for (idx, item) in array.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            ConversionError::MalformedInput(format!(
                "JSON element at index {idx} is not an object; Json -> Csv requires tabular objects"
            ))
        })?;
        for key in obj.keys() {
            headers_set.insert(key.clone());
            if headers_set.len() > limits.max_csv_columns {
                return Err(ConversionError::MalformedInput(format!(
                    "JSON column count exceeds CSV column limit {}",
                    limits.max_csv_columns
                )));
            }
        }
    }

    let headers: Vec<String> = headers_set.into_iter().collect();
    let mut rows = Vec::with_capacity(array.len().saturating_add(1));
    rows.push(headers.clone());

    for item in array {
        let obj = item.as_object().expect("validated above");
        let mut row = Vec::with_capacity(headers.len());
        for col in &headers {
            let cell = match obj.get(col) {
                None | Some(serde_json::Value::Null) => String::new(),
                Some(serde_json::Value::String(s)) => s.clone(),
                Some(serde_json::Value::Bool(b)) => b.to_string(),
                Some(serde_json::Value::Number(n)) => n.to_string(),
                Some(nested) => serde_json::to_string(nested).unwrap_or_default(),
            };
            row.push(cell);
        }
        rows.push(row);
    }

    Ok(format_rfc4180_csv(&rows))
}

fn csv_to_json(csv: &str, limits: ConversionLimits) -> Result<Vec<u8>, ConversionError> {
    let rows = parse_rfc4180_csv(csv, limits)?;
    if rows.is_empty() {
        return Ok(b"[]".to_vec());
    }
    let headers = &rows[0];
    if headers.is_empty() {
        return Err(ConversionError::MalformedInput(
            "CSV header row is empty".to_owned(),
        ));
    }

    let mut objects = Vec::with_capacity(rows.len().saturating_sub(1));
    for (row_idx, row) in rows.iter().enumerate().skip(1) {
        if row.len() > headers.len() {
            return Err(ConversionError::MalformedInput(format!(
                "CSV row {} has {} fields, exceeding header count {}",
                row_idx + 1,
                row.len(),
                headers.len()
            )));
        }
        let mut map = serde_json::Map::with_capacity(headers.len());
        for (col_idx, key) in headers.iter().enumerate() {
            let val = row.get(col_idx).cloned().unwrap_or_default();
            map.insert(key.clone(), serde_json::Value::String(val));
        }
        objects.push(serde_json::Value::Object(map));
    }

    serde_json::to_vec(&objects).map_err(|e| ConversionError::MalformedInput(e.to_string()))
}

fn format_rfc4180_csv(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for (row_idx, row) in rows.iter().enumerate() {
        if row_idx > 0 {
            out.push_str("\r\n");
        }
        for (col_idx, field) in row.iter().enumerate() {
            if col_idx > 0 {
                out.push(',');
            }
            if field.contains([',', '"', '\r', '\n']) {
                out.push('"');
                for ch in field.chars() {
                    if ch == '"' {
                        out.push_str("\"\"");
                    } else {
                        out.push(ch);
                    }
                }
                out.push('"');
            } else {
                out.push_str(field);
            }
        }
    }
    out
}

fn parse_rfc4180_csv(
    input: &str,
    limits: ConversionLimits,
) -> Result<Vec<Vec<String>>, ConversionError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_was_quoted = false;
    let mut just_closed_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            } else {
                current_field.push(ch);
            }
            continue;
        }

        if just_closed_quote {
            match ch {
                ',' => {
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                }
                '\r' => {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                    push_csv_row(&mut rows, &mut current_row, limits)?;
                }
                '\n' => {
                    just_closed_quote = false;
                    field_was_quoted = false;
                    push_csv_field(&mut current_row, &mut current_field, limits)?;
                    push_csv_row(&mut rows, &mut current_row, limits)?;
                }
                _ => {
                    return Err(ConversionError::MalformedInput(
                        "unexpected character after closing CSV quote".to_owned(),
                    ));
                }
            }
            continue;
        }

        match ch {
            '"' => {
                if current_field.is_empty() && !field_was_quoted {
                    in_quotes = true;
                    field_was_quoted = true;
                } else {
                    return Err(ConversionError::MalformedInput(
                        "unescaped quote inside unquoted CSV field".to_owned(),
                    ));
                }
            }
            ',' => {
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
            }
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
                push_csv_row(&mut rows, &mut current_row, limits)?;
            }
            '\n' => {
                field_was_quoted = false;
                push_csv_field(&mut current_row, &mut current_field, limits)?;
                push_csv_row(&mut rows, &mut current_row, limits)?;
            }
            other => current_field.push(other),
        }
    }

    if in_quotes {
        return Err(ConversionError::MalformedInput(
            "unterminated quoted field in CSV".to_owned(),
        ));
    }

    if !current_row.is_empty() || !current_field.is_empty() || field_was_quoted {
        push_csv_field(&mut current_row, &mut current_field, limits)?;
        push_csv_row(&mut rows, &mut current_row, limits)?;
    }

    Ok(rows)
}

fn push_csv_field(
    row: &mut Vec<String>,
    field: &mut String,
    limits: ConversionLimits,
) -> Result<(), ConversionError> {
    if row.len() >= limits.max_csv_columns {
        return Err(ConversionError::MalformedInput(format!(
            "CSV column count exceeds limit {}",
            limits.max_csv_columns
        )));
    }
    row.push(std::mem::take(field));
    Ok(())
}

fn push_csv_row(
    rows: &mut Vec<Vec<String>>,
    row: &mut Vec<String>,
    limits: ConversionLimits,
) -> Result<(), ConversionError> {
    if rows.len() >= limits.max_csv_rows {
        return Err(ConversionError::MalformedInput(format!(
            "CSV row count exceeds limit {}",
            limits.max_csv_rows
        )));
    }
    rows.push(std::mem::take(row));
    Ok(())
}

// ---------------------------------------------------------------------------
// Image Conversions: RawRgba <-> Ppm (P6) <-> Png
// ---------------------------------------------------------------------------

fn validate_dimensions(width: u32, height: u32, max_dim: u32) -> Result<(), ConversionError> {
    if width == 0 || height == 0 {
        return Err(ConversionError::InvalidDimensions {
            width,
            height,
            reason: "width and height must be non-zero".to_owned(),
        });
    }
    if width > max_dim || height > max_dim {
        return Err(ConversionError::InvalidDimensions {
            width,
            height,
            reason: format!("dimension exceeds maximum allowed {max_dim}"),
        });
    }
    Ok(())
}

fn checked_pixel_bytes(
    width: u32,
    height: u32,
    channels: usize,
    max_dim: u32,
) -> Result<usize, ConversionError> {
    validate_dimensions(width, height, max_dim)?;
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(channels))
        .ok_or_else(|| ConversionError::InvalidDimensions {
            width,
            height,
            reason: "pixel buffer byte count overflow".to_owned(),
        })
}

fn rgba_to_ppm(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let rgb_len = checked_pixel_bytes(width, height, 3, limits.max_dimension)?;
    let header = format!("P6\n{width} {height}\n255\n");
    let total_len = header
        .len()
        .checked_add(rgb_len)
        .ok_or_else(|| ConversionError::MalformedInput("PPM output size overflow".to_owned()))?;
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(header.as_bytes());
    for pixel in rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&pixel[0..3]);
    }
    Ok(out)
}

fn ppm_to_rgba(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    let mut pos = 0usize;
    let magic = next_ppm_token(bytes, &mut pos)?;
    if magic != b"P6" {
        return Err(ConversionError::MalformedInput(
            "PPM header must start with binary P6 magic".to_owned(),
        ));
    }
    let w_tok = next_ppm_token(bytes, &mut pos)?;
    let h_tok = next_ppm_token(bytes, &mut pos)?;
    let maxval_tok = next_ppm_token(bytes, &mut pos)?;

    let width: u32 = std::str::from_utf8(w_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM width".to_owned()))?;
    let height: u32 = std::str::from_utf8(h_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM height".to_owned()))?;
    let maxval: u32 = std::str::from_utf8(maxval_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM maxval".to_owned()))?;

    if maxval != 255 {
        return Err(ConversionError::MalformedInput(format!(
            "unsupported PPM maxval {maxval}; only 8-bit maxval 255 is supported"
        )));
    }
    validate_dimensions(width, height, limits.max_dimension)?;

    // Exactly one single whitespace byte separates maxval from raw RGB raster bytes.
    if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
        return Err(ConversionError::MalformedInput(
            "missing whitespace delimiter after PPM maxval".to_owned(),
        ));
    }
    pos += 1;

    let expected_rgb = checked_pixel_bytes(width, height, 3, limits.max_dimension)?;
    let rgb = &bytes[pos..];
    if rgb.len() != expected_rgb {
        return Err(ConversionError::MalformedInput(format!(
            "PPM pixel data length {} does not match {}x{}x3 ({expected_rgb} bytes)",
            rgb.len(),
            width,
            height
        )));
    }

    let rgba_len = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: rgba_len,
            max: limits.max_output_bytes,
        });
    }

    let mut rgba = Vec::with_capacity(rgba_len);
    for px in rgb.as_chunks::<3>().0 {
        rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
    }
    Ok((width, height, rgba))
}

fn next_ppm_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ConversionError> {
    loop {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos < bytes.len() && bytes[*pos] == b'#' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() && bytes[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return Err(ConversionError::MalformedInput(
            "unexpected EOF while parsing PPM header".to_owned(),
        ));
    }
    Ok(&bytes[start..*pos])
}

// --- Pure-Rust PNG Encoder & Validated Decoder ---

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_rgba_png(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| ConversionError::MalformedInput("PNG row width overflow".to_owned()))?;
    let total_scanlines = (height as usize)
        .checked_mul(row_bytes.saturating_add(1))
        .ok_or_else(|| ConversionError::MalformedInput("PNG scanline size overflow".to_owned()))?;

    let blocks = (total_scanlines / MAX_DEFLATE_STORED_BLOCK) + 1;
    let estimated = total_scanlines
        .saturating_add(blocks.saturating_mul(5))
        .saturating_add(64);
    if estimated > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: estimated,
            max: limits.max_output_bytes,
        });
    }

    let mut zlib = Vec::with_capacity(total_scanlines + blocks * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);

    let mut pending = Vec::with_capacity(total_scanlines.min(MAX_DEFLATE_STORED_BLOCK));
    let mut s1 = 1u32;
    let mut s2 = 0u32;

    let mut push_zlib = |mut data: &[u8]| {
        while !data.is_empty() {
            if pending.len() == MAX_DEFLATE_STORED_BLOCK {
                let len = pending.len() as u16;
                zlib.push(0x00);
                zlib.extend_from_slice(&len.to_le_bytes());
                zlib.extend_from_slice(&(!len).to_le_bytes());
                zlib.extend_from_slice(&pending);
                pending.clear();
            }
            let take = (MAX_DEFLATE_STORED_BLOCK - pending.len()).min(data.len());
            let slice = &data[..take];
            pending.extend_from_slice(slice);
            for &b in slice {
                s1 = (s1 + u32::from(b)) % ADLER32_MOD;
                s2 = (s2 + s1) % ADLER32_MOD;
            }
            data = &data[take..];
        }
    };

    for y in 0..(height as usize) {
        push_zlib(&[0u8]);
        let start = y * row_bytes;
        push_zlib(&rgba[start..start + row_bytes]);
    }
    let len = pending.len() as u16;
    zlib.push(0x01);
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&pending);
    let adler = (s2 << 16) | s1;
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(&PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth 8
    ihdr[9] = 6; // color type 6 (RGBA)
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn validate_png_header(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32), ConversionError> {
    if bytes.len() < 33 || !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(ConversionError::MalformedInput(
            "invalid PNG signature or truncated file".to_owned(),
        ));
    }
    let ihdr_len = read_u32_be(bytes, 8)?;
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(ConversionError::MalformedInput(
            "PNG missing valid 13-byte IHDR chunk".to_owned(),
        ));
    }
    let ihdr_data = &bytes[16..29];
    let expected_crc = read_u32_be(bytes, 29)?;
    if png_crc32(b"IHDR", ihdr_data) != expected_crc {
        return Err(ConversionError::MalformedInput(
            "PNG IHDR CRC-32 mismatch".to_owned(),
        ));
    }
    let width = read_u32_be(ihdr_data, 0)?;
    let height = read_u32_be(ihdr_data, 4)?;
    validate_dimensions(width, height, limits.max_dimension)?;
    Ok((width, height))
}

fn decode_png_to_rgba(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    let (width, height) = validate_png_header(bytes, limits)?;
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];
    let interlace = bytes[28];

    if bit_depth != 8
        || !matches!(color_type, 2 | 6)
        || compression != 0
        || filter != 0
        || interlace != 0
    {
        return Err(ConversionError::MalformedInput(
            "PNG decoder supports 8-bit non-interlaced RGB/RGBA images only".to_owned(),
        ));
    }
    let bpp = if color_type == 6 { 4usize } else { 3usize };
    let row_bytes = (width as usize)
        .checked_mul(bpp)
        .ok_or_else(|| ConversionError::MalformedInput("PNG row bytes overflow".to_owned()))?;
    let expected_scanlines = (height as usize)
        .checked_mul(row_bytes.saturating_add(1))
        .ok_or_else(|| ConversionError::MalformedInput("PNG scanlines overflow".to_owned()))?;
    let rgba_len = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba_len > limits.max_output_bytes || expected_scanlines > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: rgba_len.max(expected_scanlines),
            max: limits.max_output_bytes,
        });
    }

    let mut pos = 8usize;
    let mut idat = Vec::new();
    let mut saw_iend = false;

    while pos < bytes.len() {
        if pos.saturating_add(12) > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PNG chunk".to_owned(),
            ));
        }
        let len = read_u32_be(bytes, pos)? as usize;
        let chunk_type: [u8; 4] = bytes[pos + 4..pos + 8].try_into().expect("4-byte slice");
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len).ok_or_else(|| {
            ConversionError::MalformedInput("PNG chunk length overflow".to_owned())
        })?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| ConversionError::MalformedInput("PNG chunk CRC overflow".to_owned()))?;
        if crc_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "PNG chunk extends past EOF".to_owned(),
            ));
        }
        let data = &bytes[data_start..data_end];
        let crc = read_u32_be(bytes, data_end)?;
        if png_crc32(&chunk_type, data) != crc {
            return Err(ConversionError::MalformedInput(
                "PNG chunk CRC-32 mismatch".to_owned(),
            ));
        }
        if &chunk_type == b"IDAT" {
            if idat.len().saturating_add(data.len()) > limits.max_input_bytes {
                return Err(ConversionError::InputTooLarge {
                    actual: idat.len().saturating_add(data.len()),
                    max: limits.max_input_bytes,
                });
            }
            idat.extend_from_slice(data);
        } else if &chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
        pos = crc_end;
    }

    if !saw_iend || idat.is_empty() {
        return Err(ConversionError::MalformedInput(
            "PNG missing IDAT or IEND chunk".to_owned(),
        ));
    }

    let raw_scanlines = decode_zlib_stored(&idat, expected_scanlines)?;
    if raw_scanlines.len() != expected_scanlines {
        return Err(ConversionError::MalformedInput(format!(
            "PNG decompressed scanline size {} does not match expected {expected_scanlines}",
            raw_scanlines.len()
        )));
    }

    let mut rgba = Vec::with_capacity(rgba_len);
    let mut prev_row = vec![0u8; row_bytes];
    let mut curr_row = vec![0u8; row_bytes];

    for y in 0..(height as usize) {
        let base = y * (row_bytes + 1);
        let filter_type = raw_scanlines[base];
        let src = &raw_scanlines[base + 1..base + 1 + row_bytes];
        for i in 0..row_bytes {
            let a = if i >= bpp { curr_row[i - bpp] } else { 0 };
            let b = prev_row[i];
            let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
            curr_row[i] = match filter_type {
                0 => src[i],
                1 => src[i].wrapping_add(a),
                2 => src[i].wrapping_add(b),
                3 => src[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(a, b, c)),
                other => {
                    return Err(ConversionError::MalformedInput(format!(
                        "unsupported PNG scanline filter {other}"
                    )));
                }
            };
        }
        if bpp == 4 {
            rgba.extend_from_slice(&curr_row);
        } else {
            for px in curr_row.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        prev_row.copy_from_slice(&curr_row);
    }

    Ok((width, height, rgba))
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn decode_zlib_stored(zlib: &[u8], max_out: usize) -> Result<Vec<u8>, ConversionError> {
    if zlib.len() < 6 {
        return Err(ConversionError::MalformedInput(
            "zlib stream too short".to_owned(),
        ));
    }
    let cmf = zlib[0];
    let flg = zlib[1];
    if (cmf & 0x0F) != 8 || !((u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31)) {
        return Err(ConversionError::MalformedInput(
            "invalid zlib header".to_owned(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(ConversionError::MalformedInput(
            "zlib preset dictionary is not supported".to_owned(),
        ));
    }

    let mut pos = 2usize;
    let mut out = Vec::new();
    let mut s1 = 1u32;
    let mut s2 = 0u32;

    loop {
        if pos >= zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "truncated deflate stream".to_owned(),
            ));
        }
        let header = zlib[pos];
        pos += 1;
        let bfinal = (header & 0x01) != 0;
        let btype = (header >> 1) & 0x03;
        if btype != 0 {
            return Err(ConversionError::MalformedInput(
                "Pure-Rust PNG decoder supports uncompressed stored-block zlib streams only"
                    .to_owned(),
            ));
        }
        if pos.saturating_add(4) > zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "truncated deflate stored block header".to_owned(),
            ));
        }
        let len = read_u16_le(zlib, pos)?;
        let nlen = read_u16_le(zlib, pos + 2)?;
        if len != !nlen {
            return Err(ConversionError::MalformedInput(
                "deflate stored block LEN/NLEN mismatch".to_owned(),
            ));
        }
        pos += 4;
        let len_usize = usize::from(len);
        if pos.saturating_add(len_usize) > zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "deflate stored block extends past stream".to_owned(),
            ));
        }
        if out.len().saturating_add(len_usize) > max_out {
            return Err(ConversionError::OutputTooLarge {
                actual: out.len().saturating_add(len_usize),
                max: max_out,
            });
        }
        let block = &zlib[pos..pos + len_usize];
        out.extend_from_slice(block);
        for &b in block {
            s1 = (s1 + u32::from(b)) % ADLER32_MOD;
            s2 = (s2 + s1) % ADLER32_MOD;
        }
        pos += len_usize;
        if bfinal {
            break;
        }
    }

    if pos.saturating_add(4) > zlib.len() {
        return Err(ConversionError::MalformedInput(
            "missing zlib Adler-32 checksum".to_owned(),
        ));
    }
    let expected_adler = read_u32_be(zlib, pos)?;
    let actual_adler = (s2 << 16) | s1;
    if actual_adler != expected_adler {
        return Err(ConversionError::MalformedInput(
            "zlib Adler-32 checksum mismatch".to_owned(),
        ));
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Video Frame Sequence Conversions: PFS1 <-> RIFF/AVI MPNG
// ---------------------------------------------------------------------------

struct ParsedFrameContainer {
    width: u32,
    height: u32,
    fps: u8,
    deduplicated_frame_count: u32,
    frames: Vec<ExtractedMediaFrame>,
}

fn decode_pfs1(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    if bytes.len() < PFS_HEADER_BYTES || &bytes[0..4] != PFS_MAGIC {
        return Err(ConversionError::MalformedInput(
            "invalid PFS1 magic or truncated header".to_owned(),
        ));
    }
    let version = read_u16_le(bytes, 4)?;
    if version != 1 {
        return Err(ConversionError::MalformedInput(format!(
            "unsupported PFS1 format version {version}"
        )));
    }
    let fps_u16 = read_u16_le(bytes, 6)?;
    let fps = u8::try_from(fps_u16.clamp(1, 60)).unwrap_or(1);
    let width = read_u32_le(bytes, 8)?;
    let height = read_u32_le(bytes, 12)?;
    validate_dimensions(width, height, limits.max_dimension)?;
    let frame_count = read_u32_le(bytes, 16)? as usize;
    let deduplicated_frame_count = read_u32_le(bytes, 20)?;

    if frame_count > limits.max_frames {
        return Err(ConversionError::FrameLimitExceeded {
            actual: frame_count,
            max: limits.max_frames,
        });
    }

    let mut pos = PFS_HEADER_BYTES;
    let mut frames = Vec::with_capacity(frame_count.min(64));

    for _ in 0..frame_count {
        let header_end = pos.checked_add(PFS_PER_FRAME_HEADER_BYTES).ok_or_else(|| {
            ConversionError::MalformedInput("PFS1 frame header overflow".to_owned())
        })?;
        if header_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PFS1 frame header".to_owned(),
            ));
        }
        let timestamp_ms = read_u64_le(bytes, pos)?;
        let duration_ms = read_u64_le(bytes, pos + 8)?;
        let semantic_root_hash = read_u64_le(bytes, pos + 16)?;
        let pixel_hash = read_u64_le(bytes, pos + 24)?;
        let f_width = read_u32_le(bytes, pos + 32)?;
        let f_height = read_u32_le(bytes, pos + 36)?;
        validate_dimensions(f_width, f_height, limits.max_dimension)?;
        let som_marker_count = read_u32_le(bytes, pos + 40)?;
        let payload_len = read_u32_le(bytes, pos + 44)? as usize;

        let payload_end = header_end.checked_add(payload_len).ok_or_else(|| {
            ConversionError::MalformedInput("PFS1 payload length overflow".to_owned())
        })?;
        if payload_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PFS1 frame payload".to_owned(),
            ));
        }
        let png_slice = &bytes[header_end..payload_end];
        if !png_slice.starts_with(&PNG_SIGNATURE) {
            return Err(ConversionError::MalformedInput(
                "PFS1 frame payload does not start with PNG signature".to_owned(),
            ));
        }
        frames.push(ExtractedMediaFrame {
            timestamp_ms,
            duration_ms,
            semantic_root_hash,
            pixel_hash,
            width: f_width,
            height: f_height,
            som_marker_count,
            png_bytes: png_slice.to_vec(),
        });
        pos = payload_end;
    }

    Ok(ParsedFrameContainer {
        width,
        height,
        fps,
        deduplicated_frame_count,
        frames,
    })
}

fn encode_pfs1(
    width: u32,
    height: u32,
    fps: u8,
    deduplicated_frame_count: u32,
    frames: &[ExtractedMediaFrame],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    validate_dimensions(width, height, limits.max_dimension)?;
    if frames.len() > limits.max_frames {
        return Err(ConversionError::FrameLimitExceeded {
            actual: frames.len(),
            max: limits.max_frames,
        });
    }
    let total_size = frames.iter().try_fold(PFS_HEADER_BYTES, |acc, f| {
        acc.checked_add(PFS_PER_FRAME_HEADER_BYTES)
            .and_then(|v| v.checked_add(f.png_bytes.len()))
            .ok_or_else(|| ConversionError::MalformedInput("PFS1 output size overflow".to_owned()))
    })?;
    if total_size > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_size,
            max: limits.max_output_bytes,
        });
    }

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(PFS_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u16::from(fps.clamp(1, 60)).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(frames.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(&deduplicated_frame_count.to_le_bytes());

    for frame in frames {
        out.extend_from_slice(&frame.timestamp_ms.to_le_bytes());
        out.extend_from_slice(&frame.duration_ms.to_le_bytes());
        out.extend_from_slice(&frame.semantic_root_hash.to_le_bytes());
        out.extend_from_slice(&frame.pixel_hash.to_le_bytes());
        out.extend_from_slice(&frame.width.to_le_bytes());
        out.extend_from_slice(&frame.height.to_le_bytes());
        out.extend_from_slice(&frame.som_marker_count.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(frame.png_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&frame.png_bytes);
    }
    Ok(out)
}

fn decode_avi_png(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"AVI " {
        return Err(ConversionError::MalformedInput(
            "invalid RIFF/AVI header magic".to_owned(),
        ));
    }
    let riff_size = read_u32_le(bytes, 4)? as usize;
    let riff_end = 8usize
        .checked_add(riff_size)
        .ok_or_else(|| ConversionError::MalformedInput("AVI RIFF size overflow".to_owned()))?;
    if riff_end > bytes.len() {
        return Err(ConversionError::MalformedInput(
            "AVI RIFF size exceeds payload length".to_owned(),
        ));
    }

    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut fps: u8 = 1;
    let mut saw_mpng = false;
    let mut frames: Vec<ExtractedMediaFrame> = Vec::new();

    let mut pos = 12usize;
    while pos < riff_end {
        if pos.saturating_add(8) > riff_end {
            return Err(ConversionError::MalformedInput(
                "truncated AVI top-level chunk".to_owned(),
            ));
        }
        let fourcc = &bytes[pos..pos + 4];
        let chunk_len = read_u32_le(bytes, pos + 4)? as usize;
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI chunk size overflow".to_owned()))?;
        if data_end > riff_end {
            return Err(ConversionError::MalformedInput(
                "AVI chunk extends past RIFF boundary".to_owned(),
            ));
        }

        if fourcc == b"LIST" && chunk_len >= 4 {
            let list_type = &bytes[data_start..data_start + 4];
            if list_type == b"hdrl" {
                parse_avi_hdrl(
                    &bytes[data_start + 4..data_end],
                    &mut width,
                    &mut height,
                    &mut fps,
                    &mut saw_mpng,
                )?;
            } else if list_type == b"movi" {
                let w = width.unwrap_or(1);
                let h = height.unwrap_or(1);
                parse_avi_movi(
                    &bytes[data_start + 4..data_end],
                    w,
                    h,
                    fps,
                    limits,
                    &mut frames,
                )?;
            }
        }

        pos = data_end.saturating_add(chunk_len & 1).min(riff_end);
    }

    if !saw_mpng {
        return Err(ConversionError::MalformedInput(
            "AVI container does not declare an MPNG video stream".to_owned(),
        ));
    }
    let width = width.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    let height = height.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    validate_dimensions(width, height, limits.max_dimension)?;

    for frame in &mut frames {
        frame.width = width;
        frame.height = height;
    }

    Ok(ParsedFrameContainer {
        width,
        height,
        fps,
        deduplicated_frame_count: 0,
        frames,
    })
}

fn parse_avi_hdrl(
    hdrl: &[u8],
    width: &mut Option<u32>,
    height: &mut Option<u32>,
    fps: &mut u8,
    saw_mpng: &mut bool,
) -> Result<(), ConversionError> {
    let mut pos = 0usize;
    while pos < hdrl.len() {
        if pos.saturating_add(8) > hdrl.len() {
            return Err(ConversionError::MalformedInput(
                "truncated AVI hdrl subchunk".to_owned(),
            ));
        }
        let id = &hdrl[pos..pos + 4];
        let len = read_u32_le(hdrl, pos + 4)? as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI hdrl chunk overflow".to_owned()))?;
        if end > hdrl.len() {
            return Err(ConversionError::MalformedInput(
                "AVI hdrl chunk extends past boundary".to_owned(),
            ));
        }
        if id == b"avih" && len >= 40 {
            let usec_per_frame = read_u32_le(hdrl, start)?;
            if let Some(raw_fps) = 1_000_000u32.checked_div(usec_per_frame) {
                let computed = raw_fps.clamp(1, 60);
                *fps = u8::try_from(computed).unwrap_or(1);
            }
            *width = Some(read_u32_le(hdrl, start + 32)?);
            *height = Some(read_u32_le(hdrl, start + 36)?);
        } else if id == b"LIST" && len >= 4 && &hdrl[start..start + 4] == b"strl" {
            let mut spos = start + 4;
            while spos < end {
                if spos.saturating_add(8) > end {
                    return Err(ConversionError::MalformedInput(
                        "truncated AVI strl subchunk".to_owned(),
                    ));
                }
                let sid = &hdrl[spos..spos + 4];
                let slen = read_u32_le(hdrl, spos + 4)? as usize;
                let sstart = spos + 8;
                let send = sstart.checked_add(slen).ok_or_else(|| {
                    ConversionError::MalformedInput("AVI strl chunk overflow".to_owned())
                })?;
                if send > end {
                    return Err(ConversionError::MalformedInput(
                        "AVI strl chunk extends past boundary".to_owned(),
                    ));
                }
                if sid == b"strh" && slen >= 28 && &hdrl[sstart..sstart + 8] == b"vidsMPNG" {
                    *saw_mpng = true;
                    let scale = read_u32_le(hdrl, sstart + 20)?;
                    let rate = read_u32_le(hdrl, sstart + 24)?;
                    if scale > 0 && rate > 0 {
                        *fps = u8::try_from((rate / scale).clamp(1, 60)).unwrap_or(1);
                    }
                } else if sid == b"strf" && slen >= 20 && &hdrl[sstart + 16..sstart + 20] == b"MPNG"
                {
                    *saw_mpng = true;
                }
                spos = send.saturating_add(slen & 1).min(end);
            }
        }
        pos = end.saturating_add(len & 1).min(hdrl.len());
    }
    Ok(())
}

fn parse_avi_movi(
    movi: &[u8],
    width: u32,
    height: u32,
    fps: u8,
    limits: ConversionLimits,
    frames: &mut Vec<ExtractedMediaFrame>,
) -> Result<(), ConversionError> {
    let mut pos = 0usize;
    let duration_ms = 1_000u64 / u64::from(fps.max(1));

    while pos < movi.len() {
        if pos.saturating_add(8) > movi.len() {
            return Err(ConversionError::MalformedInput(
                "truncated AVI movi chunk".to_owned(),
            ));
        }
        let id = &movi[pos..pos + 4];
        let len = read_u32_le(movi, pos + 4)? as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI movi chunk overflow".to_owned()))?;
        if end > movi.len() {
            return Err(ConversionError::MalformedInput(
                "AVI movi chunk extends past boundary".to_owned(),
            ));
        }
        if id == b"00dc" {
            if frames.len() >= limits.max_frames {
                return Err(ConversionError::FrameLimitExceeded {
                    actual: frames.len().saturating_add(1),
                    max: limits.max_frames,
                });
            }
            let png_slice = &movi[start..end];
            if !png_slice.starts_with(&PNG_SIGNATURE) {
                return Err(ConversionError::MalformedInput(
                    "AVI 00dc frame does not start with PNG signature".to_owned(),
                ));
            }
            let idx = frames.len() as u64;
            frames.push(ExtractedMediaFrame {
                timestamp_ms: idx.saturating_mul(duration_ms),
                duration_ms,
                semantic_root_hash: 0,
                pixel_hash: 0,
                width,
                height,
                som_marker_count: 0,
                png_bytes: png_slice.to_vec(),
            });
        }
        pos = end.saturating_add(len & 1).min(movi.len());
    }
    Ok(())
}

fn encode_avi_png(
    width: u32,
    height: u32,
    fps: u8,
    frames: &[ExtractedMediaFrame],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    validate_dimensions(width, height, limits.max_dimension)?;
    if frames.len() > limits.max_frames {
        return Err(ConversionError::FrameLimitExceeded {
            actual: frames.len(),
            max: limits.max_frames,
        });
    }
    let fps_u32 = u32::from(fps.clamp(1, 60));
    let total_frames = u32::try_from(frames.len()).unwrap_or(u32::MAX);
    let max_frame_size = frames
        .iter()
        .map(|f| u32::try_from(f.png_bytes.len()).unwrap_or(u32::MAX))
        .max()
        .unwrap_or(0);
    let micro_sec_per_frame = 1_000_000u32 / fps_u32;
    let max_bytes_per_sec = max_frame_size.saturating_mul(fps_u32);
    let bi_size_image = width.saturating_mul(height).saturating_mul(4);

    let mut movi_data_len = 4usize;
    for frame in frames {
        let padded = frame
            .png_bytes
            .len()
            .saturating_add(frame.png_bytes.len() & 1);
        movi_data_len = movi_data_len.saturating_add(8).saturating_add(padded);
    }
    let idx1_data_len = frames.len().saturating_mul(16);

    const STRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + 40);
    const HDRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + STRL_DATA_LEN);

    let riff_data_len = 4usize
        .saturating_add(8 + HDRL_DATA_LEN as usize)
        .saturating_add(8 + movi_data_len)
        .saturating_add(8 + idx1_data_len);
    let total_len = 8usize.saturating_add(riff_data_len);
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(
        &u32::try_from(riff_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"AVI ");

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&HDRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"hdrl");

    out.extend_from_slice(b"avih");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(&micro_sec_per_frame.to_le_bytes());
    out.extend_from_slice(&max_bytes_per_sec.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&AVIF_HASINDEX.to_le_bytes());
    out.extend_from_slice(&total_frames.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&max_frame_size.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&STRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"strl");

    out.extend_from_slice(b"strh");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(b"vids");
    out.extend_from_slice(b"MPNG");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&fps_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&total_frames.to_le_bytes());
    out.extend_from_slice(&max_frame_size.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let rc_right = i16::try_from(width.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    let rc_bottom = i16::try_from(height.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    out.extend_from_slice(&0i16.to_le_bytes());
    out.extend_from_slice(&0i16.to_le_bytes());
    out.extend_from_slice(&rc_right.to_le_bytes());
    out.extend_from_slice(&rc_bottom.to_le_bytes());

    out.extend_from_slice(b"strf");
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    let bi_width = i32::try_from(width.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    let bi_height = i32::try_from(height.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    out.extend_from_slice(&bi_width.to_le_bytes());
    out.extend_from_slice(&bi_height.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(b"MPNG");
    out.extend_from_slice(&bi_size_image.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(
        &u32::try_from(movi_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"movi");

    let mut index_entries = Vec::with_capacity(frames.len());
    let mut movi_rel_offset = 4u32;
    for frame in frames {
        let len_u32 = u32::try_from(frame.png_bytes.len()).unwrap_or(u32::MAX);
        index_entries.push((movi_rel_offset, len_u32));
        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&frame.png_bytes);
        let pad = (frame.png_bytes.len() & 1) as u32;
        if pad == 1 {
            out.push(0x00);
        }
        movi_rel_offset = movi_rel_offset
            .saturating_add(8)
            .saturating_add(len_u32)
            .saturating_add(pad);
    }

    out.extend_from_slice(b"idx1");
    out.extend_from_slice(
        &u32::try_from(idx1_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for (offset, length) in index_entries {
        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&AVIIF_KEYFRAME.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Safe little/big-endian primitive readers
// ---------------------------------------------------------------------------

fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, ConversionError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u16".to_owned()))?;
    Ok(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, ConversionError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_le_bytes(slice))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, ConversionError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_be_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, ConversionError> {
    let slice: [u8; 8] = bytes
        .get(offset..offset + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u64".to_owned()))?;
    Ok(u64::from_le_bytes(slice))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rgba_2x2() -> Vec<u8> {
        vec![
            255, 0, 0, 255, // red
            0, 255, 0, 255, // green
            0, 0, 255, 255, // blue
            128, 64, 32, 255, // brown
        ]
    }

    #[test]
    fn format_detection_prefers_magic_bytes_over_spoofed_extension() {
        let converter = BidirectionalFormatConverter::new();
        let mut req =
            ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, sample_rgba_2x2());
        req.metadata.width = Some(2);
        req.metadata.height = Some(2);
        let png = converter.convert(&req).expect("PNG encode").output_bytes;

        assert_eq!(
            MediaFormat::detect(&png, Some("fake.txt")),
            Some(MediaFormat::Png)
        );
        assert_eq!(
            MediaFormat::detect(b"P6\n1 1\n255\n\x00\x00\x00", Some("fake.json")),
            Some(MediaFormat::Ppm)
        );
        assert_eq!(
            MediaFormat::detect(b"PFS1\x01\x00\x01\x00", None),
            Some(MediaFormat::PngFrameSequence)
        );
        assert_eq!(
            MediaFormat::detect(b"RIFF\x24\x00\x00\x00WAVEfmt ", None),
            Some(MediaFormat::Wav)
        );
        assert_eq!(
            MediaFormat::detect(b"RIFF\x24\x00\x00\x00AVI LIST", None),
            Some(MediaFormat::AviPng)
        );
        assert_eq!(
            MediaFormat::detect(b"\x00\x00\x00\x18ftypisom", None),
            Some(MediaFormat::ExternalMedia("mp4".to_owned()))
        );
        assert_eq!(
            MediaFormat::detect(b"%PDF-1.7\n", None),
            Some(MediaFormat::ExternalMedia("pdf".to_owned()))
        );
        assert_eq!(
            MediaFormat::detect(b"plain text", Some("notes.md")),
            Some(MediaFormat::Markdown)
        );
        assert_eq!(
            MediaFormat::detect(b"PK\x03\x04dummy", Some("report.docx")),
            Some(MediaFormat::ExternalMedia("docx".to_owned()))
        );
    }

    #[test]
    fn markdown_html_plaintext_round_trip_preserves_code_indentation() {
        let converter = BidirectionalFormatConverter::new();
        let md =
            "# Indentation Test\n\n```python\ndef outer():\n    if True:\n        return 42\n```\n";

        // Markdown -> Html
        let to_html = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            md.as_bytes().to_vec(),
        );
        let html_res = converter.convert(&to_html).expect("Markdown -> Html");
        assert_eq!(html_res.route, ConversionRoute::PureRustInProcess);
        let html = String::from_utf8(html_res.output_bytes.clone()).expect("valid utf8");
        assert!(html.contains("<pre><code class=\"language-python\">"));
        assert!(html.contains("    if True:\n        return 42"));

        // Html -> Markdown (preserving 100% indentation)
        let back_to_md = ConversionRequest::new(
            MediaFormat::Html,
            MediaFormat::Markdown,
            html_res.output_bytes.clone(),
        );
        let md_res = converter.convert(&back_to_md).expect("Html -> Markdown");
        let round_tripped_md = String::from_utf8(md_res.output_bytes.clone()).expect("valid utf8");
        assert!(round_tripped_md.contains("def outer():\n    if True:\n        return 42"));

        // Html -> PlainText (preserving 100% indentation)
        let to_plain = ConversionRequest::new(
            MediaFormat::Html,
            MediaFormat::PlainText,
            html_res.output_bytes.clone(),
        );
        let plain_res = converter.convert(&to_plain).expect("Html -> PlainText");
        let plain = String::from_utf8(plain_res.output_bytes).expect("valid utf8");
        assert!(plain.contains("    if True:\n        return 42"));

        // When preserve_code_indentation is false, leading indentation inside code blocks is stripped.
        let mut strip_req = ConversionRequest::new(
            MediaFormat::Html,
            MediaFormat::Markdown,
            html_res.output_bytes,
        );
        strip_req.preserve_code_indentation = false;
        let stripped = String::from_utf8(
            converter
                .convert(&strip_req)
                .expect("Html -> Markdown without indent")
                .output_bytes,
        )
        .expect("valid utf8");
        assert!(stripped.contains("def outer():\nif True:\nreturn 42"));
    }

    #[test]
    fn conversion_direction_reverse_swaps_source_and_target() {
        let converter = BidirectionalFormatConverter::new();
        let mut req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            b"<html><body><h1>Reverse</h1><pre><code>  indented()</code></pre></body></html>"
                .to_vec(),
        );
        req.direction = ConversionDirection::Reverse;

        let res = converter.convert(&req).expect("Reverse Html -> Markdown");
        assert_eq!(res.source_format, MediaFormat::Html);
        assert_eq!(res.target_format, MediaFormat::Markdown);
        let md = String::from_utf8(res.output_bytes).expect("utf8");
        assert!(md.contains("# Reverse"));
        assert!(md.contains("  indented()"));
    }

    #[test]
    fn json_csv_round_trip_handles_rfc4180_quoting_and_newlines() {
        let converter = BidirectionalFormatConverter::new();
        let json = serde_json::json!([
            {
                "name": "Alice, \"The Coder\"",
                "note": "line1\nline2",
                "score": "100"
            },
            {
                "name": "Bob",
                "note": "plain",
                "score": "95"
            }
        ]);
        let req = ConversionRequest::new(
            MediaFormat::Json,
            MediaFormat::Csv,
            serde_json::to_vec(&json).expect("serialize"),
        );
        let csv_res = converter.convert(&req).expect("Json -> Csv");
        let csv_str = String::from_utf8(csv_res.output_bytes.clone()).expect("utf8");
        assert!(csv_str.contains("\"Alice, \"\"The Coder\"\"\""));
        assert!(csv_str.contains("\"line1\nline2\""));

        // Csv -> Json round-trip
        let back_req =
            ConversionRequest::new(MediaFormat::Csv, MediaFormat::Json, csv_res.output_bytes);
        let json_res = converter.convert(&back_req).expect("Csv -> Json");
        let parsed: serde_json::Value =
            serde_json::from_slice(&json_res.output_bytes).expect("valid json");
        assert_eq!(parsed, json);
    }

    #[test]
    fn malformed_csv_is_rejected() {
        let converter = BidirectionalFormatConverter::new();
        let req = ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a,b\n\"unclosed,1".to_vec(),
        );
        assert!(matches!(
            converter.convert(&req),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    #[test]
    fn raw_rgba_ppm_png_bidirectional_round_trip() {
        let converter = BidirectionalFormatConverter::new();
        let rgba = sample_rgba_2x2();

        // RawRgba -> Ppm
        let mut to_ppm =
            ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Ppm, rgba.clone());
        to_ppm.metadata.width = Some(2);
        to_ppm.metadata.height = Some(2);
        let ppm_res = converter.convert(&to_ppm).expect("RawRgba -> Ppm");
        assert!(ppm_res.output_bytes.starts_with(b"P6\n2 2\n255\n"));

        // Ppm -> RawRgba
        let back_rgba = ConversionRequest::new(
            MediaFormat::Ppm,
            MediaFormat::RawRgba,
            ppm_res.output_bytes.clone(),
        );
        let rgba_res = converter.convert(&back_rgba).expect("Ppm -> RawRgba");
        assert_eq!(rgba_res.metadata.width, Some(2));
        assert_eq!(rgba_res.metadata.height, Some(2));
        assert_eq!(rgba_res.output_bytes, rgba);

        // Ppm -> Png -> RawRgba
        let to_png =
            ConversionRequest::new(MediaFormat::Ppm, MediaFormat::Png, ppm_res.output_bytes);
        let png_res = converter.convert(&to_png).expect("Ppm -> Png");
        assert!(png_res.output_bytes.starts_with(&PNG_SIGNATURE));

        let png_to_rgba =
            ConversionRequest::new(MediaFormat::Png, MediaFormat::RawRgba, png_res.output_bytes);
        let decoded = converter.convert(&png_to_rgba).expect("Png -> RawRgba");
        assert_eq!(decoded.output_bytes, rgba);
    }

    #[test]
    fn pfs1_and_avi_png_round_trip_and_frame_extraction() {
        let converter = BidirectionalFormatConverter::new();
        let mut png_req =
            ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, sample_rgba_2x2());
        png_req.metadata.width = Some(2);
        png_req.metadata.height = Some(2);
        let png_bytes = converter
            .convert(&png_req)
            .expect("PNG encode")
            .output_bytes;

        // Png -> PFS1
        let mut to_pfs = ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::PngFrameSequence,
            png_bytes.clone(),
        );
        to_pfs.metadata.fps = Some(10);
        let pfs_res = converter.convert(&to_pfs).expect("Png -> PFS1");
        assert!(pfs_res.output_bytes.starts_with(PFS_MAGIC));
        assert_eq!(pfs_res.metadata.frame_count, Some(1));

        // PFS1 -> AviPng
        let to_avi = ConversionRequest::new(
            MediaFormat::PngFrameSequence,
            MediaFormat::AviPng,
            pfs_res.output_bytes,
        );
        let avi_res = converter.convert(&to_avi).expect("PFS1 -> AviPng");
        assert_eq!(&avi_res.output_bytes[0..4], b"RIFF");
        assert_eq!(&avi_res.output_bytes[8..12], b"AVI ");

        // AviPng -> PFS1
        let back_pfs = ConversionRequest::new(
            MediaFormat::AviPng,
            MediaFormat::PngFrameSequence,
            avi_res.output_bytes.clone(),
        );
        let pfs_round = converter.convert(&back_pfs).expect("AviPng -> PFS1");
        let extracted = converter
            .extract_frames(&MediaFormat::PngFrameSequence, &pfs_round.output_bytes)
            .expect("extract frames");
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].png_bytes, png_bytes);
        assert_eq!(extracted[0].width, 2);
        assert_eq!(extracted[0].height, 2);

        // AviPng -> single Png frame
        let to_png =
            ConversionRequest::new(MediaFormat::AviPng, MediaFormat::Png, avi_res.output_bytes);
        let single_png = converter.convert(&to_png).expect("AviPng -> Png");
        assert_eq!(single_png.output_bytes, png_bytes);
    }

    #[test]
    fn wav_pcm_encode_decode_validation_and_malformed_rejection() {
        let converter = BidirectionalFormatConverter::new();
        let samples = vec![0x00, 0x01, 0xFF, 0x7F, 0x10, 0x20, 0x30, 0x40];
        let wav = encode_wav_pcm(44_100, 2, 16, &samples, ConversionLimits::default())
            .expect("encode WAV");

        let req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, wav.clone());
        let res = converter.convert(&req).expect("validate WAV");
        assert_eq!(res.metadata.sample_rate, Some(44_100));
        assert_eq!(res.metadata.channels, Some(2));
        assert_eq!(res.metadata.bits_per_sample, Some(16));
        assert_eq!(res.output_bytes, wav);

        // Adversarial: corrupt audio_format to non-PCM (format = 3 IEEE float)
        let mut bad_wav = wav.clone();
        bad_wav[20] = 3;
        let bad_req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, bad_wav);
        assert!(matches!(
            converter.convert(&bad_req),
            Err(ConversionError::MalformedInput(_))
        ));

        // Adversarial: declared RIFF length larger than payload
        let mut truncated_wav = wav;
        truncated_wav.truncate(40);
        let trunc_req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, truncated_wav);
        assert!(matches!(
            converter.convert(&trunc_req),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    #[test]
    fn resource_caps_block_oversized_inputs_and_extreme_dimensions() {
        let tight_limits = ConversionLimits {
            max_input_bytes: 32,
            max_output_bytes: 64,
            max_dimension: 16,
            max_frames: 2,
            max_csv_rows: 4,
            max_csv_columns: 4,
        };
        let converter = BidirectionalFormatConverter::with_limits(tight_limits);

        // Oversized input
        let big = ConversionRequest::new(
            MediaFormat::PlainText,
            MediaFormat::Markdown,
            vec![b'a'; 33],
        );
        assert!(matches!(
            converter.convert(&big),
            Err(ConversionError::InputTooLarge {
                actual: 33,
                max: 32
            })
        ));

        // Extreme PPM dimensions claiming 9999x9999 in a tiny header
        let ppm_bomb = ConversionRequest::new(
            MediaFormat::Ppm,
            MediaFormat::RawRgba,
            b"P6\n9999 9999\n255\n\x00".to_vec(),
        );
        assert!(matches!(
            converter.convert(&ppm_bomb),
            Err(ConversionError::InvalidDimensions {
                width: 9999,
                height: 9999,
                ..
            })
        ));

        // Adversarial PFS1 claiming 500 frames (> max_frames 2)
        let mut pfs_bomb = Vec::new();
        pfs_bomb.extend_from_slice(PFS_MAGIC);
        pfs_bomb.extend_from_slice(&1u16.to_le_bytes());
        pfs_bomb.extend_from_slice(&10u16.to_le_bytes());
        pfs_bomb.extend_from_slice(&2u32.to_le_bytes());
        pfs_bomb.extend_from_slice(&2u32.to_le_bytes());
        pfs_bomb.extend_from_slice(&500u32.to_le_bytes());
        pfs_bomb.extend_from_slice(&0u32.to_le_bytes());
        let pfs_req =
            ConversionRequest::new(MediaFormat::PngFrameSequence, MediaFormat::AviPng, pfs_bomb);
        assert!(matches!(
            converter.convert(&pfs_req),
            Err(ConversionError::FrameLimitExceeded {
                actual: 500,
                max: 2
            })
        ));
    }

    #[test]
    fn taint_level_is_preserved_and_never_upgraded() {
        let converter = BidirectionalFormatConverter::new();
        let mut req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::FourChannelBundle,
            b"# Untrusted\n\n```rust\nfn x() {}\n```".to_vec(),
        );
        req.trust = TrustLevel::UntrustedWebContent;
        req.provenance = "https://untrusted.example/page".to_owned();

        let bundle_res = converter.convert(&req).expect("Markdown -> 4CB");
        assert_eq!(bundle_res.trust, TrustLevel::UntrustedWebContent);

        // Even if a subsequent caller claims UserDirect when unpacking an UntrustedWebContent bundle,
        // trust must NOT be upgraded.
        let mut unpack_req = ConversionRequest::new(
            MediaFormat::FourChannelBundle,
            MediaFormat::Html,
            bundle_res.output_bytes,
        );
        unpack_req.trust = TrustLevel::UserDirect;
        let html_res = converter.convert(&unpack_req).expect("4CB -> Html");
        assert_eq!(html_res.trust, TrustLevel::UntrustedWebContent);
        let tainted = html_res.into_tainted_bytes();
        assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
    }

    #[test]
    fn external_codecs_fail_closed_on_mobile_tablet_and_return_safe_argv_on_desktop() {
        let converter = BidirectionalFormatConverter::new();

        for mobile_class in [DeviceClass::Phone, DeviceClass::Tablet] {
            let mut req = ConversionRequest::new(
                MediaFormat::ExternalMedia("mp4".to_owned()),
                MediaFormat::Wav,
                b"\x00\x00\x00\x18ftypisom".to_vec(),
            );
            req.device_class = mobile_class;
            let err = converter
                .convert(&req)
                .expect_err("mobile/tablet must fail closed");
            assert!(matches!(
                err,
                ConversionError::MobileFallbackDenied { device_class, .. }
                    if device_class == mobile_class
            ));
        }

        // Desktop returns structured shell-free fallback descriptor and preserves taint.
        let mut desktop_req = ConversionRequest::new(
            MediaFormat::ExternalMedia("mp4".to_owned()),
            MediaFormat::Wav,
            b"\x00\x00\x00\x18ftypisom".to_vec(),
        );
        desktop_req.device_class = DeviceClass::Desktop;
        desktop_req.trust = TrustLevel::UntrustedWebContent;
        let res = converter.convert(&desktop_req).expect("desktop fallback");
        assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
        assert!(res.output_bytes.is_empty());
        match res.route {
            ConversionRoute::RequiresDesktopConverterFallback {
                suggested_argv,
                reason,
            } => {
                assert_eq!(suggested_argv.first().map(String::as_str), Some("ffmpeg"));
                assert!(!suggested_argv.iter().any(|a| a == "sh" || a == "-c"));
                assert!(reason.contains("HITL"));
            }
            other => panic!("expected RequiresDesktopConverterFallback, got {other:?}"),
        }

        // Adversarial external format name with shell injection must be rejected even on Desktop.
        let mut injected = ConversionRequest::new(
            MediaFormat::ExternalMedia("mp4;rm -rf /".to_owned()),
            MediaFormat::Wav,
            vec![1, 2, 3],
        );
        injected.device_class = DeviceClass::Desktop;
        assert!(matches!(
            converter.convert(&injected),
            Err(ConversionError::MalformedInput(_))
        ));
    }

    #[test]
    fn device_class_converts_losslessly_with_device_form_factor() {
        for ff in [
            DeviceFormFactor::Desktop,
            DeviceFormFactor::Tablet,
            DeviceFormFactor::Phone,
        ] {
            let dc = DeviceClass::from(ff);
            assert_eq!(DeviceFormFactor::from(dc), ff);
        }
        assert!(!DeviceClass::Desktop.is_mobile_or_tablet());
        assert!(DeviceClass::Tablet.is_mobile_or_tablet());
        assert!(DeviceClass::Phone.is_mobile_or_tablet());
    }
}
