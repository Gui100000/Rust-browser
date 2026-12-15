#![forbid(unsafe_code)]
//! 100% Pure-Rust **Universal File Metadata & Properties Inspector**.
//!
//! Inspects any file imported, converted, or exported by a Human or AI Agent without external
//! C/C++ dependencies or panicking parsers:
//!
//! - **Core properties:** detected [`MediaFormat`], canonical extension & MIME type, magic-byte vs
//!   filename extension mismatch indicator (format spoofing detection), exact `byte_size`, Pure-Rust
//!   [`sha256_hex`] digest, and monotonic [`browser_core::TrustLevel`] / provenance label.
//! - **Format-specific properties:** [`ImageMetadata`] (`Png`, `Ppm`, `RawRgba`, `Jpeg`, `Webp`,
//!   `Gif`, `Bmp`, `Svg`), [`VideoMetadata`] (`AviPng`, `PngFrameSequence`, `Mp4`, `Webm`, `Mkv`),
//!   [`AudioMetadata`] (`Wav`, `Flac`, `Ogg`, `Mp3`), [`DocumentMetadata`] (`Html`, `Markdown`,
//!   `PlainText`, `Json`, `Csv`, `FourChannelBundle`, `Pdf`, `Docx`), and [`ArchiveMetadata`]
//!   (`Zip` and ZIP-backed containers).
//! - **Embedded metadata with strict anti-DoS & redaction:** bounded extraction of PNG
//!   `tEXt`/`iTXt` chunks, HTML `<title>`/`<meta>` tags, and PDF `/Info` keys with control/bidi
//!   stripping and secret/token redaction.

mod embedded;
mod sha256;
mod sniff;

#[cfg(test)]
mod tests;

use browser_core::TrustLevel;
use serde::{Deserialize, Serialize};

use crate::converter::{MAX_CONVERSION_INPUT_BYTES, MediaFormat, MediaMetadata};

pub use self::sha256::{sha256_bytes, sha256_hex};

/// Hard compile-time ceiling on embedded metadata scan bytes (2 MiB).
pub const MAX_METADATA_EMBEDDED_SCAN_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum bytes scanned when extracting embedded metadata fields (256 KiB).
pub const DEFAULT_METADATA_EMBEDDED_SCAN_BYTES: usize = 256 * 1024;

/// Hard compile-time ceiling on extracted embedded metadata entries.
pub const MAX_METADATA_EMBEDDED_ENTRIES: usize = 256;

/// Default maximum number of embedded metadata entries extracted per file.
pub const DEFAULT_METADATA_EMBEDDED_ENTRIES: usize = 64;

/// Hard compile-time ceiling on embedded metadata key length in Unicode scalar values.
pub const MAX_METADATA_KEY_LEN: usize = 128;

/// Default maximum embedded metadata key length in Unicode scalar values.
pub const DEFAULT_METADATA_KEY_LEN: usize = 64;

/// Hard compile-time ceiling on embedded metadata value length in Unicode scalar values.
pub const MAX_METADATA_VALUE_LEN: usize = 2_048;

/// Default maximum embedded metadata value length in Unicode scalar values.
pub const DEFAULT_METADATA_VALUE_LEN: usize = 512;

/// Anti-DoS and redaction configuration for [`FileMetadataInspector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataInspectionConfig {
    /// Maximum input size in bytes inspected for deep text/document statistics.
    pub max_input_bytes: usize,
    /// Maximum prefix bytes scanned when extracting embedded metadata (PNG/HTML/PDF).
    pub max_embedded_scan_bytes: usize,
    /// Maximum number of [`EmbeddedMetadataEntry`] items returned.
    pub max_embedded_entries: usize,
    /// Maximum key length in Unicode scalar values.
    pub max_key_len: usize,
    /// Maximum value length in Unicode scalar values.
    pub max_value_len: usize,
    /// When `true` (default), redact detected tokens, passwords, and sensitive URL parameters.
    pub redact_secrets: bool,
    /// When `true` (default), strip Unicode bidi overrides, zero-width, and control characters.
    pub sanitize_bidi_and_control: bool,
}

impl Default for MetadataInspectionConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_CONVERSION_INPUT_BYTES,
            max_embedded_scan_bytes: DEFAULT_METADATA_EMBEDDED_SCAN_BYTES,
            max_embedded_entries: DEFAULT_METADATA_EMBEDDED_ENTRIES,
            max_key_len: DEFAULT_METADATA_KEY_LEN,
            max_value_len: DEFAULT_METADATA_VALUE_LEN,
            redact_secrets: true,
            sanitize_bidi_and_control: true,
        }
    }
}

impl MetadataInspectionConfig {
    /// Clamps all numeric bounds to hard compile-time safety ceilings.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            max_input_bytes: self.max_input_bytes.min(MAX_CONVERSION_INPUT_BYTES),
            max_embedded_scan_bytes: self
                .max_embedded_scan_bytes
                .min(MAX_METADATA_EMBEDDED_SCAN_BYTES),
            max_embedded_entries: self.max_embedded_entries.min(MAX_METADATA_EMBEDDED_ENTRIES),
            max_key_len: self.max_key_len.clamp(1, MAX_METADATA_KEY_LEN),
            max_value_len: self.max_value_len.clamp(1, MAX_METADATA_VALUE_LEN),
            redact_secrets: self.redact_secrets,
            sanitize_bidi_and_control: self.sanitize_bidi_and_control,
        }
    }
}

/// Sanitized, bounded embedded metadata key-value pair extracted from a file header or container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbeddedMetadataEntry {
    /// Sanitized metadata key (e.g., `"Author"`, `"title"`, `"description"`).
    pub key: String,
    /// Sanitized (and optionally redacted) metadata value.
    pub value: String,
    /// Extractor source tag (e.g., `"png:tEXt"`, `"png:iTXt"`, `"html:title"`, `"html:meta"`, `"pdf:Info"`).
    pub source: String,
    /// `true` when secret/token redaction modified or replaced this value.
    pub redacted: bool,
}

/// Image-specific properties extracted from raster or vector image headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageMetadata {
    /// Image width in pixels, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Image height in pixels, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Color model label (e.g., `"RGBA"`, `"RGB"`, `"Grayscale"`, `"YCbCr"`, `"Indexed"`, `"Vector"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color_model: Option<String>,
    /// Bits per channel or bits per pixel, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_depth: Option<u8>,
    /// Whether the image format/header indicates an alpha channel or transparency support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_alpha: Option<bool>,
    /// Frame count (`1` for static images; `>1` for animated formats when detectable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u32>,
    /// Canonical format detail identifier (e.g., `"png"`, `"ppm"`, `"raw_rgba"`, `"jpeg"`, `"webp"`).
    pub format_detail: String,
}

/// Video-specific properties extracted from `AviPng`, `PFS1`, or external video container headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoMetadata {
    /// Video frame width in pixels, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Video frame height in pixels, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Video frame rate in frames per second, if parseable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps: Option<u8>,
    /// Number of video frames, if known from the container header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_count: Option<u32>,
    /// Estimated total playback duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_duration_ms: Option<u64>,
    /// Container identifier (e.g., `"avi_png"`, `"pfs1"`, `"mp4"`, `"webm"`, `"mkv"`).
    pub container: String,
    /// Video codec identifier (e.g., `"MPNG"`, `"PNG"`, `"avc1"`), if detected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// Whether the container reports an audio track.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub has_audio: Option<bool>,
}

/// Audio-specific properties extracted from PCM WAV or audio container headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioMetadata {
    /// Audio sample rate in Hz (e.g., `44_100`, `48_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate: Option<u32>,
    /// Number of audio channels (`1` = mono, `2` = stereo, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u16>,
    /// Bits per sample (e.g., `8`, `16`, `24`, `32`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bits_per_sample: Option<u16>,
    /// Estimated audio duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_duration_ms: Option<u64>,
    /// Container identifier (e.g., `"wav"`, `"flac"`, `"ogg"`, `"mp3"`).
    pub container: String,
    /// Codec label (e.g., `"pcm"`, `"flac"`, `"mpeg"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
}

/// Text, structured-data, or document properties (`Html`, `Markdown`, `PlainText`, `Json`, `Csv`,
/// `FourChannelBundle`, `Pdf`, `Docx`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMetadata {
    /// Whether the inspected bytes are valid UTF-8.
    pub is_valid_utf8: bool,
    /// Line count for valid UTF-8 text documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<usize>,
    /// Whitespace-delimited word count for valid UTF-8 text documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub word_count: Option<usize>,
    /// Unicode scalar value (`char`) count for valid UTF-8 text documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub char_count: Option<usize>,
    /// Estimated top-level record count (JSON array/object entries, CSV data rows, DOCX ZIP entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_records: Option<usize>,
    /// Estimated page count (e.g., PDF `/Type /Page` entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_pages: Option<u32>,
    /// Format detail label (e.g., `"html"`, `"markdown"`, `"json"`, `"csv"`, `"pdf"`, `"docx"`).
    pub format_detail: String,
}

/// Archive container properties (`Zip`, `Epub`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveMetadata {
    /// Archive container format label (e.g., `"zip"`).
    pub container: String,
    /// Safely parsed entry count (bounded to prevent zip-bomb DoS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_count: Option<usize>,
    /// Saturating sum of declared uncompressed entry byte sizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub estimated_uncompressed_bytes: Option<u64>,
}

/// Format-specific properties union attached to [`FileMetadataReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MediaProperties {
    /// Raster or vector image properties.
    Image(ImageMetadata),
    /// Video container properties.
    Video(VideoMetadata),
    /// Audio container properties.
    Audio(AudioMetadata),
    /// Text, structured data, or document properties.
    Document(DocumentMetadata),
    /// Archive container properties.
    Archive(ArchiveMetadata),
    /// Format not recognized or binary payload without structured properties.
    Unknown,
}

/// Comprehensive metadata report returned by [`FileMetadataInspector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMetadataReport {
    /// Effective detected [`MediaFormat`] (magic-byte sniffing takes precedence over extension).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_format: Option<MediaFormat>,
    /// Caller-declared [`MediaFormat`], if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declared_format: Option<MediaFormat>,
    /// [`MediaFormat`] inferred strictly from the filename or extension hint, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename_extension_format: Option<MediaFormat>,
    /// Canonical lowercase file extension (e.g., `"png"`, `"avi"`, `"bin"`).
    pub canonical_extension: String,
    /// Canonical MIME type (e.g., `"image/png"`, `"video/x-msvideo"`, `"application/octet-stream"`).
    pub mime_type: String,
    /// `true` when magic-byte format detection disagrees with the supplied filename extension
    /// (format spoofing indicator).
    pub extension_mismatch: bool,
    /// Exact payload length in bytes.
    pub byte_size: usize,
    /// Lowercase 64-character Pure-Rust SHA-256 hex digest of the payload bytes.
    pub sha256_hex: String,
    /// Monotonic [`TrustLevel`] taint classification preserved from the caller.
    pub trust: TrustLevel,
    /// Provenance label identifying where the inspected file originated.
    pub provenance: String,
    /// Format-specific parsed properties.
    pub properties: MediaProperties,
    /// Bounded, sanitized, and redacted embedded metadata entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_metadata: Vec<EmbeddedMetadataEntry>,
    /// `true` if embedded metadata extraction hit configured scan byte or entry caps.
    pub embedded_truncated: bool,
    /// Non-fatal inspection warnings or truncation notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// 100% Pure-Rust universal file metadata and properties inspector.
///
/// # Examples
///
/// ```
/// use browser_core::TrustLevel;
/// use file_normalizer::{FileMetadataInspector, MediaFormat, MediaProperties};
///
/// let inspector = FileMetadataInspector::new();
/// let html = b"<!DOCTYPE html><html><head><title>Demo</title></head><body>Hello</body></html>";
/// let report = inspector.inspect(
///     html,
///     Some("index.html"),
///     TrustLevel::UntrustedWebContent,
///     "import:web",
/// );
///
/// assert_eq!(report.detected_format, Some(MediaFormat::Html));
/// assert!(!report.extension_mismatch);
/// assert_eq!(report.byte_size, html.len());
/// assert_eq!(report.sha256_hex.len(), 64);
/// assert!(matches!(report.properties, MediaProperties::Document(_)));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileMetadataInspector {
    config: MetadataInspectionConfig,
}

impl Default for FileMetadataInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl FileMetadataInspector {
    /// Creates a new [`FileMetadataInspector`] with default anti-DoS and redaction settings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            config: MetadataInspectionConfig::default(),
        }
    }

    /// Creates a new [`FileMetadataInspector`] with custom settings clamped to hard ceilings.
    #[must_use]
    pub fn with_config(config: MetadataInspectionConfig) -> Self {
        Self {
            config: config.sanitized(),
        }
    }

    /// Returns the active sanitized [`MetadataInspectionConfig`].
    #[must_use]
    pub const fn config(&self) -> MetadataInspectionConfig {
        self.config
    }

    /// Inspects `bytes` using an optional `filename_hint`, preserving monotonic `trust` and
    /// `provenance`.
    #[must_use]
    pub fn inspect(
        &self,
        bytes: &[u8],
        filename_hint: Option<&str>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> FileMetadataReport {
        self.inspect_with_format(bytes, None, filename_hint, None, trust, provenance)
    }

    /// Inspects `bytes` with optional caller-declared format, filename hint, and auxiliary
    /// [`MediaMetadata`] (such as `width`/`height` for [`MediaFormat::RawRgba`]).
    #[must_use]
    pub fn inspect_with_format(
        &self,
        bytes: &[u8],
        declared_format: Option<&MediaFormat>,
        filename_hint: Option<&str>,
        media_hint: Option<&MediaMetadata>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> FileMetadataReport {
        let mut warnings = Vec::new();
        if bytes.len() > self.config.max_input_bytes {
            warnings.push(format!(
                "input payload ({} bytes) exceeds inspection scan cap ({} bytes); deep text scan bounded",
                bytes.len(),
                self.config.max_input_bytes
            ));
        }

        let magic_format = sniff::sniff_magic_format(bytes);
        let filename_extension_format =
            filename_hint.and_then(sniff::extension_format_for_metadata);

        let extension_mismatch = match (&magic_format, &filename_extension_format) {
            (Some(magic), Some(ext)) => sniff::is_extension_mismatch(magic, ext),
            _ => false,
        };
        if extension_mismatch {
            warnings.push(format!(
                "extension mismatch detected: magic bytes indicate {:?} while filename suggests {:?}",
                magic_format, filename_extension_format
            ));
        }

        // Magic bytes take precedence over declared or extension formats to prevent spoofing.
        let detected_format = magic_format
            .or_else(|| declared_format.cloned())
            .or_else(|| filename_extension_format.clone());

        let (canonical_extension, mime_type) = match &detected_format {
            Some(fmt) => (fmt.extension().to_owned(), sniff::canonical_mime_type(fmt)),
            None => ("bin".to_owned(), "application/octet-stream".to_owned()),
        };

        let properties = sniff::inspect_properties(
            bytes,
            detected_format.as_ref(),
            media_hint,
            self.config,
            &mut warnings,
        );

        let (embedded_metadata, embedded_truncated) =
            embedded::extract_embedded_metadata(bytes, detected_format.as_ref(), self.config);

        let digest = sha256_hex(bytes);

        FileMetadataReport {
            detected_format,
            declared_format: declared_format.cloned(),
            filename_extension_format,
            canonical_extension,
            mime_type,
            extension_mismatch,
            byte_size: bytes.len(),
            sha256_hex: digest,
            trust,
            provenance: provenance.into(),
            properties,
            embedded_metadata,
            embedded_truncated,
            warnings,
        }
    }
}
