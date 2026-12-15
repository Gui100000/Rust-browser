use std::fmt;

use browser_core::{TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};

use crate::describer::MediaError;

/// Strict upper bound (16 MiB) on untrusted media payload bytes processed by local describers.
pub const MAX_MEDIA_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Supported media modalities for accessibility and AI grounding descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// Still raster or vector image asset.
    Image,
    /// Motion video asset (with or without audio tracks).
    Video,
    /// Audio-only media asset.
    Audio,
}

impl fmt::Display for MediaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Image => "image",
            Self::Video => "video",
            Self::Audio => "audio",
        };
        f.write_str(label)
    }
}

/// Extracted metadata for a media asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMetadata {
    /// Source URI identifying the media asset.
    pub uri: String,
    /// Modality classification of the media asset.
    pub kind: MediaKind,
    /// MIME media type (for example, `image/png` or `video/mp4`).
    pub mime_type: String,
    /// Intrinsic pixel width, if known and applicable.
    pub width: Option<u32>,
    /// Intrinsic pixel height, if known and applicable.
    pub height: Option<u32>,
    /// Playback duration in milliseconds, if known and applicable.
    pub duration_ms: Option<u64>,
    /// Author-supplied alternative text (`alt` attribute), if present.
    pub alt_text: Option<String>,
}

/// Pixel layout or encoding format of a [`MediaPayload`] byte buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum MediaPayloadFormat {
    /// Tightly packed 24-bit RGB (`R, G, B`) pixel buffer (`width * height * 3` bytes).
    Rgb8 {
        /// Image width in pixels.
        width: u32,
        /// Image height in pixels.
        height: u32,
    },
    /// Encoded media bytes (for example, PNG, WebP, MP4, or OGG).
    Encoded,
}

/// Byte-bearing media payload passed to [`crate::MediaDescriber::describe_with_payload`].
///
/// Enforces a strict [`MAX_MEDIA_PAYLOAD_BYTES`] size bound so untrusted web media
/// cannot exhaust memory during OCR or local multimodal captioning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPayload {
    /// Raw or encoded media bytes (bounded by [`MAX_MEDIA_PAYLOAD_BYTES`]).
    pub bytes: Vec<u8>,
    /// Pixel layout or encoding format describing `bytes`.
    pub format: MediaPayloadFormat,
}

impl MediaPayload {
    /// Constructs a validated 24-bit RGB8 image payload.
    ///
    /// # Errors
    /// Returns [`MediaError::PayloadTooLarge`] if `bytes.len() > MAX_MEDIA_PAYLOAD_BYTES`, or
    /// [`MediaError::InvalidPayload`] if dimensions are zero, overflow, or do not match
    /// `width * height * 3`.
    pub fn rgb8(width: u32, height: u32, bytes: Vec<u8>) -> Result<Self, MediaError> {
        let payload = Self {
            bytes,
            format: MediaPayloadFormat::Rgb8 { width, height },
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Constructs a validated encoded media byte payload.
    ///
    /// # Errors
    /// Returns [`MediaError::PayloadTooLarge`] if `bytes.len() > MAX_MEDIA_PAYLOAD_BYTES`, or
    /// [`MediaError::InvalidPayload`] if `bytes` is empty.
    pub fn encoded(bytes: Vec<u8>) -> Result<Self, MediaError> {
        let payload = Self {
            bytes,
            format: MediaPayloadFormat::Encoded,
        };
        payload.validate()?;
        Ok(payload)
    }

    /// Validates payload size bounds and format invariants.
    ///
    /// # Errors
    /// Returns [`MediaError::PayloadTooLarge`] if the buffer exceeds [`MAX_MEDIA_PAYLOAD_BYTES`],
    /// or [`MediaError::InvalidPayload`] if the buffer is empty or has inconsistent RGB8
    /// dimensions.
    pub fn validate(&self) -> Result<(), MediaError> {
        if self.bytes.len() > MAX_MEDIA_PAYLOAD_BYTES {
            return Err(MediaError::PayloadTooLarge {
                size: self.bytes.len(),
                max: MAX_MEDIA_PAYLOAD_BYTES,
            });
        }
        if self.bytes.is_empty() {
            return Err(MediaError::InvalidPayload(
                "media payload bytes cannot be empty".to_owned(),
            ));
        }
        if let MediaPayloadFormat::Rgb8 { width, height } = self.format {
            if width == 0 || height == 0 {
                return Err(MediaError::InvalidPayload(
                    "RGB8 image dimensions must be non-zero".to_owned(),
                ));
            }
            let expected = (width as usize)
                .checked_mul(height as usize)
                .and_then(|px| px.checked_mul(3))
                .ok_or_else(|| {
                    MediaError::InvalidPayload("RGB8 image dimensions overflowed usize".to_owned())
                })?;
            if expected > MAX_MEDIA_PAYLOAD_BYTES {
                return Err(MediaError::PayloadTooLarge {
                    size: expected,
                    max: MAX_MEDIA_PAYLOAD_BYTES,
                });
            }
            if self.bytes.len() != expected {
                return Err(MediaError::InvalidPayload(format!(
                    "RGB8 payload length mismatch: expected {expected} bytes for {width}x{height}, got {}",
                    self.bytes.len()
                )));
            }
        }
        Ok(())
    }
}

/// Structured description returned by a [`crate::MediaDescriber`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaDescription {
    /// Human- and agent-readable summary describing the media asset.
    pub summary: String,
    /// Optional text extracted via OCR from visual media.
    pub ocr_text: Option<String>,
    /// Confidence score for the description in the range `0.0..=1.0`.
    pub confidence: f32,
    /// Mandatory taint classification for this media description.
    ///
    /// Always populated as [`TrustLevel::UntrustedWebContent`] by ingestion describers so
    /// downstream agent code can enforce [`browser_core::DefaultTaintFirewall`] boundaries.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Validated source URI describing where this media asset originated.
    #[serde(default)]
    pub provenance: String,
}

impl MediaDescription {
    /// Wraps this media description in an immutable [`TaintedValue`] carrying its
    /// [`TrustLevel`] and `provenance`.
    #[must_use]
    pub fn into_tainted(self) -> TaintedValue<Self> {
        let trust = self.trust;
        let provenance = self.provenance.clone();
        TaintedValue::new(self, trust, provenance)
    }
}
