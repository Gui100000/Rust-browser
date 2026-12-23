use std::fmt;

use browser_core::{DeviceFormFactor, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};

#[cfg(doc)]
use super::ConversionError;
use super::MediaFormat;
#[cfg(doc)]
use crate::converter::BidirectionalFormatConverter;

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
