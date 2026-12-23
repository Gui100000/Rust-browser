use thiserror::Error;

#[cfg(doc)]
use super::ConversionLimits;
use super::{DeviceClass, MediaFormat};
#[cfg(doc)]
use crate::converter::BidirectionalFormatConverter;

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
