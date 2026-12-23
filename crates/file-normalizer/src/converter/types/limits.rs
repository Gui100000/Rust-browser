use serde::{Deserialize, Serialize};

#[cfg(doc)]
use crate::converter::BidirectionalFormatConverter;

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
pub(in crate::converter) const PNG_SIGNATURE: [u8; 8] = crate::format_sniff::PNG_SIGNATURE;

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
