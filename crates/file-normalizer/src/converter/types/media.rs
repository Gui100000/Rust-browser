use std::fmt;

use serde::{Deserialize, Serialize};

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
