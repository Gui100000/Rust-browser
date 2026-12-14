use std::fmt;

use serde::{Deserialize, Serialize};

use super::config::{VideoContainerFormat, VideoRecordingConfig};
use super::encode::{
    AVI_BASE_OVERHEAD_BYTES, AVI_PER_FRAME_OVERHEAD_BYTES, PFS_HEADER_BYTES,
    PFS_PER_FRAME_HEADER_BYTES,
};
/// Single unique video frame captured during a [`super::ViewportRecorder`] session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedFrame {
    /// Capture timestamp relative to the start of the recording, in milliseconds.
    pub timestamp_ms: u64,
    /// Display duration of this frame in milliseconds (extended when static frames are deduplicated).
    pub duration_ms: u64,
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Deterministic Merkle root hash of the [`crate::semantic::SemanticGraph`] when captured.
    pub semantic_root_hash: u64,
    /// Deterministic FNV-1a 64-bit hash over the encoded frame bytes.
    pub pixel_hash: u64,
    /// Number of Set-of-Mark visual grounding badges rendered on this frame.
    pub som_marker_count: usize,
    /// Lossless PNG-encoded RGBA8 frame payload bytes.
    pub payload: Vec<u8>,
}

impl fmt::Debug for RecordedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedFrame")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("duration_ms", &self.duration_ms)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("semantic_root_hash", &self.semantic_root_hash)
            .field("pixel_hash", &self.pixel_hash)
            .field("som_marker_count", &self.som_marker_count)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Completed viewport video recording produced by [`super::ViewportRecorder::stop`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewportRecording {
    /// Most recent URL observed during the recording session.
    pub source_url: String,
    /// Sanitized [`VideoRecordingConfig`] used for this session.
    pub config: VideoRecordingConfig,
    /// Viewport width in pixels (0 if no frames were captured).
    pub width: u32,
    /// Viewport height in pixels (0 if no frames were captured).
    pub height: u32,
    /// Effective target frame rate in frames per second.
    pub fps: u8,
    /// Number of unique frames stored in `frames` and encoded in `container_bytes`.
    pub frame_count: usize,
    /// Number of static samples coalesced into preceding frame durations without duplicating bytes.
    pub deduplicated_frame_count: usize,
    /// Total playback duration in milliseconds across all stored frames.
    pub total_duration_ms: u64,
    /// Canonical MIME type of `container_bytes` (e.g. `"video/x-msvideo"`).
    pub mime_type: String,
    /// Metadata and per-frame PNG payloads for each unique stored frame.
    pub frames: Vec<RecordedFrame>,
    /// Deterministic, self-contained encoded video container bytes.
    pub container_bytes: Vec<u8>,
}

impl fmt::Debug for ViewportRecording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ViewportRecording")
            .field("source_url", &self.source_url)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("frame_count", &self.frame_count)
            .field("deduplicated_frame_count", &self.deduplicated_frame_count)
            .field("total_duration_ms", &self.total_duration_ms)
            .field("mime_type", &self.mime_type)
            .field("container_bytes_len", &self.container_bytes.len())
            .finish()
    }
}

/// Internal state of an active recording session.
#[derive(Debug, Clone)]
pub(super) struct ActiveSession {
    pub(super) config: VideoRecordingConfig,
    pub(super) source_url: String,
    pub(super) dimensions: Option<(u32, u32)>,
    pub(super) frames: Vec<RecordedFrame>,
    pub(super) deduplicated_frame_count: usize,
    pub(super) last_sample_ms: Option<u64>,
    pub(super) encoded_bytes_estimate: usize,
}

impl ActiveSession {
    pub(super) fn new(config: VideoRecordingConfig) -> Self {
        let sanitized = config.sanitized();
        let base_bytes = match sanitized.format {
            VideoContainerFormat::AviPng => AVI_BASE_OVERHEAD_BYTES,
            VideoContainerFormat::PngFrameSequence => PFS_HEADER_BYTES,
        };
        Self {
            config: sanitized,
            source_url: String::new(),
            dimensions: None,
            frames: Vec::new(),
            deduplicated_frame_count: 0,
            last_sample_ms: None,
            encoded_bytes_estimate: base_bytes,
        }
    }

    pub(super) fn frame_container_overhead(
        format: VideoContainerFormat,
        payload_len: usize,
    ) -> usize {
        match format {
            VideoContainerFormat::AviPng => {
                let padded_payload = payload_len.saturating_add(payload_len & 1);
                AVI_PER_FRAME_OVERHEAD_BYTES.saturating_add(padded_payload)
            }
            VideoContainerFormat::PngFrameSequence => {
                PFS_PER_FRAME_HEADER_BYTES.saturating_add(payload_len)
            }
        }
    }
}

/// Deterministic 64-bit FNV-1a hash used for pixel/PNG frame deduplication.
pub(super) fn fnv1a_64(bytes: &[u8]) -> u64 {
    const OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = OFFSET_BASIS;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}
