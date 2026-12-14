use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backend::EngineError;

/// Minimum supported target frame rate (frames per second).
pub const MIN_RECORDING_FPS: u8 = 1;

/// Maximum supported target frame rate (frames per second).
pub const MAX_RECORDING_FPS: u8 = 60;

/// Default target frame rate (frames per second).
pub const DEFAULT_RECORDING_FPS: u8 = 10;

/// Default hard cap on stored unique frames per recording session.
pub const DEFAULT_MAX_RECORDING_FRAMES: usize = 300;

/// Absolute upper bound on `max_frames` to prevent unbounded memory growth.
pub const HARD_MAX_RECORDING_FRAMES: usize = 3_600;

/// Default maximum recording duration in milliseconds (30 seconds).
pub const DEFAULT_MAX_RECORDING_DURATION_MS: u64 = 30_000;

/// Default hard byte budget for the encoded container payload (16 MiB).
pub const DEFAULT_MAX_RECORDING_BYTES: usize = 16 * 1024 * 1024;

/// Absolute upper bound on `max_bytes` to prevent out-of-memory allocations (128 MiB).
pub const HARD_MAX_RECORDING_BYTES: usize = 128 * 1024 * 1024;

/// FourCC magic bytes for the `PngFrameSequence` binary container format.
pub const PFS_MAGIC: &[u8; 4] = b"PFS1";

/// Deterministic Pure-Rust container format for encoded viewport video recordings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoContainerFormat {
    /// Standard little-endian RIFF/AVI container (`video/x-msvideo`) carrying lossless `MPNG`
    /// (PNG-encoded) video frames, full `hdrl`/`avih`/`strl`/`strh`/`strf` headers, `movi`
    /// `00dc` frame chunks, and an `idx1` keyframe index table.
    #[default]
    AviPng,
    /// Self-describing deterministic binary PNG frame sequence (`application/x-png-frame-sequence`)
    /// prefixed with `PFS1` magic and storing per-frame timestamps, durations, Merkle hashes,
    /// pixel hashes, Set-of-Mark marker counts, and PNG payloads.
    PngFrameSequence,
}

impl VideoContainerFormat {
    /// Returns the canonical MIME type string for this container format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::AviPng => "video/x-msvideo",
            Self::PngFrameSequence => "application/x-png-frame-sequence",
        }
    }
}

/// Configuration and hard resource budgets for a [`super::ViewportRecorder`] session.
///
/// Use [`VideoRecordingConfig::sanitized`] (automatically applied by [`super::ViewportRecorder::start`])
/// to clamp `fps` to `1..=60`, `max_frames` to `1..=HARD_MAX_RECORDING_FRAMES`, `max_duration_ms`
/// to `>= 1`, and `max_bytes` to `<= HARD_MAX_RECORDING_BYTES`.
///
/// # Examples
///
/// ```rust
/// use web_engine::{VideoContainerFormat, VideoRecordingConfig};
///
/// let config = VideoRecordingConfig::default()
///     .with_fps(15)
///     .with_max_frames(60)
///     .with_max_duration_ms(10_000)
///     .with_set_of_mark(true)
///     .with_format(VideoContainerFormat::AviPng);
///
/// assert_eq!(config.fps, 15);
/// assert_eq!(config.max_frames, 60);
/// assert!(config.include_set_of_mark);
/// assert!(config.deduplicate_unchanged_frames);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoRecordingConfig {
    /// Target frame rate in frames per second (clamped to `1..=60`).
    pub fps: u8,
    /// Hard cap on unique stored frames to prevent out-of-memory allocations.
    pub max_frames: usize,
    /// Hard cap on recording duration in milliseconds.
    pub max_duration_ms: u64,
    /// Hard byte budget on the resulting encoded container payload.
    pub max_bytes: usize,
    /// Whether to overlay Set-of-Mark visual grounding badges onto each captured frame.
    pub include_set_of_mark: bool,
    /// When `true`, consecutive visually identical frames extend the previous frame's duration
    /// instead of duplicating frame bytes.
    pub deduplicate_unchanged_frames: bool,
    /// Output container format used when finalizing the recording.
    pub format: VideoContainerFormat,
}

impl Default for VideoRecordingConfig {
    fn default() -> Self {
        Self {
            fps: DEFAULT_RECORDING_FPS,
            max_frames: DEFAULT_MAX_RECORDING_FRAMES,
            max_duration_ms: DEFAULT_MAX_RECORDING_DURATION_MS,
            max_bytes: DEFAULT_MAX_RECORDING_BYTES,
            include_set_of_mark: false,
            deduplicate_unchanged_frames: true,
            format: VideoContainerFormat::AviPng,
        }
    }
}

impl VideoRecordingConfig {
    /// Sets the target frame rate (clamped to `MIN_RECORDING_FPS..=MAX_RECORDING_FPS`).
    #[must_use]
    pub const fn with_fps(mut self, fps: u8) -> Self {
        self.fps = clamp_u8(fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS);
        self
    }

    /// Sets the hard maximum number of unique stored frames (clamped to `1..=HARD_MAX_RECORDING_FRAMES`).
    #[must_use]
    pub const fn with_max_frames(mut self, max_frames: usize) -> Self {
        self.max_frames = clamp_usize(max_frames, 1, HARD_MAX_RECORDING_FRAMES);
        self
    }

    /// Sets the hard maximum recording duration in milliseconds (clamped to `>= 1`).
    #[must_use]
    pub const fn with_max_duration_ms(mut self, max_duration_ms: u64) -> Self {
        self.max_duration_ms = if max_duration_ms == 0 {
            1
        } else {
            max_duration_ms
        };
        self
    }

    /// Sets the hard byte budget for the encoded container (clamped to `<= HARD_MAX_RECORDING_BYTES`).
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = if max_bytes > HARD_MAX_RECORDING_BYTES {
            HARD_MAX_RECORDING_BYTES
        } else {
            max_bytes
        };
        self
    }

    /// Enables or disables Set-of-Mark visual grounding overlays on recorded frames.
    #[must_use]
    pub const fn with_set_of_mark(mut self, include_set_of_mark: bool) -> Self {
        self.include_set_of_mark = include_set_of_mark;
        self
    }

    /// Enables or disables Merkle + pixel-hash deduplication of unchanged static frames.
    #[must_use]
    pub const fn with_deduplicate_unchanged_frames(mut self, deduplicate: bool) -> Self {
        self.deduplicate_unchanged_frames = deduplicate;
        self
    }

    /// Sets the output [`VideoContainerFormat`].
    #[must_use]
    pub const fn with_format(mut self, format: VideoContainerFormat) -> Self {
        self.format = format;
        self
    }

    /// Returns a sanitized copy of this configuration with all bounds clamped safely.
    #[must_use]
    pub const fn sanitized(&self) -> Self {
        Self {
            fps: clamp_u8(self.fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS),
            max_frames: clamp_usize(self.max_frames, 1, HARD_MAX_RECORDING_FRAMES),
            max_duration_ms: if self.max_duration_ms == 0 {
                1
            } else {
                self.max_duration_ms
            },
            max_bytes: if self.max_bytes > HARD_MAX_RECORDING_BYTES {
                HARD_MAX_RECORDING_BYTES
            } else {
                self.max_bytes
            },
            include_set_of_mark: self.include_set_of_mark,
            deduplicate_unchanged_frames: self.deduplicate_unchanged_frames,
            format: self.format,
        }
    }

    /// Returns the nominal single-frame duration in milliseconds derived from `fps`.
    #[must_use]
    pub const fn nominal_frame_duration_ms(&self) -> u64 {
        let fps = clamp_u8(self.fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS) as u64;
        let interval = 1_000 / fps;
        if interval == 0 { 1 } else { interval }
    }
}

pub(super) const fn clamp_u8(val: u8, min: u8, max: u8) -> u8 {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

pub(super) const fn clamp_usize(val: usize, min: usize, max: usize) -> usize {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

/// Errors returned by [`super::ViewportRecorder`] and viewport recording convenience methods.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RecordingError {
    /// Attempted to start a new recording while another session is already active.
    #[error("viewport recording session is already active")]
    AlreadyActive,

    /// Attempted to capture a frame or stop recording when no session is active.
    #[error("no active viewport recording session")]
    NotActive,

    /// Capturing an additional unique frame would exceed `VideoRecordingConfig::max_frames`.
    #[error("recording frame limit exceeded (max_frames = {max_frames})")]
    FrameLimitExceeded {
        /// Configured hard frame cap.
        max_frames: usize,
    },

    /// The supplied `elapsed_ms` exceeds `VideoRecordingConfig::max_duration_ms`.
    #[error("recording duration limit exceeded ({elapsed_ms} ms > {max_duration_ms} ms)")]
    DurationLimitExceeded {
        /// Elapsed timestamp supplied for the frame.
        elapsed_ms: u64,
        /// Configured hard duration cap in milliseconds.
        max_duration_ms: u64,
    },

    /// Storing the new frame would exceed `VideoRecordingConfig::max_bytes`.
    #[error("recording byte budget exceeded ({attempted_bytes} bytes > {max_bytes} bytes)")]
    ByteBudgetExceeded {
        /// Projected encoded container size in bytes if the frame were added.
        attempted_bytes: usize,
        /// Configured hard byte budget.
        max_bytes: usize,
    },

    /// Frame timestamps must be monotonically non-decreasing across a recording session.
    #[error("non-monotonic frame timestamp ({elapsed_ms} ms < {last_timestamp_ms} ms)")]
    NonMonotonicTimestamp {
        /// Timestamp supplied for the new frame.
        elapsed_ms: u64,
        /// Timestamp of the previously captured sample.
        last_timestamp_ms: u64,
    },

    /// Viewport pixel dimensions changed mid-recording while encoding a fixed-dimension stream.
    #[error(
        "viewport dimensions changed mid-recording: expected {expected_width}x{expected_height}, got {actual_width}x{actual_height}"
    )]
    DimensionMismatch {
        /// Width established by the first frame.
        expected_width: u32,
        /// Height established by the first frame.
        expected_height: u32,
        /// Width of the newly captured frame.
        actual_width: u32,
        /// Height of the newly captured frame.
        actual_height: u32,
    },

    /// Underlying [`crate::backend::WebEngineBackend`] rendering failed.
    #[error("engine render error during recording: {0}")]
    Engine(#[from] EngineError),
}

/// Outcome of a single [`super::ViewportRecorder::capture_frame`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureOutcome {
    /// A new unique frame was appended to the recording.
    Captured {
        /// Zero-based index of the newly stored frame.
        frame_index: usize,
        /// Encoded PNG payload length in bytes for this frame.
        frame_bytes: usize,
    },
    /// The viewport was unchanged relative to the previous frame, so no duplicate bytes were
    /// stored and the previous frame's duration was extended instead.
    Deduplicated {
        /// Zero-based index of the existing frame whose duration was extended.
        frame_index: usize,
        /// Updated total duration in milliseconds of that frame.
        extended_duration_ms: u64,
    },
}
