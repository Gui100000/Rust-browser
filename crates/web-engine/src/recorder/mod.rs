#![forbid(unsafe_code)]
//! Pure-Rust, GPU-free, agent-requested viewport video recording.
//!
//! Builds directly on [`crate::render::CpuSoftwareRenderer`] and
//! [`crate::backend::WebEngineBackend::render_viewport_png`] to capture multi-frame viewport
//! recordings with optional Set-of-Mark visual grounding overlays, Merkle + pixel-hash static
//! frame deduplication, deterministic container encoding (standard RIFF/AVI with `MPNG` frames or
//! self-describing `PFS1` PNG frame sequences), and strict frame/duration/memory budgets.

mod encode;

#[cfg(test)]
mod tests;

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::backend::{EngineError, WebEngineBackend};
use crate::capture::GranularScreenshotResult;
use crate::render::RenderedFrame;

use self::encode::{
    AVI_BASE_OVERHEAD_BYTES, AVI_PER_FRAME_OVERHEAD_BYTES, PFS_HEADER_BYTES,
    PFS_PER_FRAME_HEADER_BYTES, encode_avi_png, encode_png_frame_sequence, fnv1a_64,
};

pub use self::encode::PFS_MAGIC;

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

/// Configuration and hard resource budgets for a [`ViewportRecorder`] session.
///
/// Use [`VideoRecordingConfig::sanitized`] (automatically applied by [`ViewportRecorder::start`])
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

const fn clamp_u8(val: u8, min: u8, max: u8) -> u8 {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

const fn clamp_usize(val: usize, min: usize, max: usize) -> usize {
    if val < min {
        min
    } else if val > max {
        max
    } else {
        val
    }
}

/// Errors returned by [`ViewportRecorder`] and viewport recording convenience methods.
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

    /// Underlying [`WebEngineBackend`] rendering failed.
    #[error("engine render error during recording: {0}")]
    Engine(#[from] EngineError),
}

/// Outcome of a single [`ViewportRecorder::capture_frame`] call.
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

/// Single unique video frame captured during a [`ViewportRecorder`] session.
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

/// Completed viewport video recording produced by [`ViewportRecorder::stop`].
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
struct ActiveSession {
    config: VideoRecordingConfig,
    source_url: String,
    dimensions: Option<(u32, u32)>,
    frames: Vec<RecordedFrame>,
    deduplicated_frame_count: usize,
    last_sample_ms: Option<u64>,
    encoded_bytes_estimate: usize,
}

impl ActiveSession {
    fn new(config: VideoRecordingConfig) -> Self {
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

    fn frame_container_overhead(format: VideoContainerFormat, payload_len: usize) -> usize {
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

/// Stateful, GPU-free Pure-Rust viewport video session recorder.
///
/// Captures frames from any [`WebEngineBackend`] via [`ViewportRecorder::capture_frame`],
/// coalesces static frames using Merkle + pixel-hash deduplication, enforces hard `max_frames`,
/// `max_duration_ms`, and `max_bytes` limits, and encodes a deterministic [`ViewportRecording`]
/// on [`ViewportRecorder::stop`].
///
/// # Examples
///
/// ```rust
/// use web_engine::{
///     CaptureOutcome, PureRustWebEngine, VideoContainerFormat, VideoRecordingConfig,
///     ViewportRecorder,
/// };
///
/// let mut engine = PureRustWebEngine::new();
/// engine.set_viewport(320, 180);
/// engine.load_html(
///     "https://example.org",
///     r#"<html><body><button style="width: 100px; height: 32px;">Step 1</button></body></html>"#,
/// );
///
/// let mut recorder = ViewportRecorder::new();
/// recorder
///     .start(
///         VideoRecordingConfig::default()
///             .with_fps(10)
///             .with_set_of_mark(true)
///             .with_format(VideoContainerFormat::AviPng),
///     )
///     .expect("start recording");
///
/// assert!(matches!(
///     recorder.capture_frame(&mut engine, 0).expect("frame 0"),
///     CaptureOutcome::Captured { frame_index: 0, .. }
/// ));
/// // Unchanged static viewport is deduplicated without duplicating bytes.
/// assert!(matches!(
///     recorder.capture_frame(&mut engine, 100).expect("frame 1"),
///     CaptureOutcome::Deduplicated { frame_index: 0, .. }
/// ));
///
/// let recording = recorder.stop().expect("stop recording");
/// assert_eq!(recording.frame_count, 1);
/// assert_eq!(recording.deduplicated_frame_count, 1);
/// assert_eq!(recording.mime_type, "video/x-msvideo");
/// assert!(recording.container_bytes.starts_with(b"RIFF"));
/// ```
#[derive(Debug, Clone, Default)]
pub struct ViewportRecorder {
    active: Option<ActiveSession>,
}

impl ViewportRecorder {
    /// Creates an idle [`ViewportRecorder`]. Call [`ViewportRecorder::start`] to begin a session.
    #[must_use]
    pub const fn new() -> Self {
        Self { active: None }
    }

    /// Returns `true` when a recording session is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active.is_some()
    }

    /// Returns the sanitized [`VideoRecordingConfig`] of the active session, if any.
    #[must_use]
    pub fn active_config(&self) -> Option<VideoRecordingConfig> {
        self.active.as_ref().map(|session| session.config)
    }

    /// Returns the number of unique frames currently buffered in the active session (0 if idle).
    #[must_use]
    pub fn captured_frame_count(&self) -> usize {
        self.active.as_ref().map_or(0, |s| s.frames.len())
    }

    /// Returns the number of static samples deduplicated in the active session (0 if idle).
    #[must_use]
    pub fn deduplicated_frame_count(&self) -> usize {
        self.active
            .as_ref()
            .map_or(0, |s| s.deduplicated_frame_count)
    }

    /// Returns the exact projected encoded container size in bytes for the currently buffered
    /// frames (0 if idle).
    #[must_use]
    pub fn estimated_container_bytes(&self) -> usize {
        self.active.as_ref().map_or(0, |s| s.encoded_bytes_estimate)
    }

    /// Starts a new recording session with the given [`VideoRecordingConfig`].
    ///
    /// Returns [`RecordingError::AlreadyActive`] if a session is already running.
    pub fn start(&mut self, config: VideoRecordingConfig) -> Result<(), RecordingError> {
        if self.active.is_some() {
            return Err(RecordingError::AlreadyActive);
        }
        self.active = Some(ActiveSession::new(config));
        Ok(())
    }

    /// Captures a single viewport frame from `engine` at `elapsed_ms` milliseconds since recording
    /// start, reusing [`WebEngineBackend::render_viewport_png`] and [`crate::semantic::SemanticGraph::merkle_root_hash`].
    pub fn capture_frame<E: WebEngineBackend + ?Sized>(
        &mut self,
        engine: &mut E,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        let include_som = self
            .active
            .as_ref()
            .ok_or(RecordingError::NotActive)?
            .config
            .include_set_of_mark;

        let graph = engine.extract_semantic_graph();
        let semantic_root_hash = graph.merkle_root_hash();
        let frame = engine.render_viewport_png(include_som)?;
        let url = engine.current_url().to_owned();
        self.capture_rendered_frame(&url, semantic_root_hash, frame, elapsed_ms)
    }

    /// Records an already-rasterized [`RenderedFrame`] alongside its `source_url` and
    /// `semantic_root_hash` at `elapsed_ms`.
    ///
    /// Enforces monotonic timestamps, `max_duration_ms`, consistent viewport dimensions,
    /// static-frame deduplication, `max_frames`, and `max_bytes` without panicking.
    pub fn capture_rendered_frame(
        &mut self,
        source_url: &str,
        semantic_root_hash: u64,
        frame: RenderedFrame,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        let session = self.active.as_mut().ok_or(RecordingError::NotActive)?;

        if elapsed_ms > session.config.max_duration_ms {
            return Err(RecordingError::DurationLimitExceeded {
                elapsed_ms,
                max_duration_ms: session.config.max_duration_ms,
            });
        }

        if let Some(last_ts) = session.last_sample_ms
            && elapsed_ms < last_ts
        {
            return Err(RecordingError::NonMonotonicTimestamp {
                elapsed_ms,
                last_timestamp_ms: last_ts,
            });
        }

        if let Some((expected_width, expected_height)) = session.dimensions
            && (frame.width != expected_width || frame.height != expected_height)
        {
            return Err(RecordingError::DimensionMismatch {
                expected_width,
                expected_height,
                actual_width: frame.width,
                actual_height: frame.height,
            });
        }

        let pixel_hash = fnv1a_64(&frame.png_bytes);
        let nominal_interval = session.config.nominal_frame_duration_ms();

        // Check static-frame deduplication before frame/byte caps: extending the previous frame's
        // duration allocates zero additional bytes and zero additional frame slots.
        if session.config.deduplicate_unchanged_frames
            && let Some(last_frame) = session.frames.last_mut()
            && last_frame.semantic_root_hash == semantic_root_hash
            && last_frame.pixel_hash == pixel_hash
            && last_frame.width == frame.width
            && last_frame.height == frame.height
            && last_frame.som_marker_count == frame.som_marker_count
        {
            let span_since_start = elapsed_ms.saturating_sub(last_frame.timestamp_ms);
            last_frame.duration_ms = span_since_start.saturating_add(nominal_interval);
            let extended_duration_ms = last_frame.duration_ms;
            session.deduplicated_frame_count = session.deduplicated_frame_count.saturating_add(1);
            session.last_sample_ms = Some(elapsed_ms);
            if !source_url.is_empty() {
                session.source_url = source_url.to_owned();
            }
            return Ok(CaptureOutcome::Deduplicated {
                frame_index: session.frames.len().saturating_sub(1),
                extended_duration_ms,
            });
        }

        if session.frames.len() >= session.config.max_frames {
            return Err(RecordingError::FrameLimitExceeded {
                max_frames: session.config.max_frames,
            });
        }

        let frame_bytes = frame.png_bytes.len();
        let added_bytes =
            ActiveSession::frame_container_overhead(session.config.format, frame_bytes);
        let projected_bytes = session.encoded_bytes_estimate.saturating_add(added_bytes);
        if projected_bytes > session.config.max_bytes {
            return Err(RecordingError::ByteBudgetExceeded {
                attempted_bytes: projected_bytes,
                max_bytes: session.config.max_bytes,
            });
        }

        // Adjust the previous frame's duration to span up to this new frame's timestamp.
        if let Some(prev) = session.frames.last_mut() {
            let delta = elapsed_ms.saturating_sub(prev.timestamp_ms);
            if delta > 0 {
                prev.duration_ms = delta;
            }
        }

        if session.dimensions.is_none() {
            session.dimensions = Some((frame.width, frame.height));
        }
        if !source_url.is_empty() {
            session.source_url = source_url.to_owned();
        }

        let frame_index = session.frames.len();
        session.frames.push(RecordedFrame {
            timestamp_ms: elapsed_ms,
            duration_ms: nominal_interval,
            width: frame.width,
            height: frame.height,
            semantic_root_hash,
            pixel_hash,
            som_marker_count: frame.som_marker_count,
            payload: frame.png_bytes,
        });
        session.last_sample_ms = Some(elapsed_ms);
        session.encoded_bytes_estimate = projected_bytes;

        Ok(CaptureOutcome::Captured {
            frame_index,
            frame_bytes,
        })
    }

    /// Records a [`GranularScreenshotResult`] (already resolved for device profile, orientation,
    /// aspect ratio, quality, crop, and zoom) at `elapsed_ms`.
    pub fn capture_granular_screenshot(
        &mut self,
        source_url: &str,
        semantic_root_hash: u64,
        screenshot: GranularScreenshotResult,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        self.capture_rendered_frame(
            source_url,
            semantic_root_hash,
            screenshot.to_rendered_frame(),
            elapsed_ms,
        )
    }

    /// Finalizes the active recording session, encodes the deterministic container bytes, and
    /// resets the recorder to idle.
    ///
    /// Returns [`RecordingError::NotActive`] if no session is running.
    pub fn stop(&mut self) -> Result<ViewportRecording, RecordingError> {
        let session = self.active.take().ok_or(RecordingError::NotActive)?;
        let (width, height) = session.dimensions.unwrap_or((0, 0));
        let fps = session.config.fps;
        let frame_count = session.frames.len();
        let deduplicated_frame_count = session.deduplicated_frame_count;
        let total_duration_ms = session
            .frames
            .iter()
            .map(|f| f.duration_ms)
            .fold(0u64, u64::saturating_add);

        let container_bytes = match session.config.format {
            VideoContainerFormat::AviPng => encode_avi_png(width, height, fps, &session.frames),
            VideoContainerFormat::PngFrameSequence => encode_png_frame_sequence(
                width,
                height,
                fps,
                deduplicated_frame_count,
                &session.frames,
            ),
        };

        Ok(ViewportRecording {
            source_url: session.source_url,
            config: session.config,
            width,
            height,
            fps,
            frame_count,
            deduplicated_frame_count,
            total_duration_ms,
            mime_type: session.config.format.mime_type().to_owned(),
            frames: session.frames,
            container_bytes,
        })
    }
}
