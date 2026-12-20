#![forbid(unsafe_code)]
//! Pure-Rust, GPU-free, agent-requested viewport video recording.
//!
//! Builds directly on [`crate::render::CpuSoftwareRenderer`] and
//! [`crate::backend::WebEngineBackend::render_viewport_png`] to capture multi-frame viewport
//! recordings with optional Set-of-Mark visual grounding overlays, Merkle + pixel-hash static
//! frame deduplication, deterministic container encoding (standard RIFF/AVI with `MPNG` frames or
//! self-describing `PFS1` PNG frame sequences), and strict frame/duration/memory budgets.

mod config;
mod encode;
mod session;

#[cfg(test)]
mod tests;

use crate::backend::WebEngineBackend;
use crate::capture::GranularScreenshotResult;
use crate::render::RenderedFrame;

pub use self::config::{
    CaptureOutcome, DEFAULT_MAX_RECORDING_BYTES, DEFAULT_MAX_RECORDING_DURATION_MS,
    DEFAULT_MAX_RECORDING_FRAMES, DEFAULT_RECORDING_FPS, HARD_MAX_RECORDING_BYTES,
    HARD_MAX_RECORDING_FRAMES, MAX_RECORDING_FPS, MIN_RECORDING_FPS, PFS_MAGIC, RecordingError,
    VideoContainerFormat, VideoRecordingConfig,
};
pub use self::session::{RecordedFrame, ViewportRecording};

use self::encode::{encode_avi_png, encode_png_frame_sequence};
use self::session::{ActiveSession, fnv1a_64};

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

    /// Validates `elapsed_ms`, monotonic timestamps, and `(width, height)` against the active
    /// session, and if static-frame deduplication is enabled and `semantic_root_hash` matches the
    /// previous frame, extends the previous frame's duration without rendering or hashing pixels.
    ///
    /// Returns `Ok(Some(CaptureOutcome::Deduplicated { .. }))` when deduplicated, or `Ok(None)`
    /// when the caller must render and submit the frame to [`Self::capture_rendered_frame`].
    pub(crate) fn try_deduplicate_before_render(
        &mut self,
        source_url: &str,
        semantic_root_hash: u64,
        width: u32,
        height: u32,
        elapsed_ms: u64,
    ) -> Result<Option<CaptureOutcome>, RecordingError> {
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
            && (width != expected_width || height != expected_height)
        {
            return Err(RecordingError::DimensionMismatch {
                expected_width,
                expected_height,
                actual_width: width,
                actual_height: height,
            });
        }

        if session.config.deduplicate_unchanged_frames
            && let Some(last_frame) = session.frames.last()
            && last_frame.semantic_root_hash == semantic_root_hash
            && last_frame.width == width
            && last_frame.height == height
        {
            let nominal_interval = session.config.nominal_frame_duration_ms();
            let span_since_start = elapsed_ms.saturating_sub(last_frame.timestamp_ms);
            let extended_duration_ms = span_since_start.saturating_add(nominal_interval);
            let projected_bytes =
                session.projected_container_bytes(Some(extended_duration_ms), None);
            if projected_bytes > session.config.max_bytes {
                return Err(RecordingError::ByteBudgetExceeded {
                    attempted_bytes: projected_bytes,
                    max_bytes: session.config.max_bytes,
                });
            }
            if let Some(last_frame) = session.frames.last_mut() {
                last_frame.duration_ms = extended_duration_ms;
            }
            session.encoded_bytes_estimate = projected_bytes;
            session.deduplicated_frame_count = session.deduplicated_frame_count.saturating_add(1);
            session.last_sample_ms = Some(elapsed_ms);
            if !source_url.is_empty() {
                session.source_url = source_url.to_owned();
            }
            return Ok(Some(CaptureOutcome::Deduplicated {
                frame_index: session.frames.len().saturating_sub(1),
                extended_duration_ms,
            }));
        }

        Ok(None)
    }

    /// Captures a single viewport frame from `engine` at `elapsed_ms` milliseconds since recording
    /// start, reusing [`WebEngineBackend::render_viewport_png`] and [`WebEngineBackend::viewport_frame_hash`].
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

        let (width, height) = engine.viewport_dimensions();
        let viewport_frame_hash = engine.viewport_frame_hash();
        let url = engine.current_url().to_owned();

        if let Some(outcome) = self.try_deduplicate_before_render(
            &url,
            viewport_frame_hash,
            width,
            height,
            elapsed_ms,
        )? {
            return Ok(outcome);
        }

        let frame = engine.render_viewport_png(include_som)?;
        self.capture_rendered_frame(&url, viewport_frame_hash, frame, elapsed_ms)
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

        // Check static-frame deduplication before frame caps: extending the previous frame's
        // duration consumes zero additional frame slots and avoids duplicating PNG payloads, while
        // still enforcing `max_bytes` for any AVI zero-byte drop-frame ticks.
        if session.config.deduplicate_unchanged_frames
            && let Some(last_frame) = session.frames.last()
            && last_frame.semantic_root_hash == semantic_root_hash
            && last_frame.pixel_hash == pixel_hash
            && last_frame.width == frame.width
            && last_frame.height == frame.height
            && last_frame.som_marker_count == frame.som_marker_count
        {
            let span_since_start = elapsed_ms.saturating_sub(last_frame.timestamp_ms);
            let extended_duration_ms = span_since_start.saturating_add(nominal_interval);
            let projected_bytes =
                session.projected_container_bytes(Some(extended_duration_ms), None);
            if projected_bytes > session.config.max_bytes {
                return Err(RecordingError::ByteBudgetExceeded {
                    attempted_bytes: projected_bytes,
                    max_bytes: session.config.max_bytes,
                });
            }
            if let Some(last_frame) = session.frames.last_mut() {
                last_frame.duration_ms = extended_duration_ms;
            }
            session.encoded_bytes_estimate = projected_bytes;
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

        let prev_duration_override = session.frames.last().and_then(|prev| {
            let delta = elapsed_ms.saturating_sub(prev.timestamp_ms);
            (delta > 0).then_some(delta)
        });
        let frame_bytes = frame.png_bytes.len();
        let projected_bytes = session.projected_container_bytes(
            prev_duration_override,
            Some((frame_bytes, nominal_interval)),
        );
        if projected_bytes > session.config.max_bytes {
            return Err(RecordingError::ByteBudgetExceeded {
                attempted_bytes: projected_bytes,
                max_bytes: session.config.max_bytes,
            });
        }

        // Adjust the previous frame's duration to span up to this new frame's timestamp.
        if let Some(delta) = prev_duration_override
            && let Some(prev) = session.frames.last_mut()
        {
            prev.duration_ms = delta;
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
