use std::fmt;

use browser_core::{TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::converter::{
    ConversionError, ConversionRoute, DeviceClass, MAX_IMAGE_DIMENSION, MediaFormat, MediaMetadata,
};
use crate::metadata::FileMetadataReport;

/// Minimum allowed post-capture zoom-out factor (`0.25x`).
pub const MIN_ZOOM_OUT_FACTOR: f32 = 0.25;

/// Maximum allowed post-capture zoom-in factor (`8.0x`).
pub const MAX_ZOOM_IN_FACTOR: f32 = 8.0;

/// Minimum allowed post-capture video target FPS (`1` FPS).
pub const MIN_EDIT_FPS: u8 = 1;

/// Maximum allowed post-capture video target FPS (`60` FPS).
pub const MAX_EDIT_FPS: u8 = 60;

/// Hard upper bound on edited image or video frame width/height in pixels (`4096`).
pub const MAX_EDIT_DIMENSION: u32 = MAX_IMAGE_DIMENSION;

/// Hard upper bound on total pixels per edited frame (`4096 * 4096 = 16_777_216`).
pub const MAX_EDIT_TOTAL_PIXELS: u64 = (MAX_EDIT_DIMENSION as u64) * (MAX_EDIT_DIMENSION as u64);

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

const fn default_true() -> bool {
    true
}

const fn default_letterbox_background() -> [u8; 4] {
    [0, 0, 0, 255]
}

/// Explicit pixel crop rectangle `(x, y, width, height)` in source image coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CropRect {
    /// Left X offset in pixels.
    pub x: u32,
    /// Top Y offset in pixels.
    pub y: u32,
    /// Requested crop width in pixels (must be `>= 1`).
    pub width: u32,
    /// Requested crop height in pixels (must be `>= 1`).
    pub height: u32,
}

impl CropRect {
    /// Constructs a new [`CropRect`].
    #[must_use]
    pub const fn new(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }
}

/// Named or normalized `(0.0..=1.0, 0.0..=1.0)` focal anchor for post-capture zoom operations.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FocalAnchor {
    /// Center of the image `(0.5, 0.5)`.
    #[default]
    Center,
    /// Top-left corner `(0.0, 0.0)`.
    TopLeft,
    /// Top-center edge `(0.5, 0.0)`.
    TopCenter,
    /// Top-right corner `(1.0, 0.0)`.
    TopRight,
    /// Middle-left edge `(0.0, 0.5)`.
    CenterLeft,
    /// Middle-right edge `(1.0, 0.5)`.
    CenterRight,
    /// Bottom-left corner `(0.0, 1.0)`.
    BottomLeft,
    /// Bottom-center edge `(0.5, 1.0)`.
    BottomCenter,
    /// Bottom-right corner `(1.0, 1.0)`.
    BottomRight,
    /// Explicit normalized focal coordinates clamped to `0.0..=1.0`.
    Normalized {
        /// Horizontal focal coordinate in `0.0..=1.0`.
        x: f32,
        /// Vertical focal coordinate in `0.0..=1.0`.
        y: f32,
    },
}

impl FocalAnchor {
    /// Resolves this anchor into clamped `(x, y)` coordinates in `0.0..=1.0`.
    #[must_use]
    pub fn normalized_coords(self) -> (f32, f32) {
        match self {
            Self::Center => (0.5, 0.5),
            Self::TopLeft => (0.0, 0.0),
            Self::TopCenter => (0.5, 0.0),
            Self::TopRight => (1.0, 0.0),
            Self::CenterLeft => (0.0, 0.5),
            Self::CenterRight => (1.0, 0.5),
            Self::BottomLeft => (0.0, 1.0),
            Self::BottomCenter => (0.5, 1.0),
            Self::BottomRight => (1.0, 1.0),
            Self::Normalized { x, y } => (
                if x.is_finite() {
                    x.clamp(0.0, 1.0)
                } else {
                    0.5
                },
                if y.is_finite() {
                    y.clamp(0.0, 1.0)
                } else {
                    0.5
                },
            ),
        }
    }
}

/// Post-capture zoom or crop adjustment applied to a screenshot or every frame of a video.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ZoomAdjustment {
    /// Zoom in (`factor > 1.0`, up to `8.0`) onto a focal point or zoom out (`0.25..1.0`) with
    /// clean letterboxing onto `background_rgba`.
    Zoom {
        /// Zoom scale factor in `0.25..=8.0`.
        factor: f32,
        /// Focal point anchor (defaults to [`FocalAnchor::Center`]).
        #[serde(default)]
        focal: FocalAnchor,
        /// RGBA background fill used when zooming out (`factor < 1.0`).
        #[serde(default = "default_letterbox_background")]
        background_rgba: [u8; 4],
    },
    /// Explicit pixel crop rectangle (strictly clamped to source image bounds).
    Crop(CropRect),
}

impl ZoomAdjustment {
    /// Creates a zoom-in/out adjustment centered on `focal` with an opaque black letterbox
    /// background.
    #[must_use]
    pub const fn zoom(factor: f32, focal: FocalAnchor) -> Self {
        Self::Zoom {
            factor,
            focal,
            background_rgba: default_letterbox_background(),
        }
    }

    /// Creates a zoom-out adjustment with an explicit RGBA letterbox background color.
    #[must_use]
    pub const fn zoom_with_background(
        factor: f32,
        focal: FocalAnchor,
        background_rgba: [u8; 4],
    ) -> Self {
        Self::Zoom {
            factor,
            focal,
            background_rgba,
        }
    }

    /// Creates an explicit pixel crop adjustment.
    #[must_use]
    pub const fn crop(x: u32, y: u32, width: u32, height: u32) -> Self {
        Self::Crop(CropRect::new(x, y, width, height))
    }
}

/// Pure-Rust RGBA pixel resampling filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResampleFilter {
    /// Crisp nearest-neighbor sampling (ideal for pixel art or sharp UI text inspection).
    NearestNeighbor,
    /// Smooth 2x2 bilinear interpolation (default).
    #[default]
    Bilinear,
    /// Sharp bicubic Catmull-Rom convolution filter balancing edge crispness and throughput.
    CatmullRom,
    /// High-quality Lanczos3 windowed-sinc filter (ideal for downscaled text and UI captures).
    Lanczos3,
}

/// Aspect-ratio handling mode for [`ResizeSpec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResizeMode {
    /// Stretch or squash to the exact target `width x height`.
    #[default]
    Exact,
    /// Preserve source aspect ratio so the output fits entirely within `width x height`.
    FitWithin,
    /// Preserve source aspect ratio to cover `width x height`, then center-crop to exact bounds.
    Cover,
}

/// Target dimension resize specification with aspect-ratio mode and resampling filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResizeSpec {
    /// Target width in pixels (`1..=MAX_EDIT_DIMENSION`).
    pub width: u32,
    /// Target height in pixels (`1..=MAX_EDIT_DIMENSION`).
    pub height: u32,
    /// Aspect-ratio handling mode (`Exact`, `FitWithin`, or `Cover`).
    #[serde(default)]
    pub mode: ResizeMode,
    /// Resampling filter (`NearestNeighbor`, `Bilinear`, `CatmullRom`, or `Lanczos3`).
    #[serde(default)]
    pub filter: ResampleFilter,
}

impl ResizeSpec {
    /// Creates a new [`ResizeSpec`] with [`ResampleFilter::Bilinear`].
    #[must_use]
    pub const fn new(width: u32, height: u32, mode: ResizeMode) -> Self {
        Self {
            width,
            height,
            mode,
            filter: ResampleFilter::Bilinear,
        }
    }

    /// Sets the [`ResampleFilter`] for this resize specification.
    #[must_use]
    pub const fn with_filter(mut self, filter: ResampleFilter) -> Self {
        self.filter = filter;
        self
    }
}

/// Post-capture video FPS retiming specification (`1..=60` FPS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FpsAdjustment {
    /// Target frame rate in frames per second (`1..=60`).
    pub target_fps: u8,
    /// When `true` (default), deterministically resample/duplicate/decimate frames to preserve
    /// total playback duration; when `false`, re-stamp FPS without changing frame count.
    #[serde(default = "default_true")]
    pub preserve_duration: bool,
}

impl FpsAdjustment {
    /// Creates a duration-preserving FPS retiming adjustment.
    #[must_use]
    pub const fn new(target_fps: u8) -> Self {
        Self {
            target_fps,
            preserve_duration: true,
        }
    }

    /// Controls whether total playback duration is preserved via frame resampling.
    #[must_use]
    pub const fn with_preserve_duration(mut self, preserve_duration: bool) -> Self {
        self.preserve_duration = preserve_duration;
        self
    }
}

/// Request submitted to [`super::PostCaptureMediaEditor::edit`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaEditRequest {
    /// Source media format (`Png`, `Ppm`, `RawRgba`, `AviPng`, or `PngFrameSequence`).
    pub source_format: MediaFormat,
    /// Desired export target format (any [`MediaFormat`] supported by `BidirectionalFormatConverter`).
    pub target_format: MediaFormat,
    /// Raw captured screenshot or video bytes.
    pub payload: Vec<u8>,
    /// Optional source metadata (required `width`/`height` when `source_format == RawRgba`).
    #[serde(default)]
    pub metadata: MediaMetadata,
    /// Optional post-capture zoom in/out or pixel crop adjustment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zoom: Option<ZoomAdjustment>,
    /// Optional post-capture dimension resize specification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resize: Option<ResizeSpec>,
    /// Optional post-capture video FPS retiming adjustment (`1..=60` FPS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fps_adjustment: Option<FpsAdjustment>,
    /// Resampling filter used during zoom operations (defaults to [`ResampleFilter::Bilinear`]).
    #[serde(default)]
    pub resample_filter: ResampleFilter,
    /// Monotonic [`TrustLevel`] taint classification preserved on the edited output.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Provenance tag identifying where the captured media originated.
    #[serde(default)]
    pub provenance: String,
    /// Target device class governing external codec export fallback policy.
    #[serde(default)]
    pub device_class: DeviceClass,
}

impl MediaEditRequest {
    /// Constructs a new fail-closed (`TrustLevel::UntrustedWebContent`) post-capture edit request.
    #[must_use]
    pub fn new(source_format: MediaFormat, target_format: MediaFormat, payload: Vec<u8>) -> Self {
        Self {
            source_format,
            target_format,
            payload,
            metadata: MediaMetadata::default(),
            zoom: None,
            resize: None,
            fps_adjustment: None,
            resample_filter: ResampleFilter::Bilinear,
            trust: TrustLevel::UntrustedWebContent,
            provenance: "media_editor:untrusted".to_owned(),
            device_class: DeviceClass::Desktop,
        }
    }

    /// Attaches a [`ZoomAdjustment`].
    #[must_use]
    pub const fn with_zoom(mut self, zoom: ZoomAdjustment) -> Self {
        self.zoom = Some(zoom);
        self
    }

    /// Attaches a [`ResizeSpec`].
    #[must_use]
    pub const fn with_resize(mut self, resize: ResizeSpec) -> Self {
        self.resize = Some(resize);
        self
    }

    /// Attaches an [`FpsAdjustment`].
    #[must_use]
    pub const fn with_fps(mut self, fps: FpsAdjustment) -> Self {
        self.fps_adjustment = Some(fps);
        self
    }

    /// Sets the [`ResampleFilter`] used for zoom resampling.
    #[must_use]
    pub const fn with_resample_filter(mut self, filter: ResampleFilter) -> Self {
        self.resample_filter = filter;
        self
    }

    /// Sets auxiliary [`MediaMetadata`] (such as `width`/`height` for `RawRgba`).
    #[must_use]
    pub fn with_metadata(mut self, metadata: MediaMetadata) -> Self {
        self.metadata = metadata;
        self
    }

    /// Sets the source [`TrustLevel`] preserved monotonically on the result.
    #[must_use]
    pub const fn with_trust(mut self, trust: TrustLevel) -> Self {
        self.trust = trust;
        self
    }

    /// Sets the provenance label propagated to the result and output metadata report.
    #[must_use]
    pub fn with_provenance(mut self, provenance: impl Into<String>) -> Self {
        self.provenance = provenance.into();
        self
    }

    /// Sets the [`DeviceClass`] governing external codec export fallback policy.
    #[must_use]
    pub const fn with_device_class(mut self, device_class: DeviceClass) -> Self {
        self.device_class = device_class;
        self
    }
}

impl fmt::Debug for MediaEditRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaEditRequest")
            .field("source_format", &self.source_format)
            .field("target_format", &self.target_format)
            .field("payload_bytes", &self.payload.len())
            .field("zoom", &self.zoom)
            .field("resize", &self.resize)
            .field("fps_adjustment", &self.fps_adjustment)
            .field("resample_filter", &self.resample_filter)
            .field("trust", &self.trust)
            .field("provenance", &self.provenance)
            .field("device_class", &self.device_class)
            .finish()
    }
}

/// Result returned by [`super::PostCaptureMediaEditor::edit`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaEditResult {
    /// Edited and exported output payload bytes (empty when `route` is
    /// [`ConversionRoute::RequiresDesktopConverterFallback`]).
    pub output_bytes: Vec<u8>,
    /// Source media format.
    pub source_format: MediaFormat,
    /// Target export media format.
    pub target_format: MediaFormat,
    /// Execution route taken during universal export.
    pub route: ConversionRoute,
    /// Source width in pixels prior to editing.
    pub original_width: u32,
    /// Source height in pixels prior to editing.
    pub original_height: u32,
    /// Final width in pixels after zoom/crop/resize.
    pub final_width: u32,
    /// Final height in pixels after zoom/crop/resize.
    pub final_height: u32,
    /// Original video FPS (`None` for still screenshots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_fps: Option<u8>,
    /// Final video FPS (`None` when exported as a still image).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_fps: Option<u8>,
    /// Original frame count (`1` for still screenshots).
    pub original_frame_count: u32,
    /// Final frame count after optional FPS retiming or single-frame export.
    pub final_frame_count: u32,
    /// Monotonically preserved [`TrustLevel`].
    pub trust: TrustLevel,
    /// Propagated provenance label.
    pub provenance: String,
    /// Full [`FileMetadataReport`] inspected over the exported output.
    pub metadata_report: FileMetadataReport,
}

impl MediaEditResult {
    /// Consumes this result and wraps its edited output bytes in an immutable [`TaintedValue`].
    #[must_use]
    pub fn into_tainted_bytes(self) -> TaintedValue<Vec<u8>> {
        TaintedValue::new(self.output_bytes, self.trust, self.provenance)
    }
}

impl fmt::Debug for MediaEditResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaEditResult")
            .field("source_format", &self.source_format)
            .field("target_format", &self.target_format)
            .field("route", &self.route)
            .field(
                "original_dimensions",
                &(self.original_width, self.original_height),
            )
            .field("final_dimensions", &(self.final_width, self.final_height))
            .field("original_fps", &self.original_fps)
            .field("final_fps", &self.final_fps)
            .field("original_frame_count", &self.original_frame_count)
            .field("final_frame_count", &self.final_frame_count)
            .field("output_bytes_len", &self.output_bytes.len())
            .field("trust", &self.trust)
            .field("provenance", &self.provenance)
            .finish()
    }
}

/// Errors returned by [`super::PostCaptureMediaEditor`].
#[derive(Debug, Error, Clone, PartialEq)]
pub enum MediaEditError {
    /// Underlying format decoding, encoding, or conversion failure.
    #[error(transparent)]
    Conversion(#[from] ConversionError),

    /// Source format is not a supported captured screenshot or video format.
    #[error("unsupported post-capture edit source format: {0}")]
    UnsupportedSourceFormat(MediaFormat),

    /// Requested zoom factor was non-finite or outside `0.25..=8.0`.
    #[error("invalid zoom factor {factor}: must be finite and within {min}..={max}")]
    InvalidZoomFactor {
        /// Requested zoom factor.
        factor: f32,
        /// Minimum allowed zoom factor.
        min: f32,
        /// Maximum allowed zoom factor.
        max: f32,
    },

    /// Requested crop rectangle was zero-sized or completely outside image bounds.
    #[error(
        "invalid crop rect ({x}, {y}, {width}x{height}) for {image_width}x{image_height} image"
    )]
    InvalidCropRect {
        /// Requested X offset.
        x: u32,
        /// Requested Y offset.
        y: u32,
        /// Requested crop width.
        width: u32,
        /// Requested crop height.
        height: u32,
        /// Source image width.
        image_width: u32,
        /// Source image height.
        image_height: u32,
    },

    /// Requested resize dimensions were zero or exceeded configured caps.
    #[error("invalid resize target {width}x{height}: {reason}")]
    InvalidResizeSpec {
        /// Requested target width.
        width: u32,
        /// Requested target height.
        height: u32,
        /// Explanation of why the resize target was rejected.
        reason: String,
    },

    /// Requested target FPS was outside `1..=60`.
    #[error("invalid target FPS {requested}: must be within {min}..={max}")]
    InvalidFps {
        /// Requested FPS.
        requested: u8,
        /// Minimum allowed FPS.
        min: u8,
        /// Maximum allowed FPS.
        max: u8,
    },

    /// Operation would exceed the maximum total pixel budget per frame.
    #[error("frame pixel count {actual_pixels} exceeds anti-OOM limit of {max_pixels} pixels")]
    PixelLimitExceeded {
        /// Requested pixel count.
        actual_pixels: u64,
        /// Configured maximum pixel count.
        max_pixels: u64,
    },

    /// Video container contained zero frames.
    #[error("video container contains zero frames")]
    EmptyVideoFrames,
}
