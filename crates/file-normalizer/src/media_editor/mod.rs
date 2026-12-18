#![forbid(unsafe_code)]
//! 100% Pure-Rust **Post-Capture Screenshot & Video Editing + Universal Export** pipeline.
//!
//! Operates directly on already-captured screenshots ([`MediaFormat::Png`], [`MediaFormat::Jpeg`],
//! [`MediaFormat::Webp`], [`MediaFormat::Gif`], [`MediaFormat::Ppm`], [`MediaFormat::RawRgba`])
//! and recorded video containers ([`MediaFormat::AviPng`], [`MediaFormat::PngFrameSequence`]
//! `PFS1`) — including zoomed captures — and applies:
//!
//! - **Post-capture Zoom & Crop ([`ZoomAdjustment`]):** zoom in (`1.0..=8.0`) onto a named or
//!   normalized focal anchor, zoom out (`0.25..1.0`) with clean letterboxing, or apply a strictly
//!   clamped pixel [`CropRect`].
//! - **Post-capture Dimension Resize ([`ResizeSpec`]):** Pure-Rust nearest-neighbor and bilinear
//!   RGBA resampling with [`ResizeMode::Exact`], [`ResizeMode::FitWithin`], and
//!   [`ResizeMode::Cover`] under strict anti-OOM dimension/pixel caps (`4096x4096`).
//! - **Post-capture Video FPS Retiming ([`FpsAdjustment`]):** deterministic frame resampling,
//!   duplication, and decimation for `1..=60` FPS preserving total playback duration.
//! - **Universal Export:** exports the edited screenshot or video to any supported target
//!   [`MediaFormat`] via [`BidirectionalFormatConverter`] (enforcing mobile fail-closed and
//!   desktop HITL fallback descriptors for external codecs), preserving monotonic `TrustLevel`
//!   taint and attaching a [`crate::FileMetadataReport`] for the exported output.

mod resample;
mod types;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use crate::converter::{
    BidirectionalFormatConverter, ConversionError, ConversionLimits, ConversionRequest,
    ConversionRoute, ExtractedMediaFrame, MediaFormat, decode_avi_png_for_internal,
    decode_pfs1_for_internal, decode_png_to_rgba_for_internal, encode_avi_png_for_internal,
    encode_pfs1_for_internal, encode_rgba_png_for_internal,
};
use crate::metadata::{FileMetadataInspector, MetadataInspectionConfig};

use self::resample::{apply_resize_spec, apply_zoom_adjustment, compute_retimed_schedule};

pub use self::types::{
    CropRect, FocalAnchor, FpsAdjustment, MAX_EDIT_DIMENSION, MAX_EDIT_FPS, MAX_EDIT_TOTAL_PIXELS,
    MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS, MIN_ZOOM_OUT_FACTOR, MediaEditError, MediaEditRequest,
    MediaEditResult, ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};

/// 100% Pure-Rust post-capture screenshot & video editor with universal format export and
/// automatic [`crate::FileMetadataReport`] generation.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     FocalAnchor, MediaEditRequest, MediaFormat, MediaMetadata, PostCaptureMediaEditor,
///     ResizeMode, ResizeSpec, ZoomAdjustment,
/// };
///
/// let editor = PostCaptureMediaEditor::new();
/// // 4x4 opaque red RawRgba screenshot
/// let rgba = vec![255, 0, 0, 255].repeat(16);
/// let mut meta = MediaMetadata::default();
/// meta.width = Some(4);
/// meta.height = Some(4);
///
/// let req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba)
///     .with_metadata(meta)
///     .with_zoom(ZoomAdjustment::zoom(2.0, FocalAnchor::Center))
///     .with_resize(ResizeSpec::new(8, 8, ResizeMode::Exact));
///
/// let res = editor.edit(&req).expect("post-capture edit succeeds");
/// assert_eq!((res.final_width, res.final_height), (8, 8));
/// assert_eq!(res.metadata_report.detected_format, Some(MediaFormat::Png));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostCaptureMediaEditor {
    converter: BidirectionalFormatConverter,
    inspector: FileMetadataInspector,
    max_total_pixels: u64,
}

impl Default for PostCaptureMediaEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl PostCaptureMediaEditor {
    /// Creates a new [`PostCaptureMediaEditor`] with default resource and anti-OOM limits.
    #[must_use]
    pub fn new() -> Self {
        Self {
            converter: BidirectionalFormatConverter::new(),
            inspector: FileMetadataInspector::new(),
            max_total_pixels: MAX_EDIT_TOTAL_PIXELS,
        }
    }

    /// Creates a new [`PostCaptureMediaEditor`] with custom sanitized [`ConversionLimits`].
    #[must_use]
    pub fn with_limits(limits: ConversionLimits) -> Self {
        let sanitized = limits.sanitized();
        let max_px = u64::from(sanitized.max_dimension)
            .saturating_mul(u64::from(sanitized.max_dimension))
            .min(MAX_EDIT_TOTAL_PIXELS);
        Self {
            converter: BidirectionalFormatConverter::with_limits(sanitized),
            inspector: FileMetadataInspector::new(),
            max_total_pixels: max_px,
        }
    }

    /// Configures the [`MetadataInspectionConfig`] used to inspect exported outputs.
    #[must_use]
    pub fn with_metadata_config(mut self, config: MetadataInspectionConfig) -> Self {
        self.inspector = FileMetadataInspector::with_config(config);
        self
    }

    /// Returns the active [`ConversionLimits`].
    #[must_use]
    pub const fn limits(&self) -> ConversionLimits {
        self.converter.limits()
    }

    /// Applies requested post-capture zoom/crop, resize, and/or video FPS retiming edits, exports
    /// the result to `request.target_format`, and attaches a [`crate::FileMetadataReport`].
    pub fn edit(&self, request: &MediaEditRequest) -> Result<MediaEditResult, MediaEditError> {
        let limits = self.converter.limits();
        if request.payload.len() > limits.max_input_bytes {
            return Err(MediaEditError::Conversion(ConversionError::InputTooLarge {
                actual: request.payload.len(),
                max: limits.max_input_bytes,
            }));
        }

        match request.source_format {
            MediaFormat::Png
            | MediaFormat::Jpeg
            | MediaFormat::Webp
            | MediaFormat::Gif
            | MediaFormat::Ppm
            | MediaFormat::RawRgba => self.edit_still_image(request, limits),
            MediaFormat::AviPng | MediaFormat::PngFrameSequence => self.edit_video(request, limits),
            ref other => Err(MediaEditError::UnsupportedSourceFormat(other.clone())),
        }
    }

    fn edit_still_image(
        &self,
        request: &MediaEditRequest,
        limits: ConversionLimits,
    ) -> Result<MediaEditResult, MediaEditError> {
        // 1. Decode source image to RGBA via BidirectionalFormatConverter.
        let mut decode_req = ConversionRequest::new(
            request.source_format.clone(),
            MediaFormat::RawRgba,
            request.payload.clone(),
        );
        decode_req.metadata = request.metadata.clone();
        decode_req.trust = request.trust;
        decode_req.provenance = request.provenance.clone();
        decode_req.device_class = request.device_class;

        let decoded = self.converter.convert(&decode_req)?;
        let orig_w = decoded
            .metadata
            .width
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width: 0,
                height: 0,
                reason: "decoded image missing width".to_owned(),
            })?;
        let orig_h = decoded
            .metadata
            .height
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width: orig_w,
                height: 0,
                reason: "decoded image missing height".to_owned(),
            })?;

        // 2. Apply zoom/crop and resize edits on RGBA pixels.
        let (mut cur_w, mut cur_h, mut cur_rgba) = (orig_w, orig_h, decoded.output_bytes);
        if let Some(zoom) = request.zoom {
            (cur_w, cur_h, cur_rgba) = apply_zoom_adjustment(
                cur_w,
                cur_h,
                &cur_rgba,
                zoom,
                request.resample_filter,
                limits.max_dimension,
                self.max_total_pixels,
            )?;
        }
        if let Some(resize) = request.resize {
            (cur_w, cur_h, cur_rgba) = apply_resize_spec(
                cur_w,
                cur_h,
                &cur_rgba,
                resize,
                limits.max_dimension,
                self.max_total_pixels,
            )?;
        }

        // 3. Export via BidirectionalFormatConverter.
        let mut export_meta = request.metadata.clone();
        export_meta.width = Some(cur_w);
        export_meta.height = Some(cur_h);
        if let Some(fps_adj) = request.fps_adjustment {
            if !(MIN_EDIT_FPS..=MAX_EDIT_FPS).contains(&fps_adj.target_fps) {
                return Err(MediaEditError::InvalidFps {
                    requested: fps_adj.target_fps,
                    min: MIN_EDIT_FPS,
                    max: MAX_EDIT_FPS,
                });
            }
            export_meta.fps = Some(fps_adj.target_fps);
        }

        let exported = match request.target_format {
            MediaFormat::Png
            | MediaFormat::Jpeg
            | MediaFormat::Webp
            | MediaFormat::Gif
            | MediaFormat::Ppm
            | MediaFormat::RawRgba => {
                let mut conv_req = ConversionRequest::new(
                    MediaFormat::RawRgba,
                    request.target_format.clone(),
                    cur_rgba,
                );
                conv_req.metadata = export_meta.clone();
                conv_req.trust = request.trust;
                conv_req.provenance = request.provenance.clone();
                conv_req.device_class = request.device_class;
                self.converter.convert(&conv_req)?
            }
            _ => {
                // Encode to PNG first so video containers (AviPng/PFS1) or external codecs
                // (MP4/WebM) route cleanly through BidirectionalFormatConverter.
                let png_bytes = encode_rgba_png_for_internal(cur_w, cur_h, &cur_rgba, limits)?;
                let mut conv_req = ConversionRequest::new(
                    MediaFormat::Png,
                    request.target_format.clone(),
                    png_bytes,
                );
                conv_req.metadata = export_meta.clone();
                conv_req.trust = request.trust;
                conv_req.provenance = request.provenance.clone();
                conv_req.device_class = request.device_class;
                self.converter.convert(&conv_req)?
            }
        };

        let final_fps = match request.target_format {
            MediaFormat::AviPng | MediaFormat::PngFrameSequence => exported.metadata.fps,
            _ => None,
        };

        let metadata_report = self.inspector.inspect_with_format(
            &exported.output_bytes,
            Some(&request.target_format),
            exported.metadata.filename.as_deref(),
            Some(&exported.metadata),
            exported.trust,
            exported.provenance.clone(),
        );

        Ok(MediaEditResult {
            output_bytes: exported.output_bytes,
            source_format: request.source_format.clone(),
            target_format: request.target_format.clone(),
            route: exported.route,
            original_width: orig_w,
            original_height: orig_h,
            final_width: cur_w,
            final_height: cur_h,
            original_fps: None,
            final_fps,
            original_frame_count: 1,
            final_frame_count: 1,
            trust: exported.trust,
            provenance: exported.provenance,
            metadata_report,
        })
    }

    fn edit_video(
        &self,
        request: &MediaEditRequest,
        limits: ConversionLimits,
    ) -> Result<MediaEditResult, MediaEditError> {
        let parsed = match request.source_format {
            MediaFormat::PngFrameSequence => decode_pfs1_for_internal(&request.payload, limits)?,
            MediaFormat::AviPng => decode_avi_png_for_internal(&request.payload, limits)?,
            ref other => return Err(MediaEditError::UnsupportedSourceFormat(other.clone())),
        };

        if parsed.frames.is_empty() {
            return Err(MediaEditError::EmptyVideoFrames);
        }

        let orig_w = parsed.width;
        let orig_h = parsed.height;
        let orig_fps = parsed.fps;
        let orig_frame_count = u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX);

        // 1. Compute retimed timeline schedule first so decimated frames are never resampled.
        let (final_fps, schedule) = if let Some(fps_adj) = request.fps_adjustment {
            let sched =
                compute_retimed_schedule(&parsed.frames, orig_fps, fps_adj, limits.max_frames)?;
            (fps_adj.target_fps, sched)
        } else {
            let sched = parsed
                .frames
                .iter()
                .enumerate()
                .map(|(i, f)| (i, f.timestamp_ms, f.duration_ms))
                .collect();
            (orig_fps, sched)
        };

        // 2. Edit each referenced unique source frame once (zoom/crop + resize).
        let needs_pixel_edit = request.zoom.is_some() || request.resize.is_some();
        let mut edited_cache: HashMap<usize, (u32, u32, Vec<u8>)> = HashMap::new();
        let mut final_w = orig_w;
        let mut final_h = orig_h;

        let mut edited_frames = Vec::with_capacity(schedule.len());
        for (src_idx, timestamp_ms, duration_ms) in schedule {
            let src_frame = &parsed.frames[src_idx];
            let (fw, fh, png_bytes) = if needs_pixel_edit {
                if let Some(cached) = edited_cache.get(&src_idx) {
                    cached.clone()
                } else {
                    let (mut w, mut h, mut rgba) =
                        decode_png_to_rgba_for_internal(&src_frame.png_bytes, limits)?;
                    if let Some(zoom) = request.zoom {
                        (w, h, rgba) = apply_zoom_adjustment(
                            w,
                            h,
                            &rgba,
                            zoom,
                            request.resample_filter,
                            limits.max_dimension,
                            self.max_total_pixels,
                        )?;
                    }
                    if let Some(resize) = request.resize {
                        (w, h, rgba) = apply_resize_spec(
                            w,
                            h,
                            &rgba,
                            resize,
                            limits.max_dimension,
                            self.max_total_pixels,
                        )?;
                    }
                    let encoded = encode_rgba_png_for_internal(w, h, &rgba, limits)?;
                    edited_cache.insert(src_idx, (w, h, encoded.clone()));
                    (w, h, encoded)
                }
            } else {
                (
                    src_frame.width,
                    src_frame.height,
                    src_frame.png_bytes.clone(),
                )
            };

            final_w = fw;
            final_h = fh;
            edited_frames.push(ExtractedMediaFrame {
                timestamp_ms,
                duration_ms,
                semantic_root_hash: src_frame.semantic_root_hash,
                pixel_hash: src_frame.pixel_hash,
                width: fw,
                height: fh,
                som_marker_count: src_frame.som_marker_count,
                png_bytes,
            });
        }

        // 3. Export edited video to target format.
        let mut out_meta = request.metadata.clone();
        out_meta.width = Some(final_w);
        out_meta.height = Some(final_h);
        out_meta.fps = Some(final_fps);

        let (output_bytes, route, final_frame_count, out_fps) = match request.target_format {
            MediaFormat::AviPng => {
                let bytes = encode_avi_png_for_internal(
                    final_w,
                    final_h,
                    final_fps,
                    &edited_frames,
                    limits,
                )?;
                let count = u32::try_from(edited_frames.len()).unwrap_or(u32::MAX);
                (
                    bytes,
                    ConversionRoute::PureRustInProcess,
                    count,
                    Some(final_fps),
                )
            }
            MediaFormat::PngFrameSequence => {
                let bytes = encode_pfs1_for_internal(
                    final_w,
                    final_h,
                    final_fps,
                    0,
                    &edited_frames,
                    limits,
                )?;
                let count = u32::try_from(edited_frames.len()).unwrap_or(u32::MAX);
                (
                    bytes,
                    ConversionRoute::PureRustInProcess,
                    count,
                    Some(final_fps),
                )
            }
            MediaFormat::Png => {
                let first = edited_frames
                    .into_iter()
                    .next()
                    .ok_or(MediaEditError::EmptyVideoFrames)?;
                (first.png_bytes, ConversionRoute::PureRustInProcess, 1, None)
            }
            MediaFormat::Ppm
            | MediaFormat::RawRgba
            | MediaFormat::Jpeg
            | MediaFormat::Webp
            | MediaFormat::Gif => {
                let first = edited_frames
                    .into_iter()
                    .next()
                    .ok_or(MediaEditError::EmptyVideoFrames)?;
                let mut conv_req = ConversionRequest::new(
                    MediaFormat::Png,
                    request.target_format.clone(),
                    first.png_bytes,
                );
                conv_req.metadata = out_meta.clone();
                conv_req.trust = request.trust;
                conv_req.provenance = request.provenance.clone();
                conv_req.device_class = request.device_class;
                let res = self.converter.convert(&conv_req)?;
                (res.output_bytes, res.route, 1, None)
            }
            _ => {
                // External codec (e.g. mp4, webm): delegate to BidirectionalFormatConverter
                // so Phone/Tablet fail closed and Desktop returns a safe HITL fallback descriptor.
                let intermediate_avi = encode_avi_png_for_internal(
                    final_w,
                    final_h,
                    final_fps,
                    &edited_frames,
                    limits,
                )?;
                let mut conv_req = ConversionRequest::new(
                    MediaFormat::AviPng,
                    request.target_format.clone(),
                    intermediate_avi,
                );
                conv_req.metadata = out_meta.clone();
                conv_req.trust = request.trust;
                conv_req.provenance = request.provenance.clone();
                conv_req.device_class = request.device_class;
                let res = self.converter.convert(&conv_req)?;
                let count = u32::try_from(edited_frames.len()).unwrap_or(u32::MAX);
                (res.output_bytes, res.route, count, Some(final_fps))
            }
        };

        out_meta.frame_count = Some(final_frame_count);
        let metadata_report = self.inspector.inspect_with_format(
            &output_bytes,
            Some(&request.target_format),
            out_meta.filename.as_deref(),
            Some(&out_meta),
            request.trust,
            request.provenance.clone(),
        );

        Ok(MediaEditResult {
            output_bytes,
            source_format: request.source_format.clone(),
            target_format: request.target_format.clone(),
            route,
            original_width: orig_w,
            original_height: orig_h,
            final_width: final_w,
            final_height: final_h,
            original_fps: Some(orig_fps),
            final_fps: out_fps,
            original_frame_count: orig_frame_count,
            final_frame_count,
            trust: request.trust,
            provenance: request.provenance.clone(),
            metadata_report,
        })
    }
}
