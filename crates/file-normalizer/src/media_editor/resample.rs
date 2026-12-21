use fast_image_resize::images::{Image, ImageRef};
use fast_image_resize::{FilterType, MulDiv, PixelType, ResizeAlg, ResizeOptions, Resizer};

use crate::converter::{ConversionError, ExtractedMediaFrame};

use super::types::{
    CropRect, FocalAnchor, FpsAdjustment, MAX_EDIT_FPS, MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS,
    MIN_ZOOM_OUT_FACTOR, MediaEditError, ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};

/// Validates that `width x height` fits within `max_dim` and `max_total_pixels` and returns the
/// exact RGBA byte count (`width * height * 4`).
pub(super) fn checked_rgba_len(
    width: u32,
    height: u32,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<usize, MediaEditError> {
    if width == 0 || height == 0 || width > max_dim || height > max_dim {
        return Err(MediaEditError::InvalidResizeSpec {
            width,
            height,
            reason: format!("dimensions must be within 1..={max_dim}"),
        });
    }
    let total_pixels = u64::from(width).saturating_mul(u64::from(height));
    if total_pixels > max_total_pixels {
        return Err(MediaEditError::PixelLimitExceeded {
            actual_pixels: total_pixels,
            max_pixels: max_total_pixels,
        });
    }
    usize::try_from(total_pixels.saturating_mul(4)).map_err(|_| {
        MediaEditError::PixelLimitExceeded {
            actual_pixels: total_pixels,
            max_pixels: max_total_pixels,
        }
    })
}

/// Extracts a sub-rectangle `(x, y, crop_w, crop_h)` from an RGBA buffer.
pub(super) fn crop_rgba(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    rect: CropRect,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<(u32, u32, Vec<u8>), MediaEditError> {
    if rect.width == 0 || rect.height == 0 || rect.x >= src_w || rect.y >= src_h {
        return Err(MediaEditError::InvalidCropRect {
            x: rect.x,
            y: rect.y,
            width: rect.width,
            height: rect.height,
            image_width: src_w,
            image_height: src_h,
        });
    }
    let clamped_w = rect.width.min(src_w.saturating_sub(rect.x));
    let clamped_h = rect.height.min(src_h.saturating_sub(rect.y));
    let out_len = checked_rgba_len(clamped_w, clamped_h, max_dim, max_total_pixels)?;

    let mut out = Vec::with_capacity(out_len);
    let src_stride = (src_w as usize).saturating_mul(4);
    let dst_row_bytes = (clamped_w as usize).saturating_mul(4);
    let x_byte_off = (rect.x as usize).saturating_mul(4);

    for row in 0..(clamped_h as usize) {
        let src_row_start = (rect.y as usize + row)
            .saturating_mul(src_stride)
            .saturating_add(x_byte_off);
        let src_row_end = src_row_start.saturating_add(dst_row_bytes);
        if let Some(slice) = rgba.get(src_row_start..src_row_end) {
            out.extend_from_slice(slice);
        } else {
            return Err(MediaEditError::Conversion(ConversionError::MalformedInput(
                "RGBA source buffer shorter than declared dimensions".to_owned(),
            )));
        }
    }
    Ok((clamped_w, clamped_h, out))
}

/// Maps [`ResampleFilter`] to the corresponding `fast_image_resize` [`ResizeAlg`].
const fn to_resize_alg(filter: ResampleFilter) -> ResizeAlg {
    match filter {
        ResampleFilter::NearestNeighbor => ResizeAlg::Nearest,
        ResampleFilter::Bilinear => ResizeAlg::Convolution(FilterType::Bilinear),
        ResampleFilter::CatmullRom => ResizeAlg::Convolution(FilterType::CatmullRom),
        ResampleFilter::Lanczos3 => ResizeAlg::Convolution(FilterType::Lanczos3),
    }
}

/// Resamples an RGBA buffer from `src_w x src_h` to `dst_w x dst_h` using Pure-Rust SIMD
/// acceleration via `fast_image_resize`, applying premultiplied alpha ([`MulDiv`]) for
/// non-nearest convolution filters so transparent edges do not bleed dark halos.
#[allow(clippy::too_many_arguments)]
pub(super) fn resample_rgba(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    dst_w: u32,
    dst_h: u32,
    filter: ResampleFilter,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<Vec<u8>, MediaEditError> {
    let expected_src = checked_rgba_len(src_w, src_h, max_dim, max_total_pixels)?;
    if rgba.len() != expected_src {
        return Err(MediaEditError::Conversion(ConversionError::MalformedInput(
            format!(
                "RGBA buffer length {} does not match {}x{}x4 ({expected_src})",
                rgba.len(),
                src_w,
                src_h
            ),
        )));
    }
    let out_len = checked_rgba_len(dst_w, dst_h, max_dim, max_total_pixels)?;
    if src_w == dst_w && src_h == dst_h {
        return Ok(rgba.to_vec());
    }

    let src_image = ImageRef::new(src_w, src_h, rgba, PixelType::U8x4).map_err(|err| {
        MediaEditError::Conversion(ConversionError::MalformedInput(format!(
            "invalid source RGBA image view ({src_w}x{src_h}): {err}"
        )))
    })?;
    let mut dst_image = Image::from_vec_u8(dst_w, dst_h, vec![0u8; out_len], PixelType::U8x4)
        .map_err(|err| {
            MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                "invalid destination RGBA image buffer ({dst_w}x{dst_h}): {err}"
            )))
        })?;

    let alg = to_resize_alg(filter);
    let options = ResizeOptions::new().resize_alg(alg).use_alpha(false);
    let mut resizer = Resizer::new();

    if matches!(filter, ResampleFilter::NearestNeighbor) {
        resizer
            .resize(&src_image, &mut dst_image, &options)
            .map_err(|err| {
                MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                    "nearest-neighbor RGBA resize failed: {err}"
                )))
            })?;
    } else {
        let alpha_mul_div = MulDiv::default();
        let mut premultiplied_src =
            Image::from_vec_u8(src_w, src_h, vec![0u8; expected_src], PixelType::U8x4).map_err(
                |err| {
                    MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                        "invalid premultiplied source RGBA buffer ({src_w}x{src_h}): {err}"
                    )))
                },
            )?;
        alpha_mul_div
            .multiply_alpha(&src_image, &mut premultiplied_src)
            .map_err(|err| {
                MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                    "failed to premultiply source RGBA alpha: {err}"
                )))
            })?;
        resizer
            .resize(&premultiplied_src, &mut dst_image, &options)
            .map_err(|err| {
                MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                    "SIMD RGBA convolution resize failed: {err}"
                )))
            })?;
        alpha_mul_div
            .divide_alpha_inplace(&mut dst_image)
            .map_err(|err| {
                MediaEditError::Conversion(ConversionError::MalformedInput(format!(
                    "failed to un-premultiply resized RGBA alpha: {err}"
                )))
            })?;
    }

    Ok(dst_image.into_vec())
}

/// Applies a [`ZoomAdjustment`] (zoom-in, zoom-out with letterboxing, or explicit pixel crop).
pub(super) fn apply_zoom_adjustment(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    zoom: ZoomAdjustment,
    filter: ResampleFilter,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<(u32, u32, Vec<u8>), MediaEditError> {
    match zoom {
        ZoomAdjustment::Crop(rect) => {
            crop_rgba(src_w, src_h, rgba, rect, max_dim, max_total_pixels)
        }
        ZoomAdjustment::Zoom {
            factor,
            focal,
            background_rgba,
        } => {
            if !factor.is_finite() || !(MIN_ZOOM_OUT_FACTOR..=MAX_ZOOM_IN_FACTOR).contains(&factor)
            {
                return Err(MediaEditError::InvalidZoomFactor {
                    factor,
                    min: MIN_ZOOM_OUT_FACTOR,
                    max: MAX_ZOOM_IN_FACTOR,
                });
            }
            if (factor - 1.0).abs() < f32::EPSILON {
                return Ok((src_w, src_h, rgba.to_vec()));
            }
            if factor > 1.0 {
                zoom_in(
                    src_w,
                    src_h,
                    rgba,
                    factor,
                    focal,
                    filter,
                    max_dim,
                    max_total_pixels,
                )
            } else {
                zoom_out(
                    src_w,
                    src_h,
                    rgba,
                    factor,
                    focal,
                    background_rgba,
                    filter,
                    max_dim,
                    max_total_pixels,
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn zoom_in(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    factor: f32,
    focal: FocalAnchor,
    filter: ResampleFilter,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<(u32, u32, Vec<u8>), MediaEditError> {
    let (fx, fy) = focal.normalized_coords();
    let crop_w = ((src_w as f32) / factor).round().clamp(1.0, src_w as f32) as u32;
    let crop_h = ((src_h as f32) / factor).round().clamp(1.0, src_h as f32) as u32;

    let max_x = src_w.saturating_sub(crop_w);
    let max_y = src_h.saturating_sub(crop_h);
    let center_x = fx * (src_w as f32);
    let center_y = fy * (src_h as f32);
    let x = (center_x - (crop_w as f32) / 2.0)
        .round()
        .clamp(0.0, max_x as f32) as u32;
    let y = (center_y - (crop_h as f32) / 2.0)
        .round()
        .clamp(0.0, max_y as f32) as u32;

    let (cw, ch, cropped) = crop_rgba(
        src_w,
        src_h,
        rgba,
        CropRect::new(x, y, crop_w, crop_h),
        max_dim,
        max_total_pixels,
    )?;
    let zoomed = resample_rgba(
        cw,
        ch,
        &cropped,
        src_w,
        src_h,
        filter,
        max_dim,
        max_total_pixels,
    )?;
    Ok((src_w, src_h, zoomed))
}

#[allow(clippy::too_many_arguments)]
fn zoom_out(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    factor: f32,
    focal: FocalAnchor,
    background_rgba: [u8; 4],
    filter: ResampleFilter,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<(u32, u32, Vec<u8>), MediaEditError> {
    let (fx, fy) = focal.normalized_coords();
    let scaled_w = ((src_w as f32) * factor).round().clamp(1.0, src_w as f32) as u32;
    let scaled_h = ((src_h as f32) * factor).round().clamp(1.0, src_h as f32) as u32;

    let scaled = resample_rgba(
        src_w,
        src_h,
        rgba,
        scaled_w,
        scaled_h,
        filter,
        max_dim,
        max_total_pixels,
    )?;

    let out_len = checked_rgba_len(src_w, src_h, max_dim, max_total_pixels)?;
    let mut canvas = Vec::with_capacity(out_len);
    for _ in 0..(out_len / 4) {
        canvas.extend_from_slice(&background_rgba);
    }

    let max_x = src_w.saturating_sub(scaled_w);
    let max_y = src_h.saturating_sub(scaled_h);
    let off_x = ((max_x as f32) * fx).round().clamp(0.0, max_x as f32) as usize;
    let off_y = ((max_y as f32) * fy).round().clamp(0.0, max_y as f32) as usize;

    let dst_stride = (src_w as usize) * 4;
    let src_stride = (scaled_w as usize) * 4;
    for row in 0..(scaled_h as usize) {
        let dst_start = (off_y + row) * dst_stride + off_x * 4;
        let src_start = row * src_stride;
        canvas[dst_start..dst_start + src_stride]
            .copy_from_slice(&scaled[src_start..src_start + src_stride]);
    }
    Ok((src_w, src_h, canvas))
}

/// Applies a [`ResizeSpec`] (`Exact`, `FitWithin`, or `Cover`) with strict anti-OOM caps.
pub(super) fn apply_resize_spec(
    src_w: u32,
    src_h: u32,
    rgba: &[u8],
    spec: ResizeSpec,
    max_dim: u32,
    max_total_pixels: u64,
) -> Result<(u32, u32, Vec<u8>), MediaEditError> {
    checked_rgba_len(spec.width, spec.height, max_dim, max_total_pixels)?;

    match spec.mode {
        ResizeMode::Exact => {
            let out = resample_rgba(
                src_w,
                src_h,
                rgba,
                spec.width,
                spec.height,
                spec.filter,
                max_dim,
                max_total_pixels,
            )?;
            Ok((spec.width, spec.height, out))
        }
        ResizeMode::FitWithin => {
            let scale_x = f64::from(spec.width) / f64::from(src_w);
            let scale_y = f64::from(spec.height) / f64::from(src_h);
            let scale = scale_x.min(scale_y);
            let dst_w = (f64::from(src_w) * scale)
                .round()
                .clamp(1.0, f64::from(spec.width)) as u32;
            let dst_h = (f64::from(src_h) * scale)
                .round()
                .clamp(1.0, f64::from(spec.height)) as u32;
            let out = resample_rgba(
                src_w,
                src_h,
                rgba,
                dst_w,
                dst_h,
                spec.filter,
                max_dim,
                max_total_pixels,
            )?;
            Ok((dst_w, dst_h, out))
        }
        ResizeMode::Cover => {
            let src_ratio = f64::from(src_w) / f64::from(src_h);
            let dst_ratio = f64::from(spec.width) / f64::from(spec.height);

            let (crop_w, crop_h) = if src_ratio > dst_ratio {
                let cw = (f64::from(src_h) * dst_ratio)
                    .round()
                    .clamp(1.0, f64::from(src_w)) as u32;
                (cw, src_h)
            } else {
                let ch = (f64::from(src_w) / dst_ratio)
                    .round()
                    .clamp(1.0, f64::from(src_h)) as u32;
                (src_w, ch)
            };

            let x = src_w.saturating_sub(crop_w) / 2;
            let y = src_h.saturating_sub(crop_h) / 2;
            let (cw, ch, cropped) = crop_rgba(
                src_w,
                src_h,
                rgba,
                CropRect::new(x, y, crop_w, crop_h),
                max_dim,
                max_total_pixels,
            )?;
            let out = resample_rgba(
                cw,
                ch,
                &cropped,
                spec.width,
                spec.height,
                spec.filter,
                max_dim,
                max_total_pixels,
            )?;
            Ok((spec.width, spec.height, out))
        }
    }
}

/// Computes deterministic `(source_frame_index, timestamp_ms, duration_ms)` schedule for video
/// FPS retiming.
pub(super) fn compute_retimed_schedule(
    frames: &[ExtractedMediaFrame],
    original_fps: u8,
    adjustment: FpsAdjustment,
    max_frames: usize,
) -> Result<Vec<(usize, u64, u64)>, MediaEditError> {
    if frames.is_empty() {
        return Err(MediaEditError::EmptyVideoFrames);
    }
    if !(MIN_EDIT_FPS..=MAX_EDIT_FPS).contains(&adjustment.target_fps) {
        return Err(MediaEditError::InvalidFps {
            requested: adjustment.target_fps,
            min: MIN_EDIT_FPS,
            max: MAX_EDIT_FPS,
        });
    }

    let target_fps = u64::from(adjustment.target_fps);
    let frame_duration_ms = (1_000u64 / target_fps).max(1);

    if !adjustment.preserve_duration {
        return Ok((0..frames.len())
            .map(|idx| {
                (
                    idx,
                    (idx as u64).saturating_mul(frame_duration_ms),
                    frame_duration_ms,
                )
            })
            .collect());
    }

    let orig_fps = u64::from(original_fps.max(1));
    let summed_duration: u64 = frames
        .iter()
        .map(|f| f.duration_ms)
        .fold(0u64, u64::saturating_add);
    let total_duration_ms = if summed_duration > 0 {
        summed_duration
    } else {
        (frames.len() as u64)
            .saturating_mul(1_000)
            .checked_div(orig_fps)
            .unwrap_or(1_000)
            .max(1)
    };

    let target_count_u64 = total_duration_ms
        .saturating_mul(target_fps)
        .saturating_add(500)
        / 1_000;
    let target_count = usize::try_from(target_count_u64.max(1)).unwrap_or(usize::MAX);
    if target_count > max_frames {
        return Err(MediaEditError::Conversion(
            ConversionError::FrameLimitExceeded {
                actual: target_count,
                max: max_frames,
            },
        ));
    }

    let src_len = frames.len();
    let mut schedule = Vec::with_capacity(target_count);
    for out_idx in 0..target_count {
        let src_idx = ((out_idx as u128) * (src_len as u128) / (target_count as u128)) as usize;
        let clamped_src = src_idx.min(src_len - 1);
        schedule.push((
            clamped_src,
            (out_idx as u64).saturating_mul(frame_duration_ms),
            frame_duration_ms,
        ));
    }
    Ok(schedule)
}
