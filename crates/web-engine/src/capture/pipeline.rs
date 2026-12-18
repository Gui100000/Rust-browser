use crate::backend::SetOfMarkOverlay;
use crate::render::{CpuSoftwareRenderer, RenderMode, encode_rgba_png};
use crate::semantic::SemanticGraph;

use super::{
    CaptureError, CaptureQuality, GranularScreenshotResult, MAX_CAPTURE_DIMENSION,
    MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE, MIN_CAPTURE_ZOOM_SCALE, PixelCropRect,
    ResolvedCaptureGeometry,
};

/// Validates that `(width, height)` are non-zero and within hard OOM safety caps.
pub(crate) const fn validate_dimensions(width: u32, height: u32) -> Result<(), CaptureError> {
    if width == 0 || height == 0 {
        return Err(CaptureError::InvalidDimensions { width, height });
    }
    let total_pixels = (width as u64) * (height as u64);
    if width > MAX_CAPTURE_DIMENSION
        || height > MAX_CAPTURE_DIMENSION
        || total_pixels > MAX_CAPTURE_TOTAL_PIXELS
    {
        return Err(CaptureError::DimensionsExceedLimit {
            width,
            height,
            max_dimension: MAX_CAPTURE_DIMENSION,
            max_pixels: MAX_CAPTURE_TOTAL_PIXELS,
        });
    }
    Ok(())
}

/// Pure-Rust RGBA8 crop + nearest-neighbor zoom + quality scaling/quantization.
///
/// Maps each destination pixel `(ox, oy)` directly to its source pixel inside `crop_rect` without
/// allocating an intermediate zoomed buffer.
pub fn crop_and_zoom_rgba(
    src_rgba: &[u8],
    src_width: u32,
    src_height: u32,
    crop_rect: PixelCropRect,
    zoom_scale: u8,
    quality: CaptureQuality,
) -> Result<(u32, u32, Vec<u8>), CaptureError> {
    validate_dimensions(src_width, src_height)?;
    if !(MIN_CAPTURE_ZOOM_SCALE..=MAX_CAPTURE_ZOOM_SCALE).contains(&zoom_scale) {
        return Err(CaptureError::InvalidZoomScale {
            requested: zoom_scale,
            min: MIN_CAPTURE_ZOOM_SCALE,
            max: MAX_CAPTURE_ZOOM_SCALE,
        });
    }
    let crop = crop_rect.validate_within(src_width, src_height)?;

    let expected_src_len = (src_width as usize)
        .saturating_mul(src_height as usize)
        .saturating_mul(4);
    if src_rgba.len() < expected_src_len {
        return Err(CaptureError::InvalidDimensions {
            width: src_width,
            height: src_height,
        });
    }

    let zoomed_w_u64 = u64::from(crop.width).saturating_mul(u64::from(zoom_scale));
    let zoomed_h_u64 = u64::from(crop.height).saturating_mul(u64::from(zoom_scale));
    if zoomed_w_u64 > u64::from(MAX_CAPTURE_DIMENSION)
        || zoomed_h_u64 > u64::from(MAX_CAPTURE_DIMENSION)
        || zoomed_w_u64.saturating_mul(zoomed_h_u64) > MAX_CAPTURE_TOTAL_PIXELS
    {
        return Err(CaptureError::DimensionsExceedLimit {
            width: u32::try_from(zoomed_w_u64).unwrap_or(u32::MAX),
            height: u32::try_from(zoomed_h_u64).unwrap_or(u32::MAX),
            max_dimension: MAX_CAPTURE_DIMENSION,
            max_pixels: MAX_CAPTURE_TOTAL_PIXELS,
        });
    }

    let (out_w, out_h) = quality.apply_dimensions(zoomed_w_u64 as u32, zoomed_h_u64 as u32);
    validate_dimensions(out_w, out_h)?;

    let mask = quality.channel_mask();
    let out_len = (out_w as usize)
        .saturating_mul(out_h as usize)
        .saturating_mul(4);
    let mut out = vec![0u8; out_len];

    let src_stride = (src_width as usize) * 4;
    let dst_stride = (out_w as usize) * 4;

    for oy in 0..out_h {
        let sy = crop.y + ((u64::from(oy) * u64::from(crop.height)) / u64::from(out_h)) as u32;
        let src_row = (sy as usize) * src_stride;
        let dst_row = (oy as usize) * dst_stride;

        for ox in 0..out_w {
            let sx = crop.x + ((u64::from(ox) * u64::from(crop.width)) / u64::from(out_w)) as u32;
            let sidx = src_row + (sx as usize) * 4;
            let didx = dst_row + (ox as usize) * 4;

            out[didx] = src_rgba[sidx] & mask;
            out[didx + 1] = src_rgba[sidx + 1] & mask;
            out[didx + 2] = src_rgba[sidx + 2] & mask;
            out[didx + 3] = src_rgba[sidx + 3];
        }
    }

    Ok((out_w, out_h, out))
}

/// Renders a granular screenshot from `graph` and optional `som` overlay using `geometry` and
/// [`CpuSoftwareRenderer`], applying RGBA crop, zoom, quality policy, and Pure-Rust PNG encoding.
pub fn render_granular_screenshot(
    renderer: &CpuSoftwareRenderer,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    geometry: &ResolvedCaptureGeometry,
) -> Result<GranularScreenshotResult, CaptureError> {
    render_granular_screenshot_with_scroll(renderer, graph, som, geometry, 0.0, 0.0, 1.0)
}

/// Renders a granular screenshot from `graph` and optional `som` overlay using `geometry` and
/// [`CpuSoftwareRenderer`], translating node coordinates by `(scroll_x, scroll_y)` and scaling by
/// `viewport_zoom` before applying RGBA crop, zoom, quality policy, and Pure-Rust PNG encoding.
pub fn render_granular_screenshot_with_scroll(
    renderer: &CpuSoftwareRenderer,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    geometry: &ResolvedCaptureGeometry,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> Result<GranularScreenshotResult, CaptureError> {
    let (vw, vh, rgba, som_marker_count) = renderer.rasterize_rgba_with_scroll(
        graph,
        som,
        geometry.viewport,
        scroll_x,
        scroll_y,
        viewport_zoom,
    );
    let (out_w, out_h, processed_rgba) = crop_and_zoom_rgba(
        &rgba,
        vw,
        vh,
        geometry.crop_rect,
        geometry.zoom_scale,
        geometry.quality,
    )?;
    let png_bytes = encode_rgba_png(out_w, out_h, &processed_rgba);

    Ok(GranularScreenshotResult {
        width: out_w,
        height: out_h,
        viewport_width: vw,
        viewport_height: vh,
        device_profile: geometry.device_profile,
        orientation: geometry.orientation,
        aspect_ratio: geometry.aspect_ratio,
        applied_crop: geometry.crop_rect,
        zoom_scale: geometry.zoom_scale,
        quality: geometry.quality,
        mode_used: RenderMode::CpuSoftware,
        som_marker_count,
        png_bytes,
    })
}
