//! Shared Pure-Rust helpers for full-page height sizing and viewport-sized region cropping.

use crate::capture::{
    CaptureError, CaptureQuality, MAX_CAPTURE_DIMENSION, PixelCropRect, crop_and_zoom_rgba,
};
use crate::layout::LayoutViewport;
use crate::render::{CpuSoftwareRenderer, RenderMode, RenderedFrame, encode_rgba_png};
use crate::semantic::SemanticGraph;

use super::{MAX_VIEWPORT_ZOOM, MIN_VIEWPORT_ZOOM, SetOfMarkOverlay};

/// Computes the bounded full-page capture height in pixels for `graph` at `viewport_zoom`,
/// expanding vertically to cover finite semantic node bounds and clamping to
/// `min_height.clamp(1, MAX_CAPTURE_DIMENSION)..=MAX_CAPTURE_DIMENSION`.
#[must_use]
pub(super) fn compute_full_page_height(
    graph: &SemanticGraph,
    min_height: u32,
    viewport_zoom: f32,
) -> u32 {
    let clamped_min = min_height.clamp(1, MAX_CAPTURE_DIMENSION);
    let zoom = if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
        viewport_zoom.clamp(MIN_VIEWPORT_ZOOM, MAX_VIEWPORT_ZOOM)
    } else {
        1.0
    };
    let mut max_bottom = clamped_min as f32;
    for node in graph.nodes.values() {
        if let Some(bbox) = node.bounds {
            let bottom = (bbox.y + bbox.height) * zoom;
            if bottom.is_finite() && bottom > max_bottom {
                max_bottom = bottom;
            }
        }
    }
    let ceil_bottom = max_bottom.ceil();
    if !ceil_bottom.is_finite() || ceil_bottom <= clamped_min as f32 {
        clamped_min
    } else if ceil_bottom >= MAX_CAPTURE_DIMENSION as f32 {
        MAX_CAPTURE_DIMENSION
    } else {
        (ceil_bottom as u32).clamp(clamped_min, MAX_CAPTURE_DIMENSION)
    }
}

/// Renders `graph` at `viewport`, validates and crops `crop_rect` via [`crop_and_zoom_rgba`],
/// and encodes the cropped RGBA8 pixels as a PNG [`RenderedFrame`].
pub(super) fn render_region_png_with_scroll(
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    crop_rect: PixelCropRect,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> Result<RenderedFrame, CaptureError> {
    let sanitized = viewport.sanitized();
    let clamped_w = sanitized.width.clamp(1, MAX_CAPTURE_DIMENSION);
    let clamped_h = sanitized.height.clamp(1, MAX_CAPTURE_DIMENSION);
    let validated_crop = crop_rect.validate_within(clamped_w, clamped_h)?;

    let (vw, vh, rgba, som_marker_count) = CpuSoftwareRenderer::new().rasterize_rgba_with_scroll(
        graph,
        som,
        sanitized,
        scroll_x,
        scroll_y,
        viewport_zoom,
    );
    let (out_w, out_h, cropped_rgba) =
        crop_and_zoom_rgba(&rgba, vw, vh, validated_crop, 1, CaptureQuality::Lossless)?;
    let png_bytes = encode_rgba_png(out_w, out_h, &cropped_rgba);

    Ok(RenderedFrame {
        width: out_w,
        height: out_h,
        mode_used: RenderMode::CpuSoftware,
        png_bytes,
        som_marker_count,
    })
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use crate::backend::{
        AsyncWebEngineBackend, PureRustWebEngine, SyncToAsyncEngine, WebEngineBackend,
    };
    use crate::capture::{CaptureError, MAX_CAPTURE_DIMENSION, PixelCropRect};
    use crate::render::RenderMode;

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = pin!(fut);
        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(out) => return out,
                Poll::Pending => std::thread::yield_now(),
            }
        }
    }

    #[test]
    fn pure_rust_and_sync_to_async_honor_sized_viewport_region_and_full_page() {
        let mut engine = PureRustWebEngine::new();
        engine.set_viewport(1280, 720);
        engine.load_html(
            "https://example.org/sized",
            r#"<html><body>
                <div style="width: 500px; height: 1500px;">
                    <button style="width: 120px; height: 40px;">Action</button>
                </div>
            </body></html>"#,
        );

        let sync_frame = engine
            .render_viewport_png_for_size(640, 360, true)
            .expect("sync sized render");
        assert_eq!((sync_frame.width, sync_frame.height), (640, 360));
        assert_eq!(engine.viewport_dimensions(), (1280, 720));

        let sync_som = engine.capture_set_of_mark_for_size(640, 360);
        assert_eq!(
            (sync_som.viewport_width, sync_som.viewport_height),
            (640, 360)
        );

        let sync_crop = engine
            .render_region_png_for_size(640, 360, PixelCropRect::new(10, 20, 180, 90), false)
            .expect("sync region crop");
        assert_eq!((sync_crop.width, sync_crop.height), (180, 90));

        let oob = engine.render_region_png_for_size(
            640,
            360,
            PixelCropRect::new(600, 20, 100, 90),
            false,
        );
        assert!(matches!(oob, Err(CaptureError::CropOutOfBounds { .. })));

        let sync_full_h = engine.full_page_height_for_width(640, 360);
        assert!((1500..=MAX_CAPTURE_DIMENSION).contains(&sync_full_h));

        let async_engine = SyncToAsyncEngine::new(engine);
        let async_frame =
            block_on(async_engine.render_viewport_png_for_size(RenderMode::Auto, 640, 360, true))
                .expect("async sized render");
        assert_eq!((async_frame.width, async_frame.height), (640, 360));
        assert_eq!(async_frame.png_bytes, sync_frame.png_bytes);

        let async_som = block_on(async_engine.capture_set_of_mark_for_size(640, 360));
        assert_eq!(
            (async_som.viewport_width, async_som.viewport_height),
            (640, 360)
        );
        assert_eq!(async_som.items.len(), sync_som.items.len());

        let async_crop = block_on(async_engine.render_region_png_for_size(
            RenderMode::Auto,
            640,
            360,
            PixelCropRect::new(10, 20, 180, 90),
            false,
        ))
        .expect("async region crop");
        assert_eq!((async_crop.width, async_crop.height), (180, 90));
        assert_eq!(async_crop.png_bytes, sync_crop.png_bytes);

        let async_full_h = block_on(async_engine.full_page_height_for_width(640, 360));
        assert_eq!(async_full_h, sync_full_h);
    }
}
