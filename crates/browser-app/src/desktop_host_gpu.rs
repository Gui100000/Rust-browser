//! Main-thread `anyrender_vello` + `vello 0.12.0` GPU viewport rendering helper for
//! [`crate::desktop_host`].
//!
//! Caches a single [`GpuVelloRenderer`] per desktop `wgpu::Device` generation on the process main
//! thread and automatically recreates it when a `Headless <-> Gui` hot-swap creates a new GPU
//! surface. Callers fall back cleanly to `FramePayloadRef::CpuRgba` whenever no live GPU surface
//! is attached or GPU initialization/rendering returns an error.

use std::cell::RefCell;

use browser_core::ViewportSize;
use browser_ui::{GpuViewportFramePayload, UiShell, WgpuEguiUiHost};
use web_engine::render::wgpu;
use web_engine::{
    AutoFallbackRenderer, CpuSoftwareRenderer, GpuVelloRenderer, LayoutViewport,
    MAX_RENDER_DIMENSION, RenderMode, SemanticGraph, WebEngineBackend,
};

use crate::BrowserApp;

struct CachedGpuVello {
    surface_generation: u64,
    renderer: GpuVelloRenderer,
}

thread_local! {
    static GPU_VELLO_CACHE: RefCell<Option<CachedGpuVello>> = const { RefCell::new(None) };
}

/// Computes the clamped physical pixel dimensions `(width, height)` matching
/// `web_engine::render::vector::paint_scene_vector`.
#[must_use]
pub(crate) fn target_texture_dimensions(layout_viewport: LayoutViewport) -> (u32, u32) {
    let width = layout_viewport.width.clamp(1, MAX_RENDER_DIMENSION);
    let height = layout_viewport.height.clamp(1, MAX_RENDER_DIMENSION);
    (width, height)
}

/// Renders `graph` onto `target_view` using the main-thread cached [`GpuVelloRenderer`] for
/// `surface_generation` via [`AutoFallbackRenderer::render_to_wgpu_texture`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_scene_on_live_gpu(
    device: &wgpu::Device,
    queue: &wgpu::Queue,
    target_view: &wgpu::TextureView,
    surface_generation: u64,
    graph: &SemanticGraph,
    layout_viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> Result<(), String> {
    GPU_VELLO_CACHE.with(|cell| {
        let mut slot = cell
            .try_borrow_mut()
            .map_err(|_| "GPU Vello renderer is already borrowed on the main thread".to_owned())?;
        let needs_reinit = slot
            .as_ref()
            .is_none_or(|cached| cached.surface_generation != surface_generation);
        if needs_reinit {
            let renderer = GpuVelloRenderer::new(device)?;
            *slot = Some(CachedGpuVello {
                surface_generation,
                renderer,
            });
        }
        let Some(cached) = slot.as_mut() else {
            return Err("GPU Vello renderer cache unexpectedly empty".to_owned());
        };
        let dispatcher = AutoFallbackRenderer::new(RenderMode::Auto);
        let (mode_used, _som_count) = dispatcher.render_to_wgpu_texture(
            &mut cached.renderer,
            device,
            queue,
            target_view,
            graph,
            None,
            layout_viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
        )?;
        if mode_used != RenderMode::GpuVello {
            return Err("AutoFallbackRenderer selected CPU fallback instead of GPU".to_owned());
        }
        Ok(())
    })
}

/// Attempts to render the active page in `app` directly onto `host`'s managed offscreen
/// `wgpu::Texture` and present [`browser_ui::FramePayloadRef::GpuTexture`].
///
/// Returns `Ok(true)` when a GPU texture frame was presented, `Ok(false)` when no live GPU
/// surface is attached or the host is detached, and `Err(_)` when GPU rendering failed (allowing
/// the caller to fall back cleanly to `FramePayloadRef::CpuRgba`).
pub(crate) fn try_present_active_page_gpu(
    app: &BrowserApp,
    host: &mut WgpuEguiUiHost,
    frame_sequence: u64,
) -> Result<bool, String> {
    let viewport = app.ui().layout().viewport;
    let engine = app.web_engine();
    let layout_viewport = engine.viewport_metrics();
    let (width, height) = target_texture_dimensions(layout_viewport);
    let (scroll_x, scroll_y) = engine.scroll_offset();
    let viewport_zoom = engine.viewport_zoom();
    let owned_graph;
    let graph = match engine.semantic_graph_ref() {
        Some(g) => g,
        None => {
            owned_graph = engine.extract_semantic_graph();
            &owned_graph
        }
    };
    host.render_offscreen_gpu_viewport(
        viewport,
        width,
        height,
        Some(frame_sequence),
        |device, queue, target_view, _w, _h, generation| {
            render_scene_on_live_gpu(
                device,
                queue,
                target_view,
                generation,
                graph,
                layout_viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            )
        },
    )
}

/// Builds a deferred [`GpuViewportFramePayload`] from a snapshotted [`SemanticGraph`] and
/// viewport geometry, with automatic [`CpuSoftwareRenderer`] fallback if no GPU surface is
/// attached or GPU rendering fails.
pub(crate) fn build_gpu_viewport_frame_payload(
    viewport: ViewportSize,
    layout_viewport: LayoutViewport,
    graph: SemanticGraph,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
    frame_sequence: u64,
) -> GpuViewportFramePayload {
    let (width, height) = target_texture_dimensions(layout_viewport);
    let shared_graph = std::sync::Arc::new(graph);
    let gpu_graph = std::sync::Arc::clone(&shared_graph);
    let cpu_graph = shared_graph;
    GpuViewportFramePayload {
        viewport,
        width,
        height,
        frame_sequence: Some(frame_sequence),
        render_gpu: Box::new(move |device, queue, target_view, _w, _h, generation| {
            render_scene_on_live_gpu(
                device,
                queue,
                target_view,
                generation,
                &gpu_graph,
                layout_viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            )
        }),
        fallback_cpu_rgba: Box::new(move || {
            let mut rgba = Vec::new();
            let (w, h, _som) = CpuSoftwareRenderer::new().rasterize_rgba_into_with_scroll(
                &cpu_graph,
                None,
                layout_viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                &mut rgba,
            );
            (w, h, rgba)
        }),
    }
}
