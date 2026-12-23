//! Hardware-accelerated `wgpu 30` scene renderer backed by `anyrender_vello 0.16.1` and
//! `vello 0.12.0`.
//!
//! Records [`crate::SemanticGraph`] shapes, clips, `parley 0.13.0` glyph runs, and optional
//! Set-of-Mark overlays through the exact same [`super::vector::paint_scene_vector`] routine used
//! by the CPU backend, then renders onto a caller-supplied offscreen `wgpu::TextureView`
//! (`wgpu::TextureFormat::Rgba8Unorm` with `STORAGE_BINDING | TEXTURE_BINDING`) without copying
//! pixels through CPU RAM.

use std::fmt;

use anyrender_vello::VelloScenePainter;
use vello::peniko::Color;
use vello::{AaConfig, AaSupport, RenderParams, Renderer, RendererOptions, Scene};

use crate::backend::SetOfMarkOverlay;
use crate::layout::LayoutViewport;
use crate::semantic::SemanticGraph;

use super::MAX_RENDER_DIMENSION;
use super::vector::{CANVAS_BG_RGBA, paint_scene_vector};

/// Pre-recorded `vello 0.12.0` vector scene ready for main-thread GPU submission via
/// [`GpuVelloRenderer::render_recorded_scene`].
///
/// Built off the UI/main thread via [`record_gpu_scene`] so [`paint_scene_vector`] layout
/// projection, vector shape encoding, and `parley` glyph shaping do not block the main event loop.
pub struct RecordedGpuScene {
    scene: Scene,
    width: u32,
    height: u32,
    som_marker_count: usize,
}

impl fmt::Debug for RecordedGpuScene {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedGpuScene")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("som_marker_count", &self.som_marker_count)
            .finish_non_exhaustive()
    }
}

impl RecordedGpuScene {
    /// Returns the clamped physical pixel width recorded for this scene.
    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Returns the clamped physical pixel height recorded for this scene.
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Returns the number of Set-of-Mark visual grounding badges recorded in this scene.
    #[must_use]
    pub const fn som_marker_count(&self) -> usize {
        self.som_marker_count
    }
}

/// Records `graph` (and optional Set-of-Mark `som` overlay) into a standalone [`RecordedGpuScene`]
/// using [`paint_scene_vector`] without requiring a live `wgpu::Device`.
///
/// Safe to execute on a background worker thread and send to the main thread for submission via
/// [`GpuVelloRenderer::render_recorded_scene`].
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn record_gpu_scene(
    max_dimension: u32,
    graph: &SemanticGraph,
    som: Option<&SetOfMarkOverlay>,
    viewport: LayoutViewport,
    scroll_x: f32,
    scroll_y: f32,
    viewport_zoom: f32,
) -> RecordedGpuScene {
    let bounded = max_dimension.clamp(1, MAX_RENDER_DIMENSION);
    let mut scene = Scene::new();
    let (width, height, som_marker_count) = {
        let mut painter = VelloScenePainter::new(&mut scene);
        paint_scene_vector(
            &mut painter,
            bounded,
            graph,
            som,
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
        )
    };
    RecordedGpuScene {
        scene,
        width,
        height,
        som_marker_count,
    }
}

/// Hardware-accelerated GPU scene renderer powered by `anyrender_vello 0.16.1` and `vello 0.12.0`
/// on a shared `wgpu 30` device.
pub struct GpuVelloRenderer {
    renderer: Renderer,
    scene: Scene,
    max_dimension: u32,
}

impl fmt::Debug for GpuVelloRenderer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpuVelloRenderer")
            .field("max_dimension", &self.max_dimension)
            .finish_non_exhaustive()
    }
}

impl GpuVelloRenderer {
    /// Initializes a [`GpuVelloRenderer`] on an existing live `wgpu 30` [`wgpu::Device`].
    ///
    /// # Errors
    /// Returns a descriptive error string if `vello 0.12.0` cannot initialize compute pipelines
    /// on `device`.
    pub fn new(device: &wgpu::Device) -> Result<Self, String> {
        Self::with_max_dimension(device, MAX_RENDER_DIMENSION)
    }

    /// Initializes a [`GpuVelloRenderer`] on `device` with a custom maximum render dimension
    /// clamped to `1..=MAX_RENDER_DIMENSION`.
    ///
    /// # Errors
    /// Returns a descriptive error string if `vello 0.12.0` cannot initialize compute pipelines
    /// on `device`.
    pub fn with_max_dimension(device: &wgpu::Device, max_dimension: u32) -> Result<Self, String> {
        let bounded = max_dimension.clamp(1, MAX_RENDER_DIMENSION);
        let renderer = Renderer::new(
            device,
            RendererOptions {
                use_cpu: false,
                num_init_threads: None,
                antialiasing_support: AaSupport::area_only(),
                pipeline_cache: None,
            },
        )
        .map_err(|err| format!("vello GPU renderer init failed: {err}"))?;
        Ok(Self {
            renderer,
            scene: Scene::new(),
            max_dimension: bounded,
        })
    }

    /// Returns the maximum pixel dimension (width or height) allowed by this renderer.
    #[must_use]
    pub const fn max_dimension(&self) -> u32 {
        self.max_dimension
    }

    /// Submits a previously recorded [`RecordedGpuScene`] directly onto `target_view` on
    /// `device`/`queue` without re-running [`paint_scene_vector`].
    ///
    /// `target_view` must belong to a `wgpu::Texture` created with
    /// `wgpu::TextureFormat::Rgba8Unorm` and `wgpu::TextureUsages::STORAGE_BINDING`.
    ///
    /// Returns `(rendered_width, rendered_height, som_marker_count)`.
    ///
    /// # Errors
    /// Returns a descriptive error string if `vello::Renderer::render_to_texture` fails.
    pub fn render_recorded_scene(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        target_view: &wgpu::TextureView,
        recorded: &RecordedGpuScene,
    ) -> Result<(u32, u32, usize), String> {
        let params = RenderParams {
            base_color: Color::from_rgba8(
                CANVAS_BG_RGBA[0],
                CANVAS_BG_RGBA[1],
                CANVAS_BG_RGBA[2],
                CANVAS_BG_RGBA[3],
            ),
            width: recorded.width,
            height: recorded.height,
            antialiasing_method: AaConfig::Area,
        };
        self.renderer
            .render_to_texture(device, queue, &recorded.scene, target_view, &params)
            .map_err(|err| format!("vello GPU render_to_texture failed: {err}"))?;
        Ok((recorded.width, recorded.height, recorded.som_marker_count))
    }

    /// Records `graph` (and optional Set-of-Mark `som` overlay) into the reusable `vello::Scene`
    /// via `anyrender_vello::VelloScenePainter` and renders it directly onto `target_view` on
    /// `device`/`queue`.
    ///
    /// `target_view` must belong to a `wgpu::Texture` created with
    /// `wgpu::TextureFormat::Rgba8Unorm` and `wgpu::TextureUsages::STORAGE_BINDING`.
    ///
    /// Returns `(rendered_width, rendered_height, som_marker_count)`.
    ///
    /// # Errors
    /// Returns a descriptive error string if `vello::Renderer::render_to_texture` fails.
    #[allow(clippy::too_many_arguments)]
    pub fn render_to_texture(
        &mut self,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        target_view: &wgpu::TextureView,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
    ) -> Result<(u32, u32, usize), String> {
        self.scene.reset();
        let (width, height, som_marker_count) = {
            let mut painter = VelloScenePainter::new(&mut self.scene);
            paint_scene_vector(
                &mut painter,
                self.max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            )
        };
        let params = RenderParams {
            base_color: Color::from_rgba8(
                CANVAS_BG_RGBA[0],
                CANVAS_BG_RGBA[1],
                CANVAS_BG_RGBA[2],
                CANVAS_BG_RGBA[3],
            ),
            width,
            height,
            antialiasing_method: AaConfig::Area,
        };
        self.renderer
            .render_to_texture(device, queue, &self.scene, target_view, &params)
            .map_err(|err| format!("vello GPU render_to_texture failed: {err}"))?;
        Ok((width, height, som_marker_count))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::backend::{PureRustWebEngine, WebEngineBackend};
    use crate::layout::LayoutViewport;

    use super::{MAX_RENDER_DIMENSION, RecordedGpuScene, record_gpu_scene};

    #[test]
    fn record_gpu_scene_produces_deterministic_dimensions_and_som_counts_off_thread() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org/gpu-scene",
            r#"<html><body>
                <button style="width: 120px; height: 36px;">Submit</button>
                <a href="/docs" style="width: 80px; height: 24px;">Docs</a>
            </body></html>"#,
        );
        let graph: Arc<_> = engine
            .semantic_graph_arc()
            .expect("PureRustWebEngine must provide Arc<SemanticGraph>");
        let som = engine.capture_set_of_mark(640, 360);
        let expected_som_count = som.items.len();
        assert!(expected_som_count >= 2);
        let viewport = LayoutViewport::from_dimensions(640, 360);

        let worker_graph = Arc::clone(&graph);
        let worker_som = som.clone();
        let recorded: RecordedGpuScene = std::thread::spawn(move || {
            record_gpu_scene(
                MAX_RENDER_DIMENSION,
                &worker_graph,
                Some(&worker_som),
                viewport,
                0.0,
                0.0,
                1.0,
            )
        })
        .join()
        .expect("off-thread record_gpu_scene must succeed");

        assert_eq!(recorded.width(), 640);
        assert_eq!(recorded.height(), 360);
        assert_eq!(recorded.som_marker_count(), expected_som_count);

        let clamped = record_gpu_scene(
            256,
            &graph,
            None,
            LayoutViewport::from_dimensions(800, 600),
            0.0,
            10.0,
            1.0,
        );
        assert_eq!(clamped.width(), 256);
        assert_eq!(clamped.height(), 256);
        assert_eq!(clamped.som_marker_count(), 0);
    }
}
