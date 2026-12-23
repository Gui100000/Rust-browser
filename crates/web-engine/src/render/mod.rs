#![forbid(unsafe_code)]
//! GPU-free Pure-Rust headless screenshot rasterizer and Set-of-Mark visual overlay renderer.
//!
//! Provides [`ScreenshotRenderer`], [`CpuSoftwareRenderer`], and [`AutoFallbackRenderer`] so
//! headless Linux, macOS, Windows, Android, and iOS environments can capture deterministic PNG
//! screenshots with optional Set-of-Mark `(x, y, w, h)` bounding boxes and numeric marker badges
//! without `/dev/dri`, Vulkan, or `wgpu`.
//!
//! When the `vector-render` feature is enabled (default), semantic scenes are recorded against
//! `anyrender 0.15.1` (`anyrender::PaintScene`) and rasterized on CPU with Pure-Rust
//! `anyrender_vello_cpu 0.19.0` (`vello_cpu 0.4.0`) anti-aliased vector shapes and `parley`
//! shaped text using an embedded permissive sans-serif TTF font (zero Fontconfig / zero C
//! dependencies). When the opt-in `gpu-vello` feature is enabled and a live `wgpu 30` device is
//! attached, `AutoFallbackRenderer::render_to_wgpu_texture` dispatches the same recorded scene
//! through `anyrender_vello 0.16.1` + `vello 0.12.0` onto an offscreen GPU texture. When compiled
//! with `--no-default-features`, the renderer falls back cleanly to a zero-dependency wireframe
//! canvas.

#[cfg(feature = "gpu-vello")]
mod gpu_vello;
#[cfg(test)]
mod scroll_zoom_tests;
#[cfg(feature = "vector-render")]
mod vector;
#[cfg(feature = "vector-render")]
mod vector_cache;
#[cfg(feature = "vector-render")]
mod vector_paint;
#[cfg(not(feature = "vector-render"))]
mod wireframe;

#[cfg(feature = "gpu-vello")]
pub use gpu_vello::{GpuVelloRenderer, RecordedGpuScene, record_gpu_scene};
#[cfg(feature = "vector-render")]
pub use vector::paint_scene_vector;
#[cfg(feature = "gpu-vello")]
pub use wgpu;

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, SetOfMarkOverlay};
use crate::layout::LayoutViewport;
use crate::semantic::{AriaRole, SemanticGraph};

/// Safe upper bound for framebuffer width or height in pixels (`4096x4096` = 64 MiB RGBA8)
/// to prevent out-of-memory allocations on extreme or untrusted viewport sizes.
pub const MAX_RENDER_DIMENSION: u32 = 4096;

/// Standard 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Fast RFC 1950 zlib DEFLATE compression level (`1..=3` balances speed and high ratio on flat UI frames).
const PNG_DEFLATE_LEVEL: u8 = 2;

/// Precomputed 256-entry IEEE 802.3 CRC-32 lookup table (polynomial `0xEDB88320`).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Rendering backend selection mode for headless and GUI screenshot capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderMode {
    /// Prefer a hardware GPU renderer when compiled and available, automatically falling back
    /// to [`RenderMode::CpuSoftware`] on GPU-free hosts.
    #[default]
    Auto,
    /// Always use the Pure-Rust [`CpuSoftwareRenderer`] without touching GPU APIs.
    CpuSoftware,
    /// Request hardware-accelerated Vello/WGPU rendering (falls back cleanly to
    /// [`RenderMode::CpuSoftware`] via [`AutoFallbackRenderer`] when unavailable).
    GpuVello,
}

/// Encoded PNG screenshot frame produced by a [`ScreenshotRenderer`].
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedFrame {
    /// Actual rendered image width in pixels.
    pub width: u32,
    /// Actual rendered image height in pixels.
    pub height: u32,
    /// Concrete [`RenderMode`] backend that produced this frame.
    pub mode_used: RenderMode,
    /// Standard PNG-encoded image bytes (RGBA8, 8-bit depth, color type 6).
    pub png_bytes: Vec<u8>,
    /// Number of Set-of-Mark visual grounding badges drawn onto this frame.
    pub som_marker_count: usize,
}

impl fmt::Debug for RenderedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderedFrame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("mode_used", &self.mode_used)
            .field("png_bytes_len", &self.png_bytes.len())
            .field("som_marker_count", &self.som_marker_count)
            .finish()
    }
}

/// Abstraction for rasterizing a [`SemanticGraph`] and optional [`SetOfMarkOverlay`] to PNG bytes.
pub trait ScreenshotRenderer: Send + Sync {
    /// Renders `graph` (and optional Set-of-Mark `som` overlay) within `viewport` to a PNG
    /// [`RenderedFrame`].
    fn render_png(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
    ) -> Result<RenderedFrame, EngineError>;
}

/// 100% Pure-Rust, zero-GPU software screenshot rasterizer.
///
/// Draws semantic node bounding boxes color-coded by [`AriaRole`], renders shaped page text
/// inside clipped node bounds when `vector-render` is enabled, overlays optional Set-of-Mark
/// `(x, y, w, h)` bounding rectangles with deterministic numeric marker badges, and encodes
/// standard RGBA8 PNG bytes using pure-Rust CRC-32, PNG Sub scanline filtering, and `miniz_oxide`
/// zlib/DEFLATE compression.
///
/// # Examples
///
/// ```rust
/// use web_engine::{
///     CpuSoftwareRenderer, LayoutViewport, PureRustWebEngine, RenderMode, ScreenshotRenderer,
///     WebEngineBackend,
/// };
///
/// let mut engine = PureRustWebEngine::new();
/// engine.load_html(
///     "https://example.org",
///     r#"<html><body><button style="width: 120px; height: 36px;">Submit</button></body></html>"#,
/// );
///
/// let graph = engine.extract_semantic_graph();
/// let som = engine.capture_set_of_mark(640, 360);
/// let renderer = CpuSoftwareRenderer::new();
/// let frame = renderer
///     .render_png(&graph, Some(&som), LayoutViewport::from_dimensions(640, 360))
///     .expect("software render succeeds without a GPU");
///
/// assert_eq!(frame.width, 640);
/// assert_eq!(frame.height, 360);
/// assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
/// assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
/// assert!(frame.som_marker_count > 0);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuSoftwareRenderer {
    max_dimension: u32,
}

impl Default for CpuSoftwareRenderer {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuSoftwareRenderer {
    /// Creates a [`CpuSoftwareRenderer`] bounded to [`MAX_RENDER_DIMENSION`] (`4096x4096`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_dimension: MAX_RENDER_DIMENSION,
        }
    }

    /// Creates a [`CpuSoftwareRenderer`] with a custom maximum width/height bound, clamped to
    /// `1..=MAX_RENDER_DIMENSION`.
    #[must_use]
    pub const fn with_max_dimension(max_dimension: u32) -> Self {
        let bounded = if max_dimension == 0 {
            1
        } else if max_dimension > MAX_RENDER_DIMENSION {
            MAX_RENDER_DIMENSION
        } else {
            max_dimension
        };
        Self {
            max_dimension: bounded,
        }
    }

    /// Returns the maximum pixel dimension (width or height) allowed by this renderer.
    #[must_use]
    pub const fn max_dimension(&self) -> u32 {
        self.max_dimension
    }

    /// Rasterizes `graph` and optional Set-of-Mark `som` overlay into a bounded RGBA8 buffer.
    ///
    /// Returns `(width, height, rgba_pixels, som_marker_count)`.
    #[must_use]
    pub fn rasterize_rgba(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
    ) -> (u32, u32, Vec<u8>, usize) {
        self.rasterize_rgba_with_scroll(graph, som, viewport, 0.0, 0.0, 1.0)
    }

    /// Rasterizes `graph` and optional Set-of-Mark `som` overlay directly into the caller-supplied
    /// `out_rgba` buffer, reusing its heap allocation whenever capacity covers `width * height * 4`
    /// bytes.
    ///
    /// Returns `(width, height, som_marker_count)`.
    pub fn rasterize_rgba_into(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        out_rgba: &mut Vec<u8>,
    ) -> (u32, u32, usize) {
        self.rasterize_rgba_into_with_scroll(graph, som, viewport, 0.0, 0.0, 1.0, out_rgba)
    }

    /// Rasterizes `graph` and optional Set-of-Mark `som` overlay into a bounded RGBA8 buffer,
    /// translating node coordinates by `(scroll_x, scroll_y)` and scaling by `viewport_zoom`
    /// during projection without cloning `graph`.
    #[must_use]
    pub(crate) fn rasterize_rgba_with_scroll(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
    ) -> (u32, u32, Vec<u8>, usize) {
        let mut rgba = Vec::new();
        let (width, height, som_marker_count) = self.rasterize_rgba_into_with_scroll(
            graph,
            som,
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
            &mut rgba,
        );
        (width, height, rgba, som_marker_count)
    }

    /// Rasterizes `graph` and optional Set-of-Mark `som` overlay directly into `out_rgba`,
    /// translating node coordinates by `(scroll_x, scroll_y)` and scaling by `viewport_zoom`
    /// during projection without cloning `graph` or reallocating `out_rgba` at steady dimensions.
    ///
    /// Returns `(width, height, som_marker_count)`.
    #[allow(clippy::too_many_arguments)]
    pub fn rasterize_rgba_into_with_scroll(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
        out_rgba: &mut Vec<u8>,
    ) -> (u32, u32, usize) {
        #[cfg(feature = "vector-render")]
        {
            vector::rasterize_rgba_vector_into(
                self.max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                out_rgba,
            )
        }
        #[cfg(not(feature = "vector-render"))]
        {
            wireframe::rasterize_rgba_wireframe_into(
                self.max_dimension,
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
                out_rgba,
            )
        }
    }

    /// Renders `graph` and optional Set-of-Mark `som` overlay to a PNG [`RenderedFrame`] while
    /// applying `(scroll_x, scroll_y)` and `viewport_zoom` directly during projection.
    pub(crate) fn render_png_with_scroll(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
    ) -> Result<RenderedFrame, EngineError> {
        let (width, height, pixels, som_marker_count) = self.rasterize_rgba_with_scroll(
            graph,
            som,
            viewport,
            scroll_x,
            scroll_y,
            viewport_zoom,
        );
        let png_bytes = encode_rgba_png(width, height, &pixels);
        Ok(RenderedFrame {
            width,
            height,
            mode_used: RenderMode::CpuSoftware,
            png_bytes,
            som_marker_count,
        })
    }
}

impl ScreenshotRenderer for CpuSoftwareRenderer {
    fn render_png(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
    ) -> Result<RenderedFrame, EngineError> {
        let (width, height, pixels, som_marker_count) = self.rasterize_rgba(graph, som, viewport);
        let png_bytes = encode_rgba_png(width, height, &pixels);
        Ok(RenderedFrame {
            width,
            height,
            mode_used: RenderMode::CpuSoftware,
            png_bytes,
            som_marker_count,
        })
    }
}

/// Renderer facade that honors [`RenderMode`] and cleanly falls back to [`CpuSoftwareRenderer`]
/// whenever a hardware GPU renderer is not compiled or unavailable.
///
/// When the `vector-render` feature is enabled, scenes are recorded against `anyrender::PaintScene`
/// and executed on Pure-Rust `anyrender_vello_cpu 0.19.0` (`vello_cpu 0.4.0`) + `parley` without
/// requiring a GPU device. When the opt-in `gpu-vello` feature is enabled and a live `wgpu 30`
/// device is provided via `AutoFallbackRenderer::render_to_wgpu_texture`, [`RenderMode::Auto`]
/// and [`RenderMode::GpuVello`] dispatch to `GpuVelloRenderer` (`anyrender_vello 0.16.1` +
/// `vello 0.12.0`).
///
/// # Examples
///
/// ```rust
/// use web_engine::{
///     AutoFallbackRenderer, LayoutViewport, PureRustWebEngine, RenderMode, ScreenshotRenderer,
///     WebEngineBackend,
/// };
///
/// let engine = PureRustWebEngine::new();
/// let graph = engine.extract_semantic_graph();
/// let renderer = AutoFallbackRenderer::new(RenderMode::GpuVello);
/// let frame = renderer
///     .render_png(&graph, None, LayoutViewport::from_dimensions(320, 240))
///     .expect("GPU request cleanly falls back to CPU software rasterizer");
///
/// assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
/// assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AutoFallbackRenderer {
    mode: RenderMode,
    cpu: CpuSoftwareRenderer,
}

impl AutoFallbackRenderer {
    /// Creates an [`AutoFallbackRenderer`] configured with the requested [`RenderMode`].
    #[must_use]
    pub const fn new(mode: RenderMode) -> Self {
        Self {
            mode,
            cpu: CpuSoftwareRenderer::new(),
        }
    }

    /// Configures the underlying [`CpuSoftwareRenderer`] used for direct CPU rendering and GPU fallback.
    #[must_use]
    pub const fn with_cpu_renderer(mut self, cpu: CpuSoftwareRenderer) -> Self {
        self.cpu = cpu;
        self
    }

    /// Returns the configured [`RenderMode`].
    #[must_use]
    pub const fn mode(&self) -> RenderMode {
        self.mode
    }

    /// Dispatches `anyrender::PaintScene` recording and GPU rasterization onto a live `wgpu 30`
    /// offscreen texture via [`GpuVelloRenderer`] (`anyrender_vello 0.16.1` + `vello 0.12.0`).
    ///
    /// - When [`RenderMode::Auto`] or [`RenderMode::GpuVello`] is selected, executes Vello's GPU
    ///   compute pipelines onto `target` and returns `Ok((RenderMode::GpuVello, som_marker_count))`.
    /// - When [`RenderMode::CpuSoftware`] is selected, skips GPU execution and returns
    ///   `Ok((RenderMode::CpuSoftware, 0))` so the caller can fall back to
    ///   [`CpuSoftwareRenderer::rasterize_rgba_into_with_scroll`].
    /// # Errors
    /// Returns a descriptive error string if the GPU renderer fails to execute on `device`.
    #[cfg(feature = "gpu-vello")]
    #[allow(clippy::too_many_arguments)]
    pub fn render_to_wgpu_texture(
        &self,
        gpu: &mut GpuVelloRenderer,
        device: &wgpu::Device,
        queue: &wgpu::Queue,
        target: &wgpu::TextureView,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
    ) -> Result<(RenderMode, usize), String> {
        match self.mode {
            RenderMode::CpuSoftware => Ok((RenderMode::CpuSoftware, 0)),
            RenderMode::Auto | RenderMode::GpuVello => {
                let (_width, _height, som_count) = gpu.render_to_texture(
                    device,
                    queue,
                    target,
                    graph,
                    som,
                    viewport,
                    scroll_x,
                    scroll_y,
                    viewport_zoom,
                )?;
                Ok((RenderMode::GpuVello, som_count))
            }
        }
    }

    /// Renders `graph` and optional Set-of-Mark `som` overlay to a PNG [`RenderedFrame`] while
    /// applying `(scroll_x, scroll_y)` and `viewport_zoom` directly during projection.
    pub(crate) fn render_png_with_scroll(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
        scroll_x: f32,
        scroll_y: f32,
        viewport_zoom: f32,
    ) -> Result<RenderedFrame, EngineError> {
        match self.mode {
            RenderMode::CpuSoftware => self.cpu.render_png_with_scroll(
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            ),
            // Route Auto and GpuVello through the Pure-Rust CPU vector rasterizer (`vello_cpu`
            // when `vector-render` is enabled, or wireframe fallback in minimal builds) on
            // GPU-free hosts.
            RenderMode::Auto | RenderMode::GpuVello => self.cpu.render_png_with_scroll(
                graph,
                som,
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            ),
        }
    }
}

impl ScreenshotRenderer for AutoFallbackRenderer {
    fn render_png(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
    ) -> Result<RenderedFrame, EngineError> {
        match self.mode {
            RenderMode::CpuSoftware => self.cpu.render_png(graph, som, viewport),
            // Route Auto and GpuVello through the Pure-Rust CPU vector rasterizer (`vello_cpu`
            // when `vector-render` is enabled, or wireframe fallback in minimal builds) on
            // GPU-free hosts.
            RenderMode::Auto | RenderMode::GpuVello => self.cpu.render_png(graph, som, viewport),
        }
    }
}

/// Returns `(fill_rgba, border_rgba)` styling for a semantic node's [`AriaRole`].
pub(super) const fn role_palette(role: &AriaRole) -> ([u8; 4], [u8; 4]) {
    match role {
        AriaRole::Document => ([255, 255, 255, 255], [226, 232, 240, 255]),
        AriaRole::Main
        | AriaRole::Article
        | AriaRole::Region
        | AriaRole::Form
        | AriaRole::Group
        | AriaRole::Details => ([241, 245, 249, 180], [203, 213, 225, 255]),
        AriaRole::Navigation | AriaRole::Banner | AriaRole::ContentInfo | AriaRole::Search => {
            ([226, 232, 240, 200], [148, 163, 184, 255])
        }
        AriaRole::Heading => ([30, 41, 59, 45], [51, 65, 85, 200]),
        AriaRole::Paragraph | AriaRole::List | AriaRole::ListItem => {
            ([248, 250, 252, 160], [203, 213, 225, 180])
        }
        AriaRole::CodeBlock => ([224, 231, 255, 210], [99, 102, 241, 220]),
        AriaRole::Button | AriaRole::Tab | AriaRole::DisclosureTriangle => {
            ([219, 234, 254, 235], [37, 99, 235, 255])
        }
        AriaRole::Link => ([224, 242, 254, 220], [2, 132, 199, 255]),
        AriaRole::TextBox
        | AriaRole::ComboBox
        | AriaRole::Slider
        | AriaRole::SpinButton
        | AriaRole::Option => ([255, 255, 255, 255], [71, 85, 105, 255]),
        AriaRole::CheckBox | AriaRole::Radio | AriaRole::ProgressBar | AriaRole::Meter => {
            ([236, 253, 245, 235], [5, 150, 105, 255])
        }
        AriaRole::Image => ([243, 232, 255, 220], [147, 51, 234, 220]),
        AriaRole::Dialog | AriaRole::Alert | AriaRole::Status => {
            ([254, 243, 199, 235], [217, 119, 6, 255])
        }
        AriaRole::Table
        | AriaRole::Row
        | AriaRole::Cell
        | AriaRole::ColumnHeader
        | AriaRole::RowHeader
        | AriaRole::TabList
        | AriaRole::TabPanel => ([241, 245, 249, 190], [148, 163, 184, 220]),
        AriaRole::Generic => ([241, 245, 249, 90], [203, 213, 225, 140]),
    }
}

/// Computes the standard IEEE 802.3 CRC-32 checksum over `chunk_type` followed by `data`.
fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

/// Appends a length-prefixed, CRC32-authenticated PNG chunk to `out`.
fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Applies PNG Filter Type 1 (Sub, bpp = 4) across RGBA8 scanlines to maximize DEFLATE compression
/// on flat UI surfaces and horizontal runs.
fn build_filtered_rgba_scanlines(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize).saturating_mul(4);
    let total_scanline_bytes = (height as usize).saturating_mul(row_bytes.saturating_add(1));
    let mut scanlines = Vec::with_capacity(total_scanline_bytes);

    for y in 0..(height as usize) {
        let start = y.saturating_mul(row_bytes);
        let end = start.saturating_add(row_bytes);
        let Some(row) = rgba.get(start..end) else {
            break;
        };
        // Filter type 1 (Sub): each byte stores `raw[x] - raw[x - 4] (mod 256)`.
        scanlines.push(1u8);
        let first_pixel_len = row_bytes.min(4);
        scanlines.extend_from_slice(&row[..first_pixel_len]);
        for i in first_pixel_len..row_bytes {
            scanlines.push(row[i].wrapping_sub(row[i - 4]));
        }
    }

    scanlines
}

/// Encodes an RGBA8 pixel buffer (`width * height * 4` bytes) into standard compressed PNG bytes.
pub(crate) fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let scanlines = build_filtered_rgba_scanlines(width, height, rgba);
    let idat_payload = miniz_oxide::deflate::compress_to_vec_zlib(&scanlines, PNG_DEFLATE_LEVEL);

    let mut png = Vec::with_capacity(8 + 25 + 12 + idat_payload.len() + 12);
    png.extend_from_slice(&PNG_SIGNATURE);

    // IHDR: width (4), height (4), bit_depth=8, color_type=6 (RGBA), compression=0, filter=0, interlace=0.
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    ihdr[10] = 0;
    ihdr[11] = 0;
    ihdr[12] = 0;
    write_png_chunk(&mut png, b"IHDR", &ihdr);

    write_png_chunk(&mut png, b"IDAT", &idat_payload);
    write_png_chunk(&mut png, b"IEND", &[]);

    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_mode_default_is_auto() {
        assert_eq!(RenderMode::default(), RenderMode::Auto);
    }

    #[test]
    fn rendered_frame_debug_is_bounded_and_omits_raw_bytes() {
        let frame = RenderedFrame {
            width: 100,
            height: 50,
            mode_used: RenderMode::CpuSoftware,
            png_bytes: vec![0xAA; 8192],
            som_marker_count: 3,
        };
        let debug_str = format!("{frame:?}");
        assert!(debug_str.contains("png_bytes_len: 8192"));
        assert!(debug_str.contains("som_marker_count: 3"));
        assert!(debug_str.len() < 256);
    }

    #[test]
    fn png_crc32_matches_known_iend_vector() {
        // Standard PNG IEND chunk CRC-32 is 0xAE426082.
        assert_eq!(png_crc32(b"IEND", &[]), 0xAE42_6082);
    }

    #[test]
    fn encode_rgba_png_compresses_flat_720p_frame_well_below_512_kib() {
        let width = 1280u32;
        let height = 720u32;
        let mut rgba = vec![248u8; (width as usize) * (height as usize) * 4];
        for px in rgba.as_chunks_mut::<4>().0 {
            px[0] = 248;
            px[1] = 250;
            px[2] = 252;
            px[3] = 255;
        }
        let png = encode_rgba_png(width, height, &rgba);
        assert!(png.starts_with(&PNG_SIGNATURE));
        assert!(
            png.len() < 512 * 1024,
            "compressed 720p PNG should be well below 512 KiB, got {} bytes",
            png.len()
        );
    }

    #[cfg(feature = "vector-render")]
    fn pixel_at(rgba: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
        let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
        [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_paints_css_background_color_border_radius_and_opacity() {
        use crate::dom::NodeVisualStyle;
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let mut graph = SemanticGraph::new("https://example.org/styled", "Styled");
        // Solid red box with rounded corners (20px radius)
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Region, "").with_bounds(BoundingBox {
                x: 20.0,
                y: 20.0,
                width: 100.0,
                height: 80.0,
            }),
        );
        graph.set_visual_style(
            NodeId(1),
            NodeVisualStyle {
                background_color: Some([255, 0, 0, 255]),
                border_radius: 20.0,
                ..NodeVisualStyle::default()
            },
        );

        // Semi-transparent blue box (opacity 0.5) over canvas #F8FAFC
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Region, "").with_bounds(BoundingBox {
                x: 150.0,
                y: 20.0,
                width: 100.0,
                height: 80.0,
            }),
        );
        graph.set_visual_style(
            NodeId(2),
            NodeVisualStyle {
                background_color: Some([0, 0, 255, 255]),
                opacity: 0.5,
                ..NodeVisualStyle::default()
            },
        );

        // Fully transparent box (opacity 0.0) must leave canvas untouched
        graph.upsert_node(
            SemanticNode::new(NodeId(3), AriaRole::Region, "Invisible").with_bounds(BoundingBox {
                x: 20.0,
                y: 120.0,
                width: 100.0,
                height: 40.0,
            }),
        );
        graph.set_visual_style(
            NodeId(3),
            NodeVisualStyle {
                background_color: Some([0, 255, 0, 255]),
                color: Some([0, 0, 0, 255]),
                opacity: 0.0,
                ..NodeVisualStyle::default()
            },
        );

        // Bordered box with orange 4px border
        graph.upsert_node(
            SemanticNode::new(NodeId(4), AriaRole::Region, "").with_bounds(BoundingBox {
                x: 150.0,
                y: 120.0,
                width: 100.0,
                height: 60.0,
            }),
        );
        graph.set_visual_style(
            NodeId(4),
            NodeVisualStyle {
                background_color: Some([255, 255, 255, 255]),
                border_color: Some([255, 128, 0, 255]),
                border_width: 4.0,
                ..NodeVisualStyle::default()
            },
        );

        let renderer = CpuSoftwareRenderer::new();
        let (w, _h, rgba, _) =
            renderer.rasterize_rgba(&graph, None, LayoutViewport::from_dimensions(300, 200));

        // Center of red rounded box must be pure red.
        let center_red = pixel_at(&rgba, w, 70, 60);
        assert!(
            center_red[0] > 245 && center_red[1] < 10 && center_red[2] < 10,
            "expected red interior pixel, got {center_red:?}"
        );
        // Outer corner (20, 20) clipped by 20px border-radius must remain light canvas (#F8FAFC).
        let corner = pixel_at(&rgba, w, 20, 20);
        assert!(
            corner[0] > 235 && corner[1] > 235 && corner[2] > 235,
            "expected rounded corner outside curve to remain canvas bg, got {corner:?}"
        );

        // Center of 50% opacity blue box over #F8FAFC (~248, 250, 252) -> blended (~124, 125, 253).
        let half_blue = pixel_at(&rgba, w, 200, 60);
        assert!(
            (90..=160).contains(&half_blue[0])
                && (90..=160).contains(&half_blue[1])
                && half_blue[2] > 240,
            "expected 50% opacity blue blend, got {half_blue:?}"
        );

        // Opacity 0.0 box must leave canvas #F8FAFC completely untouched.
        let invisible_px = pixel_at(&rgba, w, 60, 140);
        assert_eq!(invisible_px, [248, 250, 252, 255]);

        // Top edge of orange-bordered box (170, 120) must be orange.
        let border_px = pixel_at(&rgba, w, 170, 120);
        assert!(
            border_px[0] > 240 && (100..=160).contains(&border_px[1]) && border_px[2] < 25,
            "expected orange border pixel, got {border_px:?}"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_applies_css_text_color_alignment_and_font_weight() {
        use crate::dom::{CssTextAlign, NodeVisualStyle};
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let render_box = |text_align: CssTextAlign, font_weight: u16, font_size: f32| {
            let mut graph = SemanticGraph::new("https://example.org/text", "Text");
            graph.upsert_node(
                SemanticNode::new(NodeId(1), AriaRole::Paragraph, "Hi").with_bounds(BoundingBox {
                    x: 10.0,
                    y: 10.0,
                    width: 220.0,
                    height: 50.0,
                }),
            );
            graph.set_visual_style(
                NodeId(1),
                NodeVisualStyle {
                    color: Some([0, 255, 0, 255]),
                    background_color: Some([0, 0, 0, 255]),
                    font_size: Some(font_size),
                    font_weight,
                    text_align,
                    ..NodeVisualStyle::default()
                },
            );
            let renderer = CpuSoftwareRenderer::new();
            renderer.rasterize_rgba(&graph, None, LayoutViewport::from_dimensions(240, 70))
        };

        // Count green glyph pixels in left vs right halves for Left vs Right alignment.
        let (w, h, rgba_left, _) = render_box(CssTextAlign::Left, 400, 20.0);
        let (_, _, rgba_right, _) = render_box(CssTextAlign::Right, 400, 20.0);
        let (_, _, rgba_bold, _) = render_box(CssTextAlign::Left, 700, 20.0);

        let count_green_in_x = |rgba: &[u8], x_start: u32, x_end: u32| -> u64 {
            let mut sum = 0u64;
            for y in 10..(h - 10) {
                for x in x_start..x_end {
                    let px = pixel_at(rgba, w, x, y);
                    if px[1] > 40 && px[0] < 30 && px[2] < 30 {
                        sum += u64::from(px[1]);
                    }
                }
            }
            sum
        };

        let left_in_left_half = count_green_in_x(&rgba_left, 10, 120);
        let left_in_right_half = count_green_in_x(&rgba_left, 120, 230);
        assert!(
            left_in_left_half > 1000 && left_in_right_half == 0,
            "left-aligned green text should render in left half: left={left_in_left_half}, right={left_in_right_half}"
        );

        let right_in_left_half = count_green_in_x(&rgba_right, 10, 120);
        let right_in_right_half = count_green_in_x(&rgba_right, 120, 230);
        assert!(
            right_in_right_half > 1000 && right_in_left_half == 0,
            "right-aligned green text should render in right half: left={right_in_left_half}, right={right_in_right_half}"
        );

        // Bold (700) should produce strictly more green ink coverage than regular (400).
        let bold_ink = count_green_in_x(&rgba_bold, 10, 120);
        assert!(
            bold_ink > left_in_left_half,
            "bold text should have more ink coverage than regular: bold={bold_ink}, regular={left_in_left_half}"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn pure_rust_engine_end_to_end_renders_css_colors_and_records_paint_diagnostics() {
        use crate::backend::{PureRustWebEngine, WebEngineBackend};
        use crate::diagnostics::{CompatibilitySeverity, WebFeatureCategory};

        let mut engine = PureRustWebEngine::new();
        engine.set_viewport(320, 200);
        engine.load_html(
            "https://example.org/styled-e2e",
            r#"<!doctype html>
            <html>
              <head>
                <style>
                  section {
                    background-color: #dc2626;
                    color: #ffffff;
                    border-radius: 8px;
                    width: 280px;
                    height: 80px;
                  }
                  .fx {
                    background: linear-gradient(90deg, red, blue);
                    box-shadow: 0 2px 4px black;
                  }
                </style>
              </head>
              <body>
                <section id="banner">Alert Banner</section>
                <p class="fx">Gradient fallback</p>
              </body>
            </html>"#,
        );

        let graph = engine.extract_semantic_graph();
        let renderer = CpuSoftwareRenderer::new();
        let (_w, _h, rgba, _) =
            renderer.rasterize_rgba(&graph, None, LayoutViewport::from_dimensions(320, 200));

        // Verify red pixels from `#dc2626` (220, 38, 38) appear in the rendered framebuffer.
        let red_pixels = rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|px| px[0] >= 210 && px[1] <= 50 && px[2] <= 50)
            .count();
        assert!(
            red_pixels > 500,
            "expected CSS #dc2626 background pixels in rendered framebuffer, found {red_pixels}"
        );

        // Verify CompatibilityDiagnostic warnings were recorded for linear-gradient & box-shadow.
        let diags = engine.diagnostics();
        assert!(diags.iter().any(|d| {
            d.category == WebFeatureCategory::NonStandardCss
                && d.severity == CompatibilitySeverity::Warning
                && d.feature == "linear-gradient"
        }));
        assert!(diags.iter().any(|d| {
            d.category == WebFeatureCategory::NonStandardCss
                && d.severity == CompatibilitySeverity::Warning
                && d.feature == "box-shadow"
        }));
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_skips_document_title_and_duplicate_parent_container_text() {
        use crate::backend::{PureRustWebEngine, WebEngineBackend};
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        // 1. End-to-end check: SemanticGraph retains <title> and full parent accessible text
        //    for AI agents and accessibility.
        let mut engine_with_title = PureRustWebEngine::new();
        engine_with_title.set_viewport(390, 200);
        engine_with_title.load_html(
            "https://example.org/title-check",
            r#"<html><head><title>SHOULD NOT PAINT OVER PAGE</title></head>
               <body><p>Hello <a href="/world">World</a></p></body></html>"#,
        );
        let graph_with_title = engine_with_title.extract_semantic_graph();
        assert_eq!(graph_with_title.title, "SHOULD NOT PAINT OVER PAGE");

        let para_node = graph_with_title
            .nodes
            .values()
            .find(|n| n.role == AriaRole::Paragraph)
            .expect("Paragraph node should exist");
        assert!(
            para_node.text.contains("Hello") && para_node.text.contains("World"),
            "SemanticGraph must retain full accessible text for AI/a11y, got {:?}",
            para_node.text
        );
        assert!(
            !para_node.children.is_empty(),
            "Paragraph should have semantic Link child"
        );

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::new(390, 200, 1.0, 1.0);

        // 2. AriaRole::Document node carrying <title> text must never paint text over (0, 0).
        let mut graph_doc_with_title = SemanticGraph::new(
            "https://example.org/doc-title",
            "SHOULD NOT PAINT OVER PAGE",
        );
        graph_doc_with_title.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Document, "SHOULD NOT PAINT OVER PAGE")
                .with_bounds(BoundingBox {
                    x: 0.0,
                    y: 0.0,
                    width: 390.0,
                    height: 200.0,
                }),
        );
        let mut graph_doc_without_title = SemanticGraph::new("https://example.org/doc-title", "");
        graph_doc_without_title.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Document, "").with_bounds(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 390.0,
                height: 200.0,
            }),
        );
        let (_, _, rgba_with_title, _) = renderer.rasterize_rgba(&graph_doc_with_title, None, vp);
        let (_, _, rgba_without_title, _) =
            renderer.rasterize_rgba(&graph_doc_without_title, None, vp);
        assert_eq!(
            rgba_with_title, rgba_without_title,
            "AriaRole::Document <title> text must never be painted onto the canvas"
        );

        // 3. Parent container whose aggregated text duplicates its single child must not double-paint.
        let mut graph_with_parent_text =
            SemanticGraph::new("https://example.org/nested", "Nested Title");
        let mut parent =
            SemanticNode::new(NodeId(1), AriaRole::Heading, "World").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 300.0,
                height: 40.0,
            });
        parent.children.push(NodeId(2));
        let child =
            SemanticNode::new(NodeId(2), AriaRole::Link, "World").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 120.0,
                height: 28.0,
            });
        graph_with_parent_text.upsert_node(parent);
        graph_with_parent_text.upsert_node(child.clone());

        let mut graph_without_parent_text =
            SemanticGraph::new("https://example.org/nested", "Nested Title");
        let mut empty_parent =
            SemanticNode::new(NodeId(1), AriaRole::Heading, "").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 300.0,
                height: 40.0,
            });
        empty_parent.children.push(NodeId(2));
        graph_without_parent_text.upsert_node(empty_parent);
        graph_without_parent_text.upsert_node(child);

        let (_, _, rgba_parent_agg, _) = renderer.rasterize_rgba(&graph_with_parent_text, None, vp);
        let (_, _, rgba_child_only, _) =
            renderer.rasterize_rgba(&graph_without_parent_text, None, vp);
        assert_eq!(
            rgba_parent_agg, rgba_child_only,
            "parent container aggregated text must not be double-painted over text-bearing child"
        );

        // 4. Extracted direct_text metadata is populated without affecting equality or Merkle hash,
        //    and mixed-content non-inline containers paint their direct prose without dropping it.
        assert_eq!(graph_with_title.direct_text(para_node.id), Some("Hello"));
        let mut graph_without_direct = graph_with_title.clone();
        graph_without_direct.set_direct_text(para_node.id, "MutatedDirectOnly");
        assert_eq!(
            graph_with_title, graph_without_direct,
            "direct_texts metadata must not affect SemanticGraph PartialEq"
        );
        assert_eq!(
            graph_with_title.merkle_root_hash(),
            graph_without_direct.merkle_root_hash(),
            "direct_texts metadata must not affect Merkle root hash"
        );

        let mut eng_mixed_container = PureRustWebEngine::new();
        eng_mixed_container.set_viewport(390, 200);
        eng_mixed_container.load_html(
            "https://example.org/mixed-container",
            r#"<html><body><div>Direct intro prose <button>Click</button></div></body></html>"#,
        );
        let mut eng_child_only_container = PureRustWebEngine::new();
        eng_child_only_container.set_viewport(390, 200);
        eng_child_only_container.load_html(
            "https://example.org/child-only-container",
            r#"<html><body><div><button>Click</button></div></body></html>"#,
        );
        let (_, _, rgba_mixed_container, _) =
            renderer.rasterize_rgba(&eng_mixed_container.extract_semantic_graph(), None, vp);
        let (_, _, rgba_child_only_container, _) =
            renderer.rasterize_rgba(&eng_child_only_container.extract_semantic_graph(), None, vp);
        assert_ne!(
            rgba_mixed_container, rgba_child_only_container,
            "mixed-content container must paint its direct_text prose instead of dropping it"
        );

        // 5. Synthetic SemanticGraph without direct_texts suppresses pure multi-child duplicate
        //    parent text, preserves unique parent prose, and terminates safely on cycles.
        let mut synth_dup = SemanticGraph::new("https://example.org/synth-dup", "Dup");
        let mut synth_parent = SemanticNode::new(NodeId(1), AriaRole::Generic, "Alpha Beta")
            .with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 300.0,
                height: 80.0,
            });
        synth_parent.children.extend([NodeId(2), NodeId(3)]);
        let c1 = SemanticNode::new(NodeId(2), AriaRole::Button, "Alpha").with_bounds(BoundingBox {
            x: 10.0,
            y: 10.0,
            width: 100.0,
            height: 30.0,
        });
        let c2 = SemanticNode::new(NodeId(3), AriaRole::Button, "Beta").with_bounds(BoundingBox {
            x: 10.0,
            y: 50.0,
            width: 100.0,
            height: 30.0,
        });
        synth_dup.upsert_node(synth_parent);
        synth_dup.upsert_node(c1.clone());
        synth_dup.upsert_node(c2.clone());

        let mut synth_empty = SemanticGraph::new("https://example.org/synth-dup", "Dup");
        let mut synth_empty_parent = SemanticNode::new(NodeId(1), AriaRole::Generic, "")
            .with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 300.0,
                height: 80.0,
            });
        synth_empty_parent.children.extend([NodeId(2), NodeId(3)]);
        synth_empty.upsert_node(synth_empty_parent);
        synth_empty.upsert_node(c1.clone());
        synth_empty.upsert_node(c2);

        let (_, _, rgba_synth_dup, _) = renderer.rasterize_rgba(&synth_dup, None, vp);
        let (_, _, rgba_synth_empty, _) = renderer.rasterize_rgba(&synth_empty, None, vp);
        assert_eq!(
            rgba_synth_dup, rgba_synth_empty,
            "synthetic container whose text equals joined descendant text must stay suppressed"
        );

        let mut synth_mixed = SemanticGraph::new("https://example.org/synth-mixed", "Mixed");
        let mut synth_mixed_parent =
            SemanticNode::new(NodeId(1), AriaRole::Generic, "Prefix Alpha").with_bounds(
                BoundingBox {
                    x: 10.0,
                    y: 10.0,
                    width: 300.0,
                    height: 80.0,
                },
            );
        synth_mixed_parent.children.push(NodeId(2));
        synth_mixed.upsert_node(synth_mixed_parent);
        synth_mixed.upsert_node(c1.clone());
        let mut synth_mixed_empty = SemanticGraph::new("https://example.org/synth-mixed", "Mixed");
        let mut synth_mixed_empty_parent = SemanticNode::new(NodeId(1), AriaRole::Generic, "")
            .with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 300.0,
                height: 80.0,
            });
        synth_mixed_empty_parent.children.push(NodeId(2));
        synth_mixed_empty.upsert_node(synth_mixed_empty_parent);
        synth_mixed_empty.upsert_node(c1);
        let (_, _, rgba_synth_mixed, _) = renderer.rasterize_rgba(&synth_mixed, None, vp);
        let (_, _, rgba_synth_mixed_empty, _) =
            renderer.rasterize_rgba(&synth_mixed_empty, None, vp);
        assert_ne!(
            rgba_synth_mixed, rgba_synth_mixed_empty,
            "synthetic mixed container with extra parent prose must not drop its text"
        );

        // Cyclic synthetic graph must terminate safely without infinite loops.
        let mut cyclic = SemanticGraph::new("https://example.org/cyclic", "Cyclic");
        let mut a =
            SemanticNode::new(NodeId(1), AriaRole::Generic, "Cycle A").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 200.0,
                height: 40.0,
            });
        a.children.push(NodeId(2));
        let mut b =
            SemanticNode::new(NodeId(2), AriaRole::Generic, "Cycle B").with_bounds(BoundingBox {
                x: 10.0,
                y: 60.0,
                width: 200.0,
                height: 40.0,
            });
        b.children.push(NodeId(1));
        cyclic.upsert_node(a);
        cyclic.upsert_node(b);
        let (cw, ch, crgba, _) = renderer.rasterize_rgba(&cyclic, None, vp);
        assert_eq!((cw, ch), (390, 200));
        assert_eq!(crgba.len(), (390 * 200 * 4) as usize);
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_keeps_logical_text_sizing_identical_at_3x_scale_factor() {
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let mut graph = SemanticGraph::new("https://example.org/mobile", "Mobile Page");
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Heading, "Welcome to Rust Browser").with_bounds(
                BoundingBox {
                    x: 12.0,
                    y: 12.0,
                    width: 366.0,
                    height: 40.0,
                },
            ),
        );
        graph.upsert_node(
            SemanticNode::new(
                NodeId(2),
                AriaRole::Paragraph,
                "Logical CSS coordinates must render identically regardless of display DPI.",
            )
            .with_bounds(BoundingBox {
                x: 12.0,
                y: 64.0,
                width: 366.0,
                height: 60.0,
            }),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(3), AriaRole::Button, "Continue").with_bounds(BoundingBox {
                x: 12.0,
                y: 136.0,
                width: 140.0,
                height: 36.0,
            }),
        );

        let renderer = CpuSoftwareRenderer::new();
        let (w1, h1, rgba_1x, _) =
            renderer.rasterize_rgba(&graph, None, LayoutViewport::new(390, 700, 1.0, 1.0));
        let (w3, h3, rgba_3x, _) =
            renderer.rasterize_rgba(&graph, None, LayoutViewport::new(390, 700, 3.0, 1.0));

        assert_eq!((w1, h1), (390, 700));
        assert_eq!((w3, h3), (390, 700));
        assert_eq!(
            rgba_1x, rgba_3x,
            "rendering at scale_factor=3.0 inside a 390x700 logical canvas must match scale_factor=1.0"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_omits_debug_boxes_on_unstyled_prose_and_underlines_links() {
        use crate::dom::NodeVisualStyle;
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let mut graph = SemanticGraph::new("https://example.org/clean", "Clean");
        // Dark header banner containing an unstyled <nav> and light-colored <a>
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Banner, "").with_bounds(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 400.0,
                height: 60.0,
            }),
        );
        graph.set_visual_style(
            NodeId(1),
            NodeVisualStyle {
                background_color: Some([15, 23, 42, 255]),
                ..NodeVisualStyle::default()
            },
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Navigation, "").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 380.0,
                height: 40.0,
            }),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(3), AriaRole::Link, "Docs").with_bounds(BoundingBox {
                x: 20.0,
                y: 15.0,
                width: 120.0,
                height: 30.0,
            }),
        );
        graph.set_visual_style(
            NodeId(3),
            NodeVisualStyle {
                color: Some([248, 250, 252, 255]),
                ..NodeVisualStyle::default()
            },
        );
        // Unstyled heading & paragraph on light canvas
        graph.upsert_node(
            SemanticNode::new(NodeId(4), AriaRole::Heading, "Title").with_bounds(BoundingBox {
                x: 20.0,
                y: 80.0,
                width: 360.0,
                height: 40.0,
            }),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(5), AriaRole::Paragraph, "Body copy").with_bounds(
                BoundingBox {
                    x: 20.0,
                    y: 130.0,
                    width: 360.0,
                    height: 36.0,
                },
            ),
        );
        // Unstyled button must retain subtle default fill/border
        graph.upsert_node(
            SemanticNode::new(NodeId(6), AriaRole::Button, "Go").with_bounds(BoundingBox {
                x: 20.0,
                y: 180.0,
                width: 100.0,
                height: 36.0,
            }),
        );

        let renderer = CpuSoftwareRenderer::new();
        let (w, _h, rgba, _) =
            renderer.rasterize_rgba(&graph, None, LayoutViewport::from_dimensions(400, 240));

        // Unstyled <nav> inside dark <header> must stay transparent (dark #0F172A, not grey box).
        let nav_bg = pixel_at(&rgba, w, 300, 30);
        assert_eq!(
            nav_bg,
            [15, 23, 42, 255],
            "unstyled <nav> must not paint an opaque grey box over dark <header>"
        );
        // Unstyled <a> inside dark <header> must NOT paint a light-blue wireframe box.
        let link_right_bg = pixel_at(&rgba, w, 120, 30);
        assert_eq!(
            link_right_bg,
            [15, 23, 42, 255],
            "unstyled <a> must not paint a light-blue box over dark <header>"
        );
        // Unstyled <h1> and <p> must NOT paint grey fill or 1px wireframe border on canvas #F8FAFC.
        assert_eq!(pixel_at(&rgba, w, 370, 80), [248, 250, 252, 255]);
        assert_eq!(pixel_at(&rgba, w, 370, 130), [248, 250, 252, 255]);
        // Unstyled <button> MUST still paint its subtle default fill (distinct from #F8FAFC).
        let btn_bg = pixel_at(&rgba, w, 100, 198);
        assert_ne!(
            btn_bg,
            [248, 250, 252, 255],
            "unstyled <button> should keep its subtle default fill"
        );

        // Verify <a> paints a clean underline beneath the shaped text (compare Link vs Paragraph).
        let mut graph_link = SemanticGraph::new("https://example.org/u", "U");
        graph_link.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Link, "Docs").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 120.0,
                height: 36.0,
            }),
        );
        graph_link.set_visual_style(
            NodeId(1),
            NodeVisualStyle {
                color: Some([3, 105, 161, 255]),
                font_size: Some(14.0),
                ..NodeVisualStyle::default()
            },
        );
        let mut graph_para = SemanticGraph::new("https://example.org/u", "U");
        graph_para.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Paragraph, "Docs").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 120.0,
                height: 36.0,
            }),
        );
        graph_para.set_visual_style(
            NodeId(1),
            NodeVisualStyle {
                color: Some([3, 105, 161, 255]),
                font_size: Some(14.0),
                ..NodeVisualStyle::default()
            },
        );
        let (_, _, rgba_link, _) =
            renderer.rasterize_rgba(&graph_link, None, LayoutViewport::from_dimensions(140, 56));
        let (_, _, rgba_para, _) =
            renderer.rasterize_rgba(&graph_para, None, LayoutViewport::from_dimensions(140, 56));
        let count_non_bg = |buf: &[u8]| -> usize {
            buf.as_chunks::<4>()
                .0
                .iter()
                .filter(|px| **px != [248, 250, 252, 255])
                .count()
        };
        assert!(
            count_non_bg(&rgba_link) > count_non_bg(&rgba_para) + 15,
            "Link should render an underline adding ink pixels beneath the shaped text"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_renders_mixed_inline_prose_without_dropping_words() {
        use crate::backend::{PureRustWebEngine, WebEngineBackend};

        let mixed_html = r#"<html><body>
            <p>A <span>memory-safe</span>, <strong>cross-platform</strong> browser engineered in <em>Rust 2024</em> with desktop and Android shells.</p>
            <ul><li><strong>Fast</strong>: 100% Pure Rust</li></ul>
        </body></html>"#;
        let plain_html = r#"<html><body>
            <p>A memory-safe, cross-platform browser engineered in Rust 2024 with desktop and Android shells.</p>
            <ul><li>Fast: 100% Pure Rust</li></ul>
        </body></html>"#;

        let mut eng_mixed = PureRustWebEngine::new();
        eng_mixed.set_viewport(640, 200);
        eng_mixed.load_html("https://example.org/mixed", mixed_html);

        let mut eng_plain = PureRustWebEngine::new();
        eng_plain.set_viewport(640, 200);
        eng_plain.load_html("https://example.org/plain", plain_html);

        let vp = LayoutViewport::from_dimensions(640, 200);
        let renderer = CpuSoftwareRenderer::new();
        let (_, _, rgba_mixed, _) =
            renderer.rasterize_rgba(&eng_mixed.extract_semantic_graph(), None, vp);
        let (_, _, rgba_plain, _) =
            renderer.rasterize_rgba(&eng_plain.extract_semantic_graph(), None, vp);

        assert_eq!(
            rgba_mixed, rgba_plain,
            "mixed inline <p> and <li> must paint the full composed text identically without dropping words or stacking spans vertically"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_honors_css_padding_and_role_inner_padding() {
        use crate::dom::NodeVisualStyle;
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let render_padded = |padding: f32| {
            let mut graph = SemanticGraph::new("https://example.org/pad", "Pad");
            graph.upsert_node(
                SemanticNode::new(NodeId(1), AriaRole::Paragraph, "Hi").with_bounds(BoundingBox {
                    x: 0.0,
                    y: 0.0,
                    width: 200.0,
                    height: 80.0,
                }),
            );
            graph.set_visual_style(
                NodeId(1),
                NodeVisualStyle {
                    color: Some([0, 255, 0, 255]),
                    background_color: Some([0, 0, 0, 255]),
                    font_size: Some(16.0),
                    padding,
                    ..NodeVisualStyle::default()
                },
            );
            let renderer = CpuSoftwareRenderer::new();
            renderer.rasterize_rgba(&graph, None, LayoutViewport::from_dimensions(200, 80))
        };

        let (w, h, rgba_zero, _) = render_padded(0.0);
        let (_, _, rgba_pad20, _) = render_padded(20.0);

        let min_green_xy = |rgba: &[u8]| -> (u32, u32) {
            let mut min_x = u32::MAX;
            let mut min_y = u32::MAX;
            for y in 0..h {
                for x in 0..w {
                    let px = pixel_at(rgba, w, x, y);
                    if px[1] > 40 && px[0] < 30 && px[2] < 30 {
                        min_x = min_x.min(x);
                        min_y = min_y.min(y);
                    }
                }
            }
            (min_x, min_y)
        };

        let (x0, y0) = min_green_xy(&rgba_zero);
        let (x20, y20) = min_green_xy(&rgba_pad20);
        assert!(
            x20 >= x0 + 15 && y20 >= y0 + 15,
            "CSS padding: 20px should shift text right and down: zero=({x0},{y0}) pad20=({x20},{y20})"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_scratch_reuses_context_bounds_cache_and_handles_reentrant_fallback() {
        use crate::backend::{SetOfMarkItem, SetOfMarkOverlay};
        use crate::dom::NodeVisualStyle;
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let mut graph = SemanticGraph::new("https://example.org/scratch", "Scratch");
        let mut hidden_parent = SemanticNode::new(NodeId(1), AriaRole::Generic, "Hidden Parent")
            .with_bounds(BoundingBox {
                x: 8.0,
                y: 8.0,
                width: 240.0,
                height: 40.0,
            });
        hidden_parent
            .attributes
            .insert("aria-hidden".to_owned(), "TRUE".to_owned());
        hidden_parent.children.push(NodeId(2));
        graph.upsert_node(hidden_parent);
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Paragraph, "Hidden Child").with_bounds(
                BoundingBox {
                    x: 8.0,
                    y: 8.0,
                    width: 200.0,
                    height: 30.0,
                },
            ),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(3), AriaRole::Heading, "Bold Title").with_bounds(
                BoundingBox {
                    x: 12.0,
                    y: 12.0,
                    width: 260.0,
                    height: 36.0,
                },
            ),
        );
        graph.set_visual_style(
            NodeId(3),
            NodeVisualStyle {
                font_weight: 700,
                ..NodeVisualStyle::default()
            },
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(4), AriaRole::Link, "Read More").with_bounds(BoundingBox {
                x: 12.0,
                y: 56.0,
                width: 140.0,
                height: 28.0,
            }),
        );
        // Off-screen node must be culled cleanly before styling/shaping.
        graph.upsert_node(
            SemanticNode::new(NodeId(5), AriaRole::Paragraph, "Offscreen").with_bounds(
                BoundingBox {
                    x: 2000.0,
                    y: 2000.0,
                    width: 120.0,
                    height: 30.0,
                },
            ),
        );

        let som = SetOfMarkOverlay {
            viewport_width: 320,
            viewport_height: 160,
            items: vec![SetOfMarkItem {
                mark_id: 1,
                node_id: NodeId(4),
                role: AriaRole::Link,
                label: "Read More".to_owned(),
                bounds: BoundingBox {
                    x: 12.0,
                    y: 56.0,
                    width: 140.0,
                    height: 28.0,
                },
            }],
        };

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(320, 160);
        let frame1 = renderer.rasterize_rgba(&graph, Some(&som), vp);
        let (dims1, cache_len1) = vector::test_scratch_stats();
        assert_eq!(dims1, Some((320, 160)));
        assert!(cache_len1 >= 2);

        let frame2 = renderer.rasterize_rgba(&graph, Some(&som), vp);
        assert_eq!(
            frame1, frame2,
            "reused RenderContext and layout cache must produce bit-identical pixels"
        );

        // Re-entrant call while thread-local scratch is already borrowed must fall back cleanly.
        let mut reentrant_frame = None;
        vector::test_with_borrowed_scratch(|| {
            reentrant_frame = Some(renderer.rasterize_rgba(&graph, Some(&som), vp));
        });
        assert_eq!(
            reentrant_frame.as_ref(),
            Some(&frame1),
            "re-entrant try_borrow_mut fallback must match normal rasterization output"
        );

        // Resized viewport replaces cached RenderContext dimensions.
        let vp_resized = LayoutViewport::from_dimensions(240, 120);
        let (rw, rh, _, _) = renderer.rasterize_rgba(&graph, None, vp_resized);
        assert_eq!((rw, rh), (240, 120));
        let (dims_resized, _) = vector::test_scratch_stats();
        assert_eq!(dims_resized, Some((240, 120)));

        // Stress layout cache beyond MAX_LAYOUT_CACHE_ENTRIES and verify deterministic cap.
        let mut many_texts = SemanticGraph::new("https://example.org/many", "Many");
        for i in 0..(vector_cache::MAX_LAYOUT_CACHE_ENTRIES + 64) {
            many_texts.upsert_node(
                SemanticNode::new(
                    NodeId(i as u64 + 1),
                    AriaRole::Paragraph,
                    format!("Unique cached text entry #{i}"),
                )
                .with_bounds(BoundingBox {
                    x: 4.0,
                    y: (i % 10) as f32 * 10.0,
                    width: 200.0,
                    height: 14.0,
                }),
            );
        }
        let _ = renderer.rasterize_rgba(&many_texts, None, vp);
        let (_, cache_len_capped) = vector::test_scratch_stats();
        assert!(
            cache_len_capped <= vector_cache::MAX_LAYOUT_CACHE_ENTRIES,
            "layout cache len {cache_len_capped} exceeded cap {}",
            vector_cache::MAX_LAYOUT_CACHE_ENTRIES
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_handles_deep_nested_wrappers_and_static_grid() {
        use crate::semantic::{BoundingBox, NodeId, SemanticNode};

        let mut nested = SemanticGraph::new("https://example.org/nested-2000", "Nested");
        let total = 2_000u64;
        for i in 1..total {
            let mut wrapper =
                SemanticNode::new(NodeId(i), AriaRole::Generic, "").with_bounds(BoundingBox {
                    x: 4.0,
                    y: 4.0,
                    width: 300.0,
                    height: 40.0,
                });
            wrapper.children.push(NodeId(i + 1));
            nested.upsert_node(wrapper);
        }
        nested.upsert_node(
            SemanticNode::new(NodeId(total), AriaRole::Paragraph, "Deep leaf text").with_bounds(
                BoundingBox {
                    x: 4.0,
                    y: 4.0,
                    width: 300.0,
                    height: 40.0,
                },
            ),
        );

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(320, 80);
        let first = renderer.rasterize_rgba(&nested, None, vp);
        let second = renderer.rasterize_rgba(&nested, None, vp);
        assert_eq!(first, second);
        assert_eq!((first.0, first.1), (320, 80));

        // 257-node static visible text grid parity across cold and warm layout cache frames.
        let mut grid = SemanticGraph::new("https://example.org/grid-257", "Grid");
        for i in 0..257u64 {
            let col = (i % 16) as f32;
            let row = (i / 16) as f32;
            grid.upsert_node(
                SemanticNode::new(NodeId(i + 1), AriaRole::Paragraph, format!("Cell {i}"))
                    .with_bounds(BoundingBox {
                        x: col * 40.0,
                        y: row * 20.0,
                        width: 38.0,
                        height: 18.0,
                    }),
            );
        }
        let grid_vp = LayoutViewport::from_dimensions(640, 360);
        let g1 = renderer.rasterize_rgba(&grid, None, grid_vp);
        let g2 = renderer.rasterize_rgba(&grid, None, grid_vp);
        assert_eq!(g1, g2);
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_composes_mixed_inline_generic_text_blocks_without_overlap() {
        use crate::backend::{PureRustWebEngine, WebEngineBackend};

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(480, 120);

        for tag in ["blockquote", "dt", "dd", "figcaption", "summary", "legend"] {
            let mixed_html = format!(
                r#"<html><body><{tag} id="blk">Lead <strong>bold</strong> and <code>code</code> plus <a href="/doc">link</a></{tag}></body></html>"#
            );
            let plain_html = format!(
                r#"<html><body><{tag} id="blk">Lead bold and code plus link</{tag}></body></html>"#
            );

            let mut eng_mixed = PureRustWebEngine::new();
            eng_mixed.set_viewport(480, 120);
            eng_mixed.load_html("https://example.org/mixed-block", &mixed_html);

            let mut eng_plain = PureRustWebEngine::new();
            eng_plain.set_viewport(480, 120);
            eng_plain.load_html("https://example.org/plain-block", &plain_html);

            let mixed_graph = eng_mixed.extract_semantic_graph();
            let blk_node = mixed_graph
                .nodes
                .values()
                .find(|n| n.attributes.get("id").map(String::as_str) == Some("blk"))
                .unwrap_or_else(|| panic!("expected <{tag} id=\"blk\"> semantic node"));
            assert_eq!(blk_node.text, "Lead bold and code plus link");
            assert!(
                mixed_graph
                    .visual_style(blk_node.id)
                    .is_some_and(|v| v.composed_inline_block),
                "<{tag}> with mixed phrasing children must record composed_inline_block = true"
            );

            let (_, _, rgba_mixed, _) = renderer.rasterize_rgba(&mixed_graph, None, vp);
            let (_, _, rgba_plain, _) =
                renderer.rasterize_rgba(&eng_plain.extract_semantic_graph(), None, vp);
            assert_eq!(
                rgba_mixed, rgba_plain,
                "mixed inline <{tag}> must paint once without overlapping child text"
            );
        }

        // Single-child link exemption must remain intact so standalone heading/blockquote links
        // keep their own interactive box and link styling.
        let mut eng_link = PureRustWebEngine::new();
        eng_link.set_viewport(480, 120);
        eng_link.load_html(
            "https://example.org/single-link",
            r#"<html><body><blockquote id="bq-link"><a href="/ref">Only Link</a></blockquote></body></html>"#,
        );
        let link_graph = eng_link.extract_semantic_graph();
        let bq_node = link_graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some("bq-link"))
            .expect("expected blockquote node");
        assert!(
            link_graph
                .visual_style(bq_node.id)
                .is_some_and(|v| !v.composed_inline_block),
            "single-child <a> wrapper must stay exempt from composed_inline_block"
        );
    }

    #[cfg(feature = "vector-render")]
    #[test]
    fn vector_renderer_pools_pixmap_and_produces_deterministic_scrolled_frames() {
        use crate::backend::{PureRustWebEngine, WebEngineBackend};

        let mut engine = PureRustWebEngine::new();
        engine.set_viewport(320, 160);
        let mut html = String::from("<html><body><main>");
        for i in 0..16 {
            html.push_str(&format!(
                "<p style=\"height: 36px;\">Pooled frame row {i}</p>"
            ));
        }
        html.push_str("</main></body></html>");
        engine.load_html("https://example.org/pooled", &html);

        let graph = engine.extract_semantic_graph();
        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(320, 160);

        let top_frame_1 = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 1.0);
        assert_eq!(vector::test_scratch_stats().0, Some((320, 160)));
        assert_eq!(vector::test_pixmap_dims(), Some((320, 160)));

        // Render an intermediate scrolled frame to ensure pooled buffers are cleared cleanly.
        let scrolled_frame = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 180.0, 1.0);
        assert_ne!(
            top_frame_1.2, scrolled_frame.2,
            "scrolled frame must differ from top-of-page frame"
        );
        assert_eq!(vector::test_pixmap_dims(), Some((320, 160)));

        // Returning to scroll_y = 0.0 on the pooled RenderContext + Pixmap must be bit-identical.
        let top_frame_2 = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 1.0);
        assert_eq!(
            top_frame_1, top_frame_2,
            "pooled RenderContext + Pixmap must produce bit-identical deterministic output"
        );

        // Resizing updates both cached RenderContext and Pixmap dimensions.
        let vp_small = LayoutViewport::from_dimensions(200, 100);
        let resized = renderer.rasterize_rgba_with_scroll(&graph, None, vp_small, 0.0, 0.0, 1.0);
        assert_eq!((resized.0, resized.1), (200, 100));
        assert_eq!(vector::test_scratch_stats().0, Some((200, 100)));
        assert_eq!(vector::test_pixmap_dims(), Some((200, 100)));
    }
}
