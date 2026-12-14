#![forbid(unsafe_code)]
//! GPU-free Pure-Rust headless screenshot rasterizer and Set-of-Mark visual overlay renderer.
//!
//! Provides [`ScreenshotRenderer`], [`CpuSoftwareRenderer`], and [`AutoFallbackRenderer`] so
//! headless Linux, macOS, Windows, Android, and iOS environments can capture deterministic PNG
//! screenshots with optional Set-of-Mark `(x, y, w, h)` bounding boxes and numeric marker badges
//! without `/dev/dri`, Vulkan, or `wgpu`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, SetOfMarkItem, SetOfMarkOverlay};
use crate::layout::LayoutViewport;
use crate::semantic::{AriaRole, BoundingBox, SemanticGraph, SemanticNode};

/// Safe upper bound for framebuffer width or height in pixels (`4096x4096` = 64 MiB RGBA8)
/// to prevent out-of-memory allocations on extreme or untrusted viewport sizes.
pub const MAX_RENDER_DIMENSION: u32 = 4096;

/// Standard 8-byte PNG file signature (`\x89PNG\r\n\x1a\n`).
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Maximum payload length for a single RFC 1951 Deflate stored block (`u16::MAX`).
const MAX_DEFLATE_STORED_BLOCK: usize = 65_535;

/// Adler-32 prime modulus (RFC 1950).
const ADLER32_MOD: u32 = 65_521;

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
/// Draws semantic node bounding boxes color-coded by [`AriaRole`], overlays optional Set-of-Mark
/// `(x, y, w, h)` bounding rectangles with deterministic numeric marker badges, and encodes
/// standard RGBA8 PNG bytes using pure-Rust CRC-32, Adler-32, and zlib/deflate stored blocks.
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
    pub(crate) fn rasterize_rgba(
        &self,
        graph: &SemanticGraph,
        som: Option<&SetOfMarkOverlay>,
        viewport: LayoutViewport,
    ) -> (u32, u32, Vec<u8>, usize) {
        let sanitized = viewport.sanitized();
        let width = sanitized.width.clamp(1, self.max_dimension);
        let height = sanitized.height.clamp(1, self.max_dimension);

        let mut canvas = RgbaCanvas::new(width, height, [248, 250, 252, 255]);

        // Draw semantic nodes in deterministic NodeId order.
        for node in graph.nodes.values() {
            draw_semantic_node(&mut canvas, node);
        }

        // Draw optional Set-of-Mark overlays on top of semantic boxes.
        let mut som_marker_count = 0usize;
        if let Some(overlay) = som {
            for item in &overlay.items {
                if draw_som_item(&mut canvas, item) {
                    som_marker_count += 1;
                }
            }
        }

        (width, height, canvas.pixels, som_marker_count)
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
            // No hardware GPU backend is compiled/attached in GPU-free headless builds;
            // fall back cleanly to the Pure-Rust CPU software rasterizer.
            RenderMode::Auto | RenderMode::GpuVello => self.cpu.render_png(graph, som, viewport),
        }
    }
}

/// Bounded RGBA8 pixel framebuffer for Pure-Rust 2D rasterization.
struct RgbaCanvas {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

impl RgbaCanvas {
    fn new(width: u32, height: u32, clear: [u8; 4]) -> Self {
        let pixel_count = (width as usize).saturating_mul(height as usize);
        let mut pixels = Vec::with_capacity(pixel_count.saturating_mul(4));
        for _ in 0..pixel_count {
            pixels.extend_from_slice(&clear);
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    /// Clips a [`BoundingBox`] to canvas pixel bounds `(x0, y0, x1, y1)` where `x0 < x1` and `y0 < y1`.
    fn clip_bounds(&self, bounds: BoundingBox) -> Option<(u32, u32, u32, u32)> {
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            return None;
        }
        let max_w = self.width as f32;
        let max_h = self.height as f32;
        let x0_f = bounds.x.clamp(0.0, max_w);
        let y0_f = bounds.y.clamp(0.0, max_h);
        let x1_f = (bounds.x + bounds.width).clamp(0.0, max_w);
        let y1_f = (bounds.y + bounds.height).clamp(0.0, max_h);

        let x0 = (x0_f.floor() as u32).min(self.width);
        let y0 = (y0_f.floor() as u32).min(self.height);
        let x1 = (x1_f.ceil() as u32).min(self.width);
        let y1 = (y1_f.ceil() as u32).min(self.height);

        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some((x0, y0, x1, y1))
    }

    #[inline]
    fn blend_pixel(&mut self, x: u32, y: u32, rgba: [u8; 4]) {
        if x >= self.width || y >= self.height {
            return;
        }
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * 4;
        let alpha = u16::from(rgba[3]);
        if alpha == 0 {
            return;
        }
        if alpha == 255 {
            self.pixels[idx..idx + 4].copy_from_slice(&rgba);
            return;
        }
        let inv = 255 - alpha;
        for channel in 0..3 {
            let src = u16::from(rgba[channel]);
            let dst = u16::from(self.pixels[idx + channel]);
            self.pixels[idx + channel] = ((src * alpha + dst * inv + 127) / 255) as u8;
        }
        self.pixels[idx + 3] = 255;
    }

    fn fill_rect(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, rgba: [u8; 4]) {
        let x0 = x0.min(self.width);
        let y0 = y0.min(self.height);
        let x1 = x1.min(self.width);
        let y1 = y1.min(self.height);
        for y in y0..y1 {
            for x in x0..x1 {
                self.blend_pixel(x, y, rgba);
            }
        }
    }

    fn stroke_rect(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, thickness: u32, rgba: [u8; 4]) {
        if x1 <= x0 || y1 <= y0 || thickness == 0 {
            return;
        }
        let t = thickness;
        let top_end = y0.saturating_add(t).min(y1);
        let bot_start = y1.saturating_sub(t).max(y0);
        let left_end = x0.saturating_add(t).min(x1);
        let right_start = x1.saturating_sub(t).max(x0);

        self.fill_rect(x0, y0, x1, top_end, rgba);
        self.fill_rect(x0, bot_start, x1, y1, rgba);
        self.fill_rect(x0, top_end, left_end, bot_start, rgba);
        self.fill_rect(right_start, top_end, x1, bot_start, rgba);
    }

    /// Draws a deterministic numeric badge (e.g. `1`, `12`) at `(origin_x, origin_y)` using a
    /// built-in 3x5 pixel bitmap font.
    fn draw_marker_badge(&mut self, origin_x: u32, origin_y: u32, mark_id: u32) {
        let label = mark_id.to_string();
        let digit_count = label.len() as u32;
        let glyph_w = 3u32;
        let glyph_h = 5u32;
        let spacing = 1u32;
        let pad_x = 3u32;
        let pad_y = 2u32;

        let text_w = digit_count
            .saturating_mul(glyph_w)
            .saturating_add(digit_count.saturating_sub(1).saturating_mul(spacing));
        let badge_w = text_w.saturating_add(pad_x.saturating_mul(2));
        let badge_h = glyph_h.saturating_add(pad_y.saturating_mul(2));

        let bx0 = origin_x.min(self.width.saturating_sub(badge_w.min(self.width)));
        let by0 = origin_y.min(self.height.saturating_sub(badge_h.min(self.height)));
        let bx1 = bx0.saturating_add(badge_w).min(self.width);
        let by1 = by0.saturating_add(badge_h).min(self.height);

        // High-contrast crimson badge background with white crisp bitmap digits.
        self.fill_rect(bx0, by0, bx1, by1, [220, 38, 38, 255]);

        let mut cursor_x = bx0.saturating_add(pad_x);
        let cursor_y = by0.saturating_add(pad_y);
        for byte in label.bytes() {
            if byte.is_ascii_digit() {
                let glyph = DIGIT_FONT_3X5[(byte - b'0') as usize];
                for (row_idx, &row_bits) in glyph.iter().enumerate() {
                    for col_idx in 0..3u32 {
                        if (row_bits & (1 << (2 - col_idx))) != 0 {
                            self.blend_pixel(
                                cursor_x.saturating_add(col_idx),
                                cursor_y.saturating_add(row_idx as u32),
                                [255, 255, 255, 255],
                            );
                        }
                    }
                }
            }
            cursor_x = cursor_x.saturating_add(glyph_w + spacing);
        }
    }
}

/// Crisp 3x5 bitmap glyphs for ASCII digits `'0'..='9'`.
const DIGIT_FONT_3X5: [[u8; 5]; 10] = [
    [0b111, 0b101, 0b101, 0b101, 0b111], // 0
    [0b010, 0b110, 0b010, 0b010, 0b111], // 1
    [0b111, 0b001, 0b111, 0b100, 0b111], // 2
    [0b111, 0b001, 0b111, 0b001, 0b111], // 3
    [0b101, 0b101, 0b111, 0b001, 0b001], // 4
    [0b111, 0b100, 0b111, 0b001, 0b111], // 5
    [0b111, 0b100, 0b111, 0b101, 0b111], // 6
    [0b111, 0b001, 0b001, 0b010, 0b010], // 7
    [0b111, 0b101, 0b111, 0b101, 0b111], // 8
    [0b111, 0b101, 0b111, 0b001, 0b111], // 9
];

/// Returns `(fill_rgba, border_rgba)` styling for a semantic node's [`AriaRole`].
const fn role_palette(role: &AriaRole) -> ([u8; 4], [u8; 4]) {
    match role {
        AriaRole::Document => ([255, 255, 255, 255], [226, 232, 240, 255]),
        AriaRole::Main | AriaRole::Article | AriaRole::Region | AriaRole::Form => {
            ([241, 245, 249, 180], [203, 213, 225, 255])
        }
        AriaRole::Navigation | AriaRole::Banner | AriaRole::ContentInfo | AriaRole::Search => {
            ([226, 232, 240, 200], [148, 163, 184, 255])
        }
        AriaRole::Heading => ([30, 41, 59, 45], [51, 65, 85, 200]),
        AriaRole::Paragraph | AriaRole::List | AriaRole::ListItem => {
            ([248, 250, 252, 160], [203, 213, 225, 180])
        }
        AriaRole::CodeBlock => ([224, 231, 255, 210], [99, 102, 241, 220]),
        AriaRole::Button | AriaRole::Tab => ([219, 234, 254, 235], [37, 99, 235, 255]),
        AriaRole::Link => ([224, 242, 254, 220], [2, 132, 199, 255]),
        AriaRole::TextBox | AriaRole::ComboBox => ([255, 255, 255, 255], [71, 85, 105, 255]),
        AriaRole::CheckBox | AriaRole::Radio => ([236, 253, 245, 235], [5, 150, 105, 255]),
        AriaRole::Image => ([243, 232, 255, 220], [147, 51, 234, 220]),
        AriaRole::Dialog | AriaRole::Alert | AriaRole::Status => {
            ([254, 243, 199, 235], [217, 119, 6, 255])
        }
        AriaRole::Table
        | AriaRole::Row
        | AriaRole::Cell
        | AriaRole::TabList
        | AriaRole::TabPanel => ([241, 245, 249, 190], [148, 163, 184, 220]),
        AriaRole::Generic => ([241, 245, 249, 90], [203, 213, 225, 140]),
    }
}

fn draw_semantic_node(canvas: &mut RgbaCanvas, node: &SemanticNode) {
    if node.is_hidden() {
        return;
    }
    let Some(bounds) = node.bounds else {
        return;
    };
    let Some((x0, y0, x1, y1)) = canvas.clip_bounds(bounds) else {
        return;
    };
    let (fill, border) = role_palette(&node.role);
    canvas.fill_rect(x0, y0, x1, y1, fill);
    canvas.stroke_rect(x0, y0, x1, y1, 1, border);
}

fn draw_som_item(canvas: &mut RgbaCanvas, item: &SetOfMarkItem) -> bool {
    let Some((x0, y0, x1, y1)) = canvas.clip_bounds(item.bounds) else {
        return false;
    };
    // Subtle translucent crimson tint + 2px high-contrast Set-of-Mark bounding box.
    canvas.fill_rect(x0, y0, x1, y1, [239, 68, 68, 36]);
    canvas.stroke_rect(x0, y0, x1, y1, 2, [220, 38, 38, 255]);
    canvas.draw_marker_badge(x0, y0, item.mark_id);
    true
}

/// Computes the standard IEEE 802.3 CRC-32 checksum over `chunk_type` followed by `data`.
fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Appends a length-prefixed, CRC32-authenticated PNG chunk to `out`.
fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = data.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Streaming RFC 1950 zlib + RFC 1951 Deflate stored-block encoder with incremental Adler-32.
struct ZlibStoredWriter {
    out: Vec<u8>,
    pending: Vec<u8>,
    adler_s1: u32,
    adler_s2: u32,
}

impl ZlibStoredWriter {
    fn new(estimated_uncompressed: usize) -> Self {
        let blocks = (estimated_uncompressed / MAX_DEFLATE_STORED_BLOCK) + 1;
        let mut out = Vec::with_capacity(estimated_uncompressed + blocks * 5 + 6);
        // Zlib header: CMF = 0x78 (deflate, 32K window), FLG = 0x01 (check bits valid, no dict).
        out.push(0x78);
        out.push(0x01);
        Self {
            out,
            pending: Vec::with_capacity(estimated_uncompressed.min(MAX_DEFLATE_STORED_BLOCK)),
            adler_s1: 1,
            adler_s2: 0,
        }
    }

    fn write_bytes(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.pending.len() == MAX_DEFLATE_STORED_BLOCK {
                self.flush_block(false);
            }
            let space = MAX_DEFLATE_STORED_BLOCK - self.pending.len();
            let take = space.min(data.len());
            let slice = &data[..take];
            self.pending.extend_from_slice(slice);
            for &b in slice {
                self.adler_s1 = (self.adler_s1 + u32::from(b)) % ADLER32_MOD;
                self.adler_s2 = (self.adler_s2 + self.adler_s1) % ADLER32_MOD;
            }
            data = &data[take..];
        }
    }

    fn flush_block(&mut self, is_final: bool) {
        let len = self.pending.len() as u16;
        let nlen = !len;
        self.out.push(u8::from(is_final));
        self.out.extend_from_slice(&len.to_le_bytes());
        self.out.extend_from_slice(&nlen.to_le_bytes());
        self.out.extend_from_slice(&self.pending);
        self.pending.clear();
    }

    fn finish(mut self) -> Vec<u8> {
        self.flush_block(true);
        let adler32 = (self.adler_s2 << 16) | self.adler_s1;
        self.out.extend_from_slice(&adler32.to_be_bytes());
        self.out
    }
}

/// Encodes an RGBA8 pixel buffer (`width * height * 4` bytes) into standard PNG bytes.
pub(crate) fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize) * 4;
    let total_scanline_bytes = (height as usize) * (1 + row_bytes);

    let mut zlib = ZlibStoredWriter::new(total_scanline_bytes);
    for y in 0..(height as usize) {
        // Filter type 0 (None) followed by raw RGBA scanline.
        zlib.write_bytes(&[0u8]);
        let start = y * row_bytes;
        zlib.write_bytes(&rgba[start..start + row_bytes]);
    }
    let idat_payload = zlib.finish();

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
    fn zlib_stored_writer_handles_multi_block_payloads() {
        let payload = vec![0x42u8; MAX_DEFLATE_STORED_BLOCK + 10];
        let mut writer = ZlibStoredWriter::new(payload.len());
        writer.write_bytes(&payload);
        let encoded = writer.finish();
        // Header (2) + Block 1 (5 + 65535) + Block 2 (5 + 10) + Adler32 (4)
        assert_eq!(
            encoded.len(),
            2 + (5 + MAX_DEFLATE_STORED_BLOCK) + (5 + 10) + 4
        );
        assert_eq!(encoded[0], 0x78);
        assert_eq!(encoded[1], 0x01);
        assert_eq!(encoded[2], 0x00); // First block is non-final
        assert_eq!(encoded[2 + 5 + MAX_DEFLATE_STORED_BLOCK], 0x01); // Second block is final
    }
}
