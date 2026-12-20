//! Deterministic pixel-level regression tests for viewport clipping on scrolled nodes and
//! proportional `viewport_zoom` scaling across both `vector-render` and `--no-default-features`
//! wireframe builds.

use crate::layout::LayoutViewport;
use crate::semantic::{AriaRole, BoundingBox, NodeId, SemanticGraph, SemanticNode};

use super::CpuSoftwareRenderer;

#[inline]
fn pixel_at(rgba: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
    let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
    [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
}

#[cfg(feature = "vector-render")]
mod vector_scroll_zoom_tests {
    use crate::dom::NodeVisualStyle;

    use super::*;

    const CANVAS_BG: [u8; 4] = [248, 250, 252, 255];

    fn is_close_rgb(px: [u8; 4], target: [u8; 4], tol: u8) -> bool {
        px[0].abs_diff(target[0]) <= tol
            && px[1].abs_diff(target[1]) <= tol
            && px[2].abs_diff(target[2]) <= tol
    }

    #[test]
    fn vector_partial_scroll_clips_top_without_pinning_text_or_phantom_fold_border() {
        let mut graph = SemanticGraph::new("https://example.org/scroll-clip", "Scroll Clip");
        let border_color = [220, 38, 38, 255];
        let fill_color = [255, 255, 255, 255];
        let text_color = [15, 23, 42, 255];
        let long_text = "Line one alpha bravo charlie delta echo foxtrot golf hotel india juliet \
                         kilo lima mike november oscar papa quebec romeo sierra tango uniform \
                         victor whiskey xray yankee zulu second third fourth fifth sixth seventh";

        let node_id = NodeId(1);
        graph.upsert_node(
            SemanticNode::new(node_id, AriaRole::Paragraph, long_text).with_bounds(BoundingBox {
                x: 20.0,
                y: 20.0,
                width: 240.0,
                height: 200.0,
            }),
        );
        graph.set_visual_style(
            node_id,
            NodeVisualStyle {
                background_color: Some(fill_color),
                color: Some(text_color),
                border_color: Some(border_color),
                border_width: 4.0,
                padding: 8.0,
                font_size: Some(16.0),
                ..NodeVisualStyle::default()
            },
        );

        let renderer = CpuSoftwareRenderer::new();
        // Capture full unclipped reference (height 260) and partially scrolled viewport (scroll_y = 100).
        let full_vp = LayoutViewport::from_dimensions(280, 260);
        let (_, _, full_rgba, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, full_vp, 0.0, 0.0, 1.0);

        let scroll_y = 100u32;
        let scrolled_vp = LayoutViewport::from_dimensions(280, 140);
        let (w, h, scrolled_rgba, _) = renderer.rasterize_rgba_with_scroll(
            &graph,
            None,
            scrolled_vp,
            0.0,
            scroll_y as f32,
            1.0,
        );
        assert_eq!((w, h), (280, 140));

        let scrolled_slice = scrolled_rgba.as_slice();

        // 1. No phantom red border along y = 0..4 inside the box interior (x in 40..240).
        let red_pixels_at_fold = (0..4u32)
            .flat_map(|y| (40..240u32).map(move |x| pixel_at(scrolled_slice, w, x, y)))
            .filter(|&px| is_close_rgb(px, border_color, 25))
            .count();
        assert_eq!(
            red_pixels_at_fold, 0,
            "partially scrolled box must not paint a phantom top border along y = 0"
        );

        // 2. True bottom border at projected y = (20 + 200) - 100 = 120 must still be painted.
        let red_pixels_at_bottom = (118..=122u32)
            .flat_map(|y| (40..240u32).map(move |x| pixel_at(scrolled_slice, w, x, y)))
            .filter(|&px| is_close_rgb(px, border_color, 25))
            .count();
        assert!(
            red_pixels_at_bottom > 100,
            "true bottom border must remain visible at projected y = 120 (got {red_pixels_at_bottom})"
        );

        // 3. Visible scrolled rows must match the shifted rows [scroll_y .. scroll_y + h)
        // of the unclipped full capture (proving lower lines sit at their true vertical offset
        // rather than pinning line 1 to y = 0). Allow <= 2 LSB anti-aliasing variance strictly on
        // the y = 0 clip boundary row; all interior rows (y >= 1) must match within 1 LSB.
        let mut mismatched_pixels = 0usize;
        let mut dark_text_pixels = 0usize;
        for y in 0..h {
            let tol = if y == 0 { 2 } else { 1 };
            for x in 0..w {
                let expected = pixel_at(&full_rgba, w, x, y + scroll_y);
                let actual = pixel_at(&scrolled_rgba, w, x, y);
                if !is_close_rgb(expected, actual, tol) || expected[3].abs_diff(actual[3]) > tol {
                    mismatched_pixels += 1;
                }
                if (32..248).contains(&x) && y < 110 && is_close_rgb(actual, text_color, 40) {
                    dark_text_pixels += 1;
                }
            }
        }
        assert!(
            dark_text_pixels > 50,
            "expected visible lower-line text pixels in scrolled viewport, got {dark_text_pixels}"
        );
        assert_eq!(
            mismatched_pixels, 0,
            "scrolled viewport pixels must exactly match shifted slice of unclipped frame"
        );

        // 4. Pooled RenderContext + Pixmap reuse must remain bit-identical across repeated frames.
        let (_, _, scrolled_rgba_repeat, _) = renderer.rasterize_rgba_with_scroll(
            &graph,
            None,
            scrolled_vp,
            0.0,
            scroll_y as f32,
            1.0,
        );
        assert_eq!(
            scrolled_rgba, scrolled_rgba_repeat,
            "repeated scrolled frame on pooled RenderContext/Pixmap must be bit-identical"
        );
    }

    #[test]
    fn vector_viewport_zoom_scales_typography_padding_and_border_strokes() {
        let mut graph = SemanticGraph::new("https://example.org/zoom-scale", "Zoom Scale");
        let border_color = [220, 38, 38, 255];
        let fill_color = [255, 255, 255, 255];
        let text_color = [15, 23, 42, 255];

        let node_id = NodeId(1);
        graph.upsert_node(
            SemanticNode::new(node_id, AriaRole::Paragraph, "Hg").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 140.0,
                height: 60.0,
            }),
        );
        graph.set_visual_style(
            node_id,
            NodeVisualStyle {
                background_color: Some(fill_color),
                color: Some(text_color),
                border_color: Some(border_color),
                border_width: 2.0,
                padding: 8.0,
                font_size: Some(16.0),
                font_weight: 700,
                ..NodeVisualStyle::default()
            },
        );

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(360, 200);

        let measure = |zoom: f32| -> (u32, u32, usize) {
            let (w, h, rgba, _) =
                renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, zoom);
            let mut min_y = h;
            let mut max_y = 0u32;
            let mut min_x = w;
            let mut max_x = 0u32;
            let mut top_border_rows = 0usize;

            // Measure top border thickness along vertical slice through the box center.
            let mid_x = (10.0 * zoom + 70.0 * zoom).round() as u32;
            let top_y_center = (10.0 * zoom).round() as u32;
            for y in top_y_center.saturating_sub(6)..=(top_y_center + 6).min(h - 1) {
                let px = pixel_at(&rgba, w, mid_x, y);
                if px[0] > 180 && px[1] < 120 && px[2] < 120 {
                    top_border_rows += 1;
                }
            }

            // Measure glyph ink bounding box (dark pixels inside the white interior).
            let inner_x0 = (10.0 * zoom + 4.0 * zoom).ceil() as u32;
            let inner_x1 = (150.0 * zoom - 4.0 * zoom).floor() as u32;
            let inner_y0 = (10.0 * zoom + 4.0 * zoom).ceil() as u32;
            let inner_y1 = (70.0 * zoom - 4.0 * zoom).floor() as u32;
            for y in inner_y0..inner_y1.min(h) {
                for x in inner_x0..inner_x1.min(w) {
                    let px = pixel_at(&rgba, w, x, y);
                    if px != fill_color && px != CANVAS_BG && px[0] < 180 && px[1] < 180 {
                        min_y = min_y.min(y);
                        max_y = max_y.max(y);
                        min_x = min_x.min(x);
                        max_x = max_x.max(x);
                    }
                }
            }
            assert!(
                max_y >= min_y && max_x >= min_x,
                "expected non-empty glyph ink at zoom {zoom}"
            );
            (max_y - min_y + 1, max_x - min_x + 1, top_border_rows)
        };

        let (h_1x, w_1x, border_1x) = measure(1.0);
        let (h_15x, w_15x, border_15x) = measure(1.5);
        let (h_2x, w_2x, border_2x) = measure(2.0);

        assert!(
            h_15x > h_1x && h_2x > h_15x,
            "glyph ink height must scale with viewport_zoom: 1.0x={h_1x}, 1.5x={h_15x}, 2.0x={h_2x}"
        );
        assert!(
            w_15x > w_1x && w_2x > w_15x,
            "glyph ink width must scale with viewport_zoom: 1.0x={w_1x}, 1.5x={w_15x}, 2.0x={w_2x}"
        );
        assert!(
            border_2x > border_1x && border_15x >= border_1x,
            "border stroke thickness must scale with viewport_zoom: 1.0x={border_1x}, 1.5x={border_15x}, 2.0x={border_2x}"
        );

        // Verify returning to 1.0x after 1.5x/2.0x produces bit-identical output (no stale cache hits).
        let frame_1x_a = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 1.0);
        let _frame_2x = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 2.0);
        let frame_1x_b = renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 1.0);
        assert_eq!(
            frame_1x_a, frame_1x_b,
            "BoundedLayoutCache must not return stale zoomed layout when returning to 1.0x"
        );
    }
}

#[cfg(not(feature = "vector-render"))]
mod wireframe_scroll_zoom_tests {
    use super::super::role_palette;
    use super::*;

    #[test]
    fn wireframe_partial_scroll_omits_phantom_borders_on_clipped_edges() {
        let mut graph = SemanticGraph::new("https://example.org/wire-clip", "Wire Clip");
        let role = AriaRole::Button;
        let (_fill, border) = role_palette(&role);
        graph.upsert_node(
            SemanticNode::new(NodeId(1), role, "Tall Button").with_bounds(BoundingBox {
                x: 20.0,
                y: 10.0,
                width: 120.0,
                height: 160.0,
            }),
        );

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(160, 100);
        // Scroll down by 60px -> projected box is y in [-50, 110], clipped at BOTH top and bottom.
        let (w, h, rgba_tb, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 60.0, 1.0);
        assert_eq!((w, h), (160, 100));

        // Interior of top edge (y = 0) and bottom edge (y = h - 1) must NOT have border color.
        for x in 25..135u32 {
            assert_ne!(
                pixel_at(&rgba_tb, w, x, 0),
                border,
                "clipped top edge must not paint phantom border at ({x}, 0)"
            );
            assert_ne!(
                pixel_at(&rgba_tb, w, x, h - 1),
                border,
                "clipped bottom edge must not paint phantom border at ({x}, {})",
                h - 1
            );
        }
        // Unclipped left (x = 20) and right (x = 139) edges MUST still paint border color.
        assert_eq!(pixel_at(&rgba_tb, w, 20, 50), border);
        assert_eq!(pixel_at(&rgba_tb, w, 139, 50), border);

        // Scroll down by 90px -> projected box is y in [-80, 80], clipped ONLY at top.
        let (_, _, rgba_top_only, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 90.0, 1.0);
        for x in 25..135u32 {
            assert_ne!(
                pixel_at(&rgba_top_only, w, x, 0),
                border,
                "clipped top edge must not paint phantom border at ({x}, 0)"
            );
            assert_eq!(
                pixel_at(&rgba_top_only, w, x, 79),
                border,
                "unclipped bottom edge must paint border at ({x}, 79)"
            );
        }

        // Scroll horizontally so left edge is clipped (x in [-30, 90]) while right is visible.
        let (_, _, rgba_left, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, vp, 50.0, 0.0, 1.0);
        assert_ne!(
            pixel_at(&rgba_left, w, 0, 50),
            border,
            "clipped left edge must not paint phantom border at (0, 50)"
        );
        assert_eq!(
            pixel_at(&rgba_left, w, 89, 50),
            border,
            "unclipped right edge must paint border at (89, 50)"
        );
    }

    #[test]
    fn wireframe_viewport_zoom_scales_box_and_border_thickness() {
        let mut graph = SemanticGraph::new("https://example.org/wire-zoom", "Wire Zoom");
        let role = AriaRole::Button;
        let (_fill, border) = role_palette(&role);
        graph.upsert_node(
            SemanticNode::new(NodeId(1), role, "Zoom Button").with_bounds(BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 40.0,
                height: 20.0,
            }),
        );

        let renderer = CpuSoftwareRenderer::new();
        let vp = LayoutViewport::from_dimensions(200, 120);

        let (w1, _, rgba_1x, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 1.0);
        let (w2, _, rgba_2x, _) =
            renderer.rasterize_rgba_with_scroll(&graph, None, vp, 0.0, 0.0, 2.0);

        // At 1.0x: box is [10..50, 10..30], border is 1px (y=10 is border, y=11 is fill).
        assert_eq!(pixel_at(&rgba_1x, w1, 30, 10), border);
        assert_ne!(pixel_at(&rgba_1x, w1, 30, 11), border);

        // At 2.0x: box is [20..100, 20..60], border is 2px (y=20 and y=21 are border, y=22 is fill).
        assert_eq!(pixel_at(&rgba_2x, w2, 60, 20), border);
        assert_eq!(pixel_at(&rgba_2x, w2, 60, 21), border);
        assert_ne!(pixel_at(&rgba_2x, w2, 60, 22), border);
        assert_eq!(pixel_at(&rgba_2x, w2, 60, 58), border);
        assert_eq!(pixel_at(&rgba_2x, w2, 60, 59), border);
    }
}
