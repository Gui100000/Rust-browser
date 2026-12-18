//! Integration tests for GPU-free headless screenshot rasterization and Set-of-Mark overlays.

use std::collections::BTreeMap;

use web_engine::{
    AriaRole, AutoFallbackRenderer, BoundingBox, CpuSoftwareRenderer, LayoutViewport,
    MAX_RENDER_DIMENSION, MockWebEngine, NodeId, PureRustWebEngine, RenderMode, ScreenshotRenderer,
    SemanticGraph, SemanticNode, SetOfMarkItem, SetOfMarkOverlay, WebEngineBackend,
};

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

struct ParsedPng<'a> {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    idat_payload: Vec<u8>,
    chunk_types: Vec<&'a [u8; 4]>,
}

fn crc32_ieee(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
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

fn parse_and_verify_png(bytes: &[u8]) -> ParsedPng<'_> {
    assert!(bytes.len() >= 8, "PNG too short for signature");
    assert_eq!(&bytes[..8], PNG_SIGNATURE, "invalid PNG signature");

    let mut offset = 8usize;
    let mut chunk_types = Vec::new();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut idat_payload = Vec::new();
    let mut saw_ihdr = false;
    let mut saw_iend = false;

    while offset < bytes.len() {
        assert!(offset + 12 <= bytes.len(), "truncated PNG chunk header");
        let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let chunk_type: &[u8; 4] = bytes[offset + 4..offset + 8].try_into().unwrap();
        let data_start = offset + 8;
        let data_end = data_start + length;
        assert!(data_end + 4 <= bytes.len(), "truncated PNG chunk payload");

        let data = &bytes[data_start..data_end];
        let expected_crc = u32::from_be_bytes(bytes[data_end..data_end + 4].try_into().unwrap());
        let actual_crc = crc32_ieee(chunk_type, data);
        assert_eq!(
            actual_crc,
            expected_crc,
            "CRC-32 mismatch for chunk {:?}",
            std::str::from_utf8(chunk_type)
        );

        chunk_types.push(chunk_type);
        match chunk_type {
            b"IHDR" => {
                assert_eq!(length, 13, "IHDR must be 13 bytes");
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                bit_depth = data[8];
                color_type = data[9];
                assert_eq!(data[10], 0, "compression method must be 0");
                assert_eq!(data[11], 0, "filter method must be 0");
                assert_eq!(data[12], 0, "interlace method must be 0");
                saw_ihdr = true;
            }
            b"IDAT" => {
                idat_payload.extend_from_slice(data);
            }
            b"IEND" => {
                assert_eq!(length, 0, "IEND must be empty");
                saw_iend = true;
            }
            _ => {}
        }

        offset = data_end + 4;
    }

    assert!(saw_ihdr, "missing IHDR chunk");
    assert!(!idat_payload.is_empty(), "missing IDAT chunk");
    assert!(saw_iend, "missing IEND chunk");
    assert_eq!(offset, bytes.len(), "trailing bytes after IEND");

    // Verify RFC 1950 zlib header check bits and inflate via miniz_oxide to verify Adler-32 and
    // exact RGBA8 scanline length.
    assert!(idat_payload.len() >= 6, "IDAT zlib stream too short");
    let cmf = idat_payload[0];
    let flg = idat_payload[1];
    assert_eq!(cmf & 0x0F, 8, "zlib compression method must be deflate (8)");
    assert_eq!(
        (u16::from(cmf) * 256 + u16::from(flg)) % 31,
        0,
        "invalid zlib header FCHECK"
    );

    let row_bytes = (width as usize) * 4;
    let expected_scanline_bytes = (height as usize) * (1 + row_bytes);
    let inflated = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        &idat_payload,
        expected_scanline_bytes,
    )
    .expect("IDAT zlib stream must inflate cleanly with valid Adler-32");
    assert_eq!(
        inflated.len(),
        expected_scanline_bytes,
        "inflated scanline byte count must match RGBA8 dimensions"
    );
    for y in 0..(height as usize) {
        let filter_byte = inflated[y * (1 + row_bytes)];
        assert!(
            filter_byte <= 4,
            "invalid PNG scanline filter byte {filter_byte} on row {y}"
        );
    }

    ParsedPng {
        width,
        height,
        bit_depth,
        color_type,
        idat_payload,
        chunk_types,
    }
}

#[test]
fn pure_rust_engine_renders_valid_png_with_and_without_som() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(640, 360);
    engine.load_html(
        "https://example.org/dashboard",
        r#"<!doctype html>
        <html>
          <head><title>Headless Dashboard</title></head>
          <body>
            <header style="width: 640px; height: 48px;">
              <nav><a href="https://example.org/home">Home</a></nav>
            </header>
            <main style="width: 600px; height: 280px;">
              <h1>Workspace Overview</h1>
              <p>Pure-Rust headless rasterizer verification fixture.</p>
              <button style="width: 140px; height: 40px;">Launch Agent</button>
              <input type="text" placeholder="Search" style="width: 220px; height: 32px;">
              <pre><code>fn main() { println!("pure rust"); }</code></pre>
            </main>
          </body>
        </html>"#,
    );

    let frame_with_som = engine
        .render_viewport_png(true)
        .expect("headless SoM screenshot should succeed without GPU");
    assert_eq!(frame_with_som.width, 640);
    assert_eq!(frame_with_som.height, 360);
    assert_eq!(frame_with_som.mode_used, RenderMode::CpuSoftware);
    assert!(
        frame_with_som.som_marker_count >= 3,
        "expected interactive SoM markers for link, button, and input; got {}",
        frame_with_som.som_marker_count
    );

    let parsed = parse_and_verify_png(&frame_with_som.png_bytes);
    assert_eq!(parsed.width, 640);
    assert_eq!(parsed.height, 360);
    assert_eq!(parsed.bit_depth, 8);
    assert_eq!(parsed.color_type, 6);
    assert_eq!(parsed.chunk_types, vec![b"IHDR", b"IDAT", b"IEND"]);
    assert!(!parsed.idat_payload.is_empty());

    let frame_without_som = engine
        .render_viewport_png(false)
        .expect("headless screenshot without SoM should succeed");
    assert_eq!(frame_without_som.som_marker_count, 0);
    assert_ne!(
        frame_with_som.png_bytes, frame_without_som.png_bytes,
        "SoM overlay boxes and badges must visibly modify the rendered framebuffer"
    );

    // Bounded Debug must never dump raw PNG bytes.
    let debug_text = format!("{frame_with_som:?}");
    assert!(debug_text.contains("png_bytes_len:"));
    assert!(debug_text.len() < 256);
}

#[test]
fn auto_fallback_renderer_falls_back_cleanly_for_all_modes() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org",
        r#"<html><body><button style="width: 100px; height: 32px;">OK</button></body></html>"#,
    );
    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(320, 200);
    let viewport = LayoutViewport::from_dimensions(320, 200);

    for mode in [
        RenderMode::Auto,
        RenderMode::CpuSoftware,
        RenderMode::GpuVello,
    ] {
        let renderer = AutoFallbackRenderer::new(mode);
        assert_eq!(renderer.mode(), mode);
        let frame = renderer
            .render_png(&graph, Some(&som), viewport)
            .expect("AutoFallbackRenderer must succeed on GPU-free hosts");
        assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 200);
        assert!(frame.som_marker_count > 0);
        let parsed = parse_and_verify_png(&frame.png_bytes);
        assert_eq!(parsed.width, 320);
        assert_eq!(parsed.height, 200);
    }
}

#[test]
fn cpu_software_renderer_handles_zero_extreme_and_malformed_inputs_safely() {
    let mut graph = SemanticGraph::new("https://example.org/edge", "Edge Cases");
    graph.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Button,
        text: "NaN bounds".to_owned(),
        attributes: BTreeMap::new(),
        children: Vec::new(),
        bounds: Some(BoundingBox {
            x: f32::NAN,
            y: f32::INFINITY,
            width: 100.0,
            height: 40.0,
        }),
    });
    graph.upsert_node(SemanticNode {
        id: NodeId(2),
        role: AriaRole::Link,
        text: "Negative / Huge bounds".to_owned(),
        attributes: BTreeMap::new(),
        children: Vec::new(),
        bounds: Some(BoundingBox {
            x: -5000.0,
            y: -200.0,
            width: 1_000_000.0,
            height: 1_000_000.0,
        }),
    });

    let som = SetOfMarkOverlay {
        viewport_width: 0,
        viewport_height: 0,
        items: vec![
            SetOfMarkItem {
                mark_id: 1,
                node_id: NodeId(1),
                bounds: BoundingBox {
                    x: f32::NEG_INFINITY,
                    y: 0.0,
                    width: 50.0,
                    height: 20.0,
                },
                role: AriaRole::Button,
                label: "Invalid".to_owned(),
            },
            SetOfMarkItem {
                mark_id: 2,
                node_id: NodeId(2),
                bounds: BoundingBox {
                    x: -10.0,
                    y: -10.0,
                    width: 999_999.0,
                    height: 999_999.0,
                },
                role: AriaRole::Link,
                label: "Clipped".to_owned(),
            },
        ],
    };

    // Zero viewport + non-finite scale factors clamp safely to 1x1 without panic.
    let renderer = CpuSoftwareRenderer::new();
    let zero_vp = LayoutViewport {
        width: 0,
        height: 0,
        scale_factor: f32::NAN,
        font_scale: f32::INFINITY,
    };
    let zero_frame = renderer
        .render_png(&graph, Some(&som), zero_vp)
        .expect("zero viewport must clamp safely to 1x1");
    assert_eq!(zero_frame.width, 1);
    assert_eq!(zero_frame.height, 1);
    assert_eq!(zero_frame.som_marker_count, 1);
    let parsed_zero = parse_and_verify_png(&zero_frame.png_bytes);
    assert_eq!(parsed_zero.width, 1);
    assert_eq!(parsed_zero.height, 1);

    // Extreme u32::MAX viewport clamps to max_dimension without OOM or overflow.
    let bounded_renderer = CpuSoftwareRenderer::with_max_dimension(64);
    assert_eq!(bounded_renderer.max_dimension(), 64);
    let extreme_vp = LayoutViewport {
        width: u32::MAX,
        height: u32::MAX,
        scale_factor: 100.0,
        font_scale: -5.0,
    };
    let extreme_frame = bounded_renderer
        .render_png(&graph, Some(&som), extreme_vp)
        .expect("extreme viewport must clamp safely without OOM");
    assert_eq!(extreme_frame.width, 64);
    assert_eq!(extreme_frame.height, 64);
    let parsed_extreme = parse_and_verify_png(&extreme_frame.png_bytes);
    assert_eq!(parsed_extreme.width, 64);
    assert_eq!(parsed_extreme.height, 64);

    // Default renderer's upper bound is strictly capped at MAX_RENDER_DIMENSION (4096).
    assert_eq!(
        CpuSoftwareRenderer::default().max_dimension(),
        MAX_RENDER_DIMENSION
    );
    assert_eq!(
        CpuSoftwareRenderer::with_max_dimension(u32::MAX).max_dimension(),
        MAX_RENDER_DIMENSION
    );
    assert_eq!(
        CpuSoftwareRenderer::with_max_dimension(0).max_dimension(),
        1
    );
}

#[test]
fn mock_web_engine_inherits_default_render_viewport_png() {
    let mut mock = MockWebEngine::new();
    mock.navigate("https://example.org/mock")
        .expect("mock navigate should succeed");
    let frame = mock
        .render_viewport_png(true)
        .expect("default WebEngineBackend::render_viewport_png should work on MockWebEngine");
    assert_eq!(frame.width, 1280);
    assert_eq!(frame.height, 720);
    assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
    assert_eq!(frame.som_marker_count, 1);
    let parsed = parse_and_verify_png(&frame.png_bytes);
    assert_eq!(parsed.width, 1280);
    assert_eq!(parsed.height, 720);
}

#[cfg(feature = "vector-render")]
fn decode_rgba_from_png(bytes: &[u8]) -> (u32, u32, Vec<u8>) {
    let parsed = parse_and_verify_png(bytes);
    let row_bytes = (parsed.width as usize) * 4;
    let expected_scanline_bytes = (parsed.height as usize) * (1 + row_bytes);
    let inflated = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        &parsed.idat_payload,
        expected_scanline_bytes,
    )
    .expect("IDAT zlib stream must inflate");

    let mut rgba = vec![0u8; (parsed.width as usize) * (parsed.height as usize) * 4];
    for y in 0..(parsed.height as usize) {
        let src_start = y * (1 + row_bytes);
        let filter = inflated[src_start];
        let src_row = &inflated[src_start + 1..src_start + 1 + row_bytes];
        let dst_row = &mut rgba[y * row_bytes..(y + 1) * row_bytes];
        match filter {
            0 => dst_row.copy_from_slice(src_row),
            1 => {
                for i in 0..row_bytes {
                    let left = if i >= 4 { dst_row[i - 4] } else { 0 };
                    dst_row[i] = src_row[i].wrapping_add(left);
                }
            }
            other => panic!("unexpected PNG filter type {other}"),
        }
    }
    (parsed.width, parsed.height, rgba)
}

#[cfg(feature = "vector-render")]
fn count_differing_pixels_in_rect(
    width: u32,
    rgba_a: &[u8],
    rgba_b: &[u8],
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
) -> usize {
    let mut diffs = 0usize;
    for y in y0..y1 {
        for x in x0..x1 {
            let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
            if rgba_a[idx..idx + 4] != rgba_b[idx..idx + 4] {
                diffs += 1;
            }
        }
    }
    diffs
}

#[cfg(feature = "vector-render")]
#[test]
fn vector_renderer_draws_visible_text_glyphs_clipped_to_node_bounds() {
    let mut graph_with_text = SemanticGraph::new("https://example.org/text", "Text Render");
    let mut graph_without_text = SemanticGraph::new("https://example.org/text", "Text Render");

    let nodes = [
        (
            NodeId(1),
            AriaRole::Heading,
            "Workspace Overview",
            BoundingBox {
                x: 20.0,
                y: 16.0,
                width: 280.0,
                height: 44.0,
            },
        ),
        (
            NodeId(2),
            AriaRole::Paragraph,
            "Pure-Rust vector text rendering inside clipped bounds.",
            BoundingBox {
                x: 20.0,
                y: 72.0,
                width: 340.0,
                height: 48.0,
            },
        ),
        (
            NodeId(3),
            AriaRole::Button,
            "Submit Order",
            BoundingBox {
                x: 20.0,
                y: 136.0,
                width: 140.0,
                height: 36.0,
            },
        ),
        (
            NodeId(4),
            AriaRole::Link,
            "Read Documentation With Very Long Overflowing Label That Must Clip Cleanly",
            BoundingBox {
                x: 20.0,
                y: 188.0,
                width: 120.0,
                height: 28.0,
            },
        ),
    ];

    for (id, role, text, bounds) in &nodes {
        graph_with_text
            .upsert_node(SemanticNode::new(*id, role.clone(), *text).with_bounds(*bounds));
        graph_without_text
            .upsert_node(SemanticNode::new(*id, role.clone(), "").with_bounds(*bounds));
    }

    let renderer = CpuSoftwareRenderer::new();
    let viewport = LayoutViewport::from_dimensions(480, 260);
    let with_text = renderer
        .render_png(&graph_with_text, None, viewport)
        .expect("render with text");
    let without_text = renderer
        .render_png(&graph_without_text, None, viewport)
        .expect("render without text");

    let (w, _h, rgba_text) = decode_rgba_from_png(&with_text.png_bytes);
    let (_, _, rgba_blank) = decode_rgba_from_png(&without_text.png_bytes);

    // Every text-bearing node must have non-background glyph pixels inside its bounding box.
    for (_id, role, _text, bounds) in nodes {
        let diff_count = count_differing_pixels_in_rect(
            w,
            &rgba_text,
            &rgba_blank,
            bounds.x as u32,
            bounds.y as u32,
            (bounds.x + bounds.width) as u32,
            (bounds.y + bounds.height) as u32,
        );
        assert!(
            diff_count > 20,
            "expected visible glyph pixels inside {role:?} bounds, found only {diff_count}"
        );
    }

    // Long overflowing text in the narrow Link box (x=20..140, y=188..216) must be clipped
    // and never bleed into the area to its right (x=150..460, y=188..216).
    let leaked_right =
        count_differing_pixels_in_rect(w, &rgba_text, &rgba_blank, 150, 188, 460, 216);
    assert_eq!(
        leaked_right, 0,
        "clipped text must not bleed outside node.bounds"
    );
}

#[cfg(feature = "vector-render")]
fn count_crimson_pixels(rgba: &[u8]) -> usize {
    rgba.as_chunks::<4>()
        .0
        .iter()
        .filter(|px| px[0] >= 200 && px[1] <= 60 && px[2] <= 60)
        .count()
}

#[cfg(feature = "vector-render")]
#[test]
fn vector_renderer_scales_text_and_som_badges_with_font_scale_and_hidpi() {
    let mut graph = SemanticGraph::new("https://example.org/scale", "Scale Test");
    let button_bounds = BoundingBox {
        x: 24.0,
        y: 24.0,
        width: 360.0,
        height: 120.0,
    };
    graph.upsert_node(
        SemanticNode::new(NodeId(1), AriaRole::Button, "Launch").with_bounds(button_bounds),
    );
    let mut blank_graph = SemanticGraph::new("https://example.org/scale", "Scale Test");
    blank_graph
        .upsert_node(SemanticNode::new(NodeId(1), AriaRole::Button, "").with_bounds(button_bounds));

    let som = SetOfMarkOverlay {
        viewport_width: 420,
        viewport_height: 200,
        items: vec![SetOfMarkItem {
            mark_id: 42,
            node_id: NodeId(1),
            bounds: button_bounds,
            role: AriaRole::Button,
            label: "Launch".to_owned(),
        }],
    };

    let renderer = CpuSoftwareRenderer::new();
    let vp_1x = LayoutViewport::new(420, 200, 1.0, 1.0);
    let vp_zoom_2x = LayoutViewport::new(420, 200, 1.0, 2.0);
    let vp_hidpi_2x = LayoutViewport::new(420, 200, 2.0, 1.0);
    let vp_hidpi_3x = LayoutViewport::new(420, 200, 3.0, 1.0);

    // 1. font_scale = 2.0 produces substantially more glyph ink pixels than font_scale = 1.0.
    let (w, _, rgba_1x) = decode_rgba_from_png(
        &renderer
            .render_png(&graph, None, vp_1x)
            .expect("1x text")
            .png_bytes,
    );
    let (_, _, rgba_blank_1x) = decode_rgba_from_png(
        &renderer
            .render_png(&blank_graph, None, vp_1x)
            .expect("1x blank")
            .png_bytes,
    );
    let (_, _, rgba_zoom) = decode_rgba_from_png(
        &renderer
            .render_png(&graph, None, vp_zoom_2x)
            .expect("2x font_scale text")
            .png_bytes,
    );
    let ink_1x = count_differing_pixels_in_rect(w, &rgba_1x, &rgba_blank_1x, 24, 24, 384, 144);
    let ink_zoom = count_differing_pixels_in_rect(w, &rgba_zoom, &rgba_blank_1x, 24, 24, 384, 144);
    assert!(
        ink_zoom > ink_1x,
        "font_scale=2.0 should cover more glyph pixels than 1.0 ({ink_zoom} vs {ink_1x})"
    );

    // 2. scale_factor = 2.0 and 3.0 preserve logical-space Set-of-Mark badge/stroke geometry on a logical canvas.
    let (_, _, rgba_som_1x) = decode_rgba_from_png(
        &renderer
            .render_png(&graph, Some(&som), vp_1x)
            .expect("1x som")
            .png_bytes,
    );
    let (_, _, rgba_som_2x) = decode_rgba_from_png(
        &renderer
            .render_png(&graph, Some(&som), vp_hidpi_2x)
            .expect("2x som")
            .png_bytes,
    );
    let (_, _, rgba_som_3x) = decode_rgba_from_png(
        &renderer
            .render_png(&graph, Some(&som), vp_hidpi_3x)
            .expect("3x som")
            .png_bytes,
    );
    let crimson_1x = count_crimson_pixels(&rgba_som_1x);
    let crimson_2x = count_crimson_pixels(&rgba_som_2x);
    let crimson_3x = count_crimson_pixels(&rgba_som_3x);
    assert!(
        crimson_1x > 0,
        "expected visible Set-of-Mark crimson pixels"
    );
    assert_eq!(
        crimson_2x, crimson_1x,
        "logical-space canvas should keep SoM badge/stroke coverage identical at scale_factor=2.0 ({crimson_2x} vs {crimson_1x})"
    );
    assert_eq!(
        crimson_3x, crimson_1x,
        "logical-space canvas should keep SoM badge/stroke coverage identical at scale_factor=3.0 ({crimson_3x} vs {crimson_1x})"
    );
    assert_eq!(
        rgba_som_2x, rgba_som_1x,
        "logical-space render at scale_factor=2.0 must match scale_factor=1.0 without inflating text or badges"
    );
    assert_eq!(
        rgba_som_3x, rgba_som_1x,
        "logical-space render at scale_factor=3.0 must match scale_factor=1.0 without inflating text or badges"
    );
}

#[cfg(feature = "vector-render")]
#[test]
fn vector_renderer_tablet_and_phone_hidpi_viewports_keep_unclipped_text_and_proportional_som_badges()
 {
    let renderer = CpuSoftwareRenderer::new();
    let profiles = [
        (
            web_engine::CaptureDeviceProfile::Tablet,
            1024u32,
            768u32,
            2.0f32,
        ),
        (
            web_engine::CaptureDeviceProfile::Phone,
            390u32,
            844u32,
            3.0f32,
        ),
    ];

    for (profile, expected_w, expected_h, expected_dpr) in profiles {
        let hidpi_vp = profile.default_viewport();
        assert_eq!(hidpi_vp.width, expected_w);
        assert_eq!(hidpi_vp.height, expected_h);
        assert!((hidpi_vp.scale_factor - expected_dpr).abs() < f32::EPSILON);

        let logical_1x_vp = LayoutViewport::new(expected_w, expected_h, 1.0, 1.0);

        let button_bounds = BoundingBox {
            x: 20.0,
            y: 24.0,
            width: 140.0,
            height: 36.0,
        };
        let link_bounds = BoundingBox {
            x: 20.0,
            y: 80.0,
            width: 160.0,
            height: 24.0,
        };

        let mut graph = SemanticGraph::new("https://example.org/hidpi", "HiDPI Controls");
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Button, "Continue").with_bounds(button_bounds),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Link, "Read docs").with_bounds(link_bounds),
        );

        let mut blank_graph = SemanticGraph::new("https://example.org/hidpi", "HiDPI Controls");
        blank_graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Button, "").with_bounds(button_bounds),
        );
        blank_graph
            .upsert_node(SemanticNode::new(NodeId(2), AriaRole::Link, "").with_bounds(link_bounds));

        let som = SetOfMarkOverlay {
            viewport_width: expected_w,
            viewport_height: expected_h,
            items: vec![
                SetOfMarkItem {
                    mark_id: 1,
                    node_id: NodeId(1),
                    bounds: button_bounds,
                    role: AriaRole::Button,
                    label: "Continue".to_owned(),
                },
                SetOfMarkItem {
                    mark_id: 2,
                    node_id: NodeId(2),
                    bounds: link_bounds,
                    role: AriaRole::Link,
                    label: "Read docs".to_owned(),
                },
            ],
        };

        let frame_1x = renderer
            .render_png(&graph, None, logical_1x_vp)
            .expect("1x control render");
        let frame_hidpi = renderer
            .render_png(&graph, None, hidpi_vp)
            .expect("hidpi control render");
        let frame_blank = renderer
            .render_png(&blank_graph, None, hidpi_vp)
            .expect("hidpi blank render");

        assert_eq!(
            (frame_hidpi.width, frame_hidpi.height),
            (expected_w, expected_h)
        );
        let (w, _, rgba_1x) = decode_rgba_from_png(&frame_1x.png_bytes);
        let (_, _, rgba_hidpi) = decode_rgba_from_png(&frame_hidpi.png_bytes);
        let (_, _, rgba_blank) = decode_rgba_from_png(&frame_blank.png_bytes);

        // HiDPI render must match 1x logical render pixel-for-pixel without scaling up fonts.
        assert_eq!(
            rgba_hidpi, rgba_1x,
            "{profile:?} ({expected_dpr}x) text render must match 1x logical pixels"
        );

        // Both the 36px button and 24px link must show legible glyph ink inside their boxes,
        // keep trailing horizontal headroom (unclipped), and never bleed outside their bounds.
        let button_ink =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 20, 24, 160, 60);
        let link_ink =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 20, 80, 180, 104);
        assert!(
            button_ink > 20,
            "{profile:?}: expected visible glyph ink in 36px button, found {button_ink}"
        );
        assert!(
            link_ink > 20,
            "{profile:?}: expected visible glyph ink in 24px link, found {link_ink}"
        );

        let button_right_margin_ink =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 145, 24, 160, 60);
        let link_right_margin_ink =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 165, 80, 180, 104);
        assert_eq!(
            button_right_margin_ink, 0,
            "{profile:?}: short button label should fit without clipping into right edge"
        );
        assert_eq!(
            link_right_margin_ink, 0,
            "{profile:?}: short link label should fit without clipping into right edge"
        );

        let leaked_below_button =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 20, 61, 200, 79);
        let leaked_below_link =
            count_differing_pixels_in_rect(w, &rgba_hidpi, &rgba_blank, 20, 105, 220, 140);
        assert_eq!(
            leaked_below_button, 0,
            "{profile:?}: 36px button text must not bleed below box"
        );
        assert_eq!(
            leaked_below_link, 0,
            "{profile:?}: 24px link text must not bleed below box"
        );

        // Set-of-Mark overlays must stay proportional and DPR-invariant on Tablet (2x) and Phone (3x).
        let frame_som_1x = renderer
            .render_png(&graph, Some(&som), logical_1x_vp)
            .expect("1x som render");
        let frame_som_hidpi = renderer
            .render_png(&graph, Some(&som), hidpi_vp)
            .expect("hidpi som render");
        assert_eq!(frame_som_hidpi.som_marker_count, 2);
        let (_, _, rgba_som_1x) = decode_rgba_from_png(&frame_som_1x.png_bytes);
        let (_, _, rgba_som_hidpi) = decode_rgba_from_png(&frame_som_hidpi.png_bytes);

        let crimson_1x = count_crimson_pixels(&rgba_som_1x);
        let crimson_hidpi = count_crimson_pixels(&rgba_som_hidpi);
        assert_eq!(
            crimson_hidpi, crimson_1x,
            "{profile:?} ({expected_dpr}x): SoM crimson coverage must remain DPR-invariant ({crimson_hidpi} vs {crimson_1x})"
        );
        assert_eq!(
            rgba_som_hidpi, rgba_som_1x,
            "{profile:?} ({expected_dpr}x): SoM render must match 1x logical render"
        );
        let total_controls_area = (140 * 36) + (160 * 24);
        assert!(
            crimson_hidpi > 100 && crimson_hidpi < total_controls_area / 2,
            "{profile:?}: SoM badges and strokes should remain proportional to controls ({crimson_hidpi} px vs {total_controls_area} px area)"
        );
    }
}

#[cfg(feature = "vector-render")]
#[test]
fn auto_fallback_gpu_vello_renders_deterministic_vector_text_without_gpu() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/vello",
        r#"<html><body><h1>Hello Vello CPU</h1><button style="width: 140px; height: 36px;">Run</button></body></html>"#,
    );
    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(400, 200);
    let viewport = LayoutViewport::from_dimensions(400, 200);

    let renderer = AutoFallbackRenderer::new(RenderMode::GpuVello);
    let frame_a = renderer
        .render_png(&graph, Some(&som), viewport)
        .expect("GpuVello mode renders on CPU via vello_cpu");
    let frame_b = renderer
        .render_png(&graph, Some(&som), viewport)
        .expect("second render succeeds");

    assert_eq!(
        frame_a.png_bytes, frame_b.png_bytes,
        "vector rasterizer must produce byte-for-byte deterministic PNG output"
    );
    assert_eq!(frame_a.mode_used, RenderMode::CpuSoftware);
    assert!(frame_a.som_marker_count > 0);
}
