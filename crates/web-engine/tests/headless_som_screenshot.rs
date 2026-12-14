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

    // Verify RFC 1950 zlib header check bits and inflate stored blocks to verify Adler-32.
    assert!(idat_payload.len() >= 6, "IDAT zlib stream too short");
    let cmf = idat_payload[0];
    let flg = idat_payload[1];
    assert_eq!(cmf & 0x0F, 8, "zlib compression method must be deflate (8)");
    assert_eq!(
        (u16::from(cmf) * 256 + u16::from(flg)) % 31,
        0,
        "invalid zlib header FCHECK"
    );

    let mut zpos = 2usize;
    let zend = idat_payload.len() - 4;
    let mut inflated = Vec::new();
    let mut saw_final = false;
    while zpos < zend {
        let header = idat_payload[zpos];
        zpos += 1;
        let is_final = (header & 0x01) != 0;
        let btype = (header >> 1) & 0x03;
        assert_eq!(btype, 0, "expected deflate stored block (BTYPE=00)");
        assert!(zpos + 4 <= zend, "truncated stored block header");
        let len = u16::from_le_bytes(idat_payload[zpos..zpos + 2].try_into().unwrap());
        let nlen = u16::from_le_bytes(idat_payload[zpos + 2..zpos + 4].try_into().unwrap());
        assert_eq!(len, !nlen, "invalid stored block NLEN complement");
        zpos += 4;
        let len_usize = usize::from(len);
        assert!(zpos + len_usize <= zend, "truncated stored block data");
        inflated.extend_from_slice(&idat_payload[zpos..zpos + len_usize]);
        zpos += len_usize;
        if is_final {
            saw_final = true;
            break;
        }
    }
    assert!(saw_final, "missing final deflate block");
    assert_eq!(zpos, zend, "unexpected trailing bytes before Adler-32");

    let expected_adler = u32::from_be_bytes(idat_payload[zend..].try_into().unwrap());
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in &inflated {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    let actual_adler = (s2 << 16) | s1;
    assert_eq!(actual_adler, expected_adler, "zlib Adler-32 mismatch");

    let expected_scanline_bytes = (height as usize) * (1 + (width as usize) * 4);
    assert_eq!(
        inflated.len(),
        expected_scanline_bytes,
        "inflated scanline byte count must match RGBA8 dimensions"
    );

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
