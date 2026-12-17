#![forbid(unsafe_code)]
//! Adversarial security, malformed-input, and feature-parity integration tests for recent
//! `web-engine` subsystems:
//! - CSS visual style parsing, cascade, inheritance, diagnostics, and zero-token-overhead
//!   `#[serde(skip)] visual_styles` (PR #236)
//! - Pure-Rust `vello_cpu` + `parley` vector/text rasterizer and `--no-default-features`
//!   wireframe fallback parity (PR #226)
//! - W3C AccName cycle resistance, `lang` inheritance, `aria-describedby` propagation,
//!   `AriaRole::Group` (`<fieldset><legend>`), and hidden DOM exclusion (PR #233 & PR #243)

use web_engine::dom::{
    MAX_CSS_SERIALIZED_VALUE_BYTES, MAX_INLINE_STYLE_BYTES, MAX_MEDIA_CSS_BYTES, parse_css_color,
    parse_css_declarations, parse_css_length_px, parse_css_rules, parse_font_weight, parse_opacity,
};
use web_engine::{
    AriaRole, AutoFallbackRenderer, BoundingBox, CompatibilityAnalyzer, CompatibilitySeverity,
    ComputedStyle, CpuSoftwareRenderer, CssDisplay, CssTextAlign, DomDocument, DomNodeData,
    LayoutViewport, MAX_RENDER_DIMENSION, NodeId, NodeVisualStyle, PureRustWebEngine, RenderMode,
    ScreenshotRenderer, SemanticGraph, SemanticNode, SetOfMarkItem, SetOfMarkOverlay,
    WebEngineBackend, WebFeatureCategory, compute_layout, extract_semantic_graph_from_dom,
};

// ============================================================================
// Shared Helpers
// ============================================================================

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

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

/// Validates PNG signature, every chunk's CRC-32, IHDR invariants, IDAT RFC 1950 zlib stream
/// (header FCHECK, Adler-32, exact RGBA8 scanline length, valid filter bytes), and IEND.
fn verify_valid_png(bytes: &[u8], expected_width: u32, expected_height: u32) {
    assert!(bytes.len() >= 8, "PNG too short for signature");
    assert_eq!(&bytes[..8], PNG_SIGNATURE, "invalid PNG signature");

    let mut offset = 8usize;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut idat_payload = Vec::new();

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

        match chunk_type {
            b"IHDR" => {
                assert_eq!(length, 13, "IHDR must be 13 bytes");
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                assert_eq!(data[8], 8, "bit depth must be 8");
                assert_eq!(data[9], 6, "color type must be 6 (RGBA)");
                assert_eq!(data[10], 0, "compression method must be 0");
                assert_eq!(data[11], 0, "filter method must be 0");
                assert_eq!(data[12], 0, "interlace method must be 0");
                saw_ihdr = true;
            }
            b"IDAT" => idat_payload.extend_from_slice(data),
            b"IEND" => {
                assert_eq!(length, 0, "IEND must be empty");
                saw_iend = true;
            }
            _ => {}
        }

        offset = data_end + 4;
    }

    assert!(saw_ihdr, "missing IHDR");
    assert!(!idat_payload.is_empty(), "missing IDAT");
    assert!(saw_iend, "missing IEND");
    assert_eq!(offset, bytes.len(), "trailing bytes after IEND");
    assert_eq!(width, expected_width, "PNG IHDR width mismatch");
    assert_eq!(height, expected_height, "PNG IHDR height mismatch");

    assert!(idat_payload.len() >= 6, "IDAT zlib stream too short");
    let cmf = idat_payload[0];
    let flg = idat_payload[1];
    assert_eq!(cmf & 0x0F, 8, "zlib method must be DEFLATE (8)");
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
    assert_eq!(inflated.len(), expected_scanline_bytes);
    for y in 0..(height as usize) {
        let filter_byte = inflated[y * (1 + row_bytes)];
        assert!(filter_byte <= 4, "invalid PNG filter byte {filter_byte}");
    }
}

fn find_element_by_id(doc: &DomDocument, target_id: &str) -> usize {
    doc.nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.attr("id") == Some(target_id) => Some(n.id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected element with id={target_id:?}"))
}

fn find_semantic_by_id<'a>(graph: &'a SemanticGraph, target_id: &str) -> &'a SemanticNode {
    graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some(target_id))
        .unwrap_or_else(|| panic!("expected semantic node with id={target_id:?}"))
}

// ============================================================================
// 1. Adversarial CSS Visual Style Parsing, Inheritance & Diagnostics (PR #236)
// ============================================================================

#[test]
fn css_value_parsers_reject_malformed_colors_lengths_opacity_and_weights_without_panic() {
    let bad_colors = [
        "",
        "   ",
        "#",
        "#1",
        "#12",
        "#12345",
        "#1234567",
        "#123456789",
        "#ggg",
        "#zzzzzz",
        "#123456\0",
        "rgb()",
        "rgb(1, 2)",
        "rgb(1, 2, 3, 4, 5)",
        "rgb(NaN, 0, 0)",
        "rgb(Infinity, -Infinity, 0)",
        "rgb(255, 0, 0 / 0.5)",
        "rgba(255 0 0 / 0.5 / 0.2)",
        "rgba(,,,)",
        "rgba(10, 20, 30, NaN)",
        "rgba(10, 20, 30, inf)",
        "hsl(120, 100%, 50%)",
        "hsla(120, 100%, 50%, 0.5)",
        "color(display-p3 1 0 0)",
        "var(--unknown)",
        "rgb(\u{202E}255, 0, 0)",
        "\0\x01\x02red",
    ];
    for raw in bad_colors {
        assert_eq!(
            parse_css_color(raw),
            None,
            "expected None for malformed/unsupported color {raw:?}"
        );
    }

    // Out-of-range finite RGB channels clamp safely to 0..=255 without panicking or wrapping.
    assert_eq!(
        parse_css_color("rgb(-999, 999, 128)"),
        Some([0, 255, 128, 255])
    );
    assert_eq!(
        parse_css_color("rgba(1000%, -50%, 50%, 5.0)"),
        Some([255, 0, 128, 255])
    );
    assert_eq!(
        parse_css_color("rgb(255 0 128 / -2.0)"),
        Some([255, 0, 128, 0])
    );

    let bad_lengths = [
        "",
        "   ",
        "-1px",
        "-0.001rem",
        "-5em",
        "NaNpx",
        "Infinitypx",
        "-Infinitypx",
        "infem",
        "nanrem",
        "1e39px",
        "1e38rem",
        "1e38em",
        "10",
        "10vw",
        "10%",
        "auto",
        "calc(10px + 5px)",
        "12px\0",
        "\u{202E}12px",
    ];
    for raw in bad_lengths {
        assert_eq!(
            parse_css_length_px(raw, 16.0, 16.0),
            None,
            "expected None for malformed/negative/non-finite length {raw:?}"
        );
    }
    assert_eq!(parse_css_length_px("0", 16.0, 16.0), Some(0.0));
    assert_eq!(parse_css_length_px("2rem", 20.0, 16.0), Some(32.0));
    assert_eq!(parse_css_length_px("2em", 20.0, 16.0), Some(40.0));

    let bad_opacities = [
        "",
        "   ",
        "NaN",
        "Infinity",
        "-Infinity",
        "NaN%",
        "inf%",
        "opaque",
        "0.5\0",
    ];
    for raw in bad_opacities {
        assert_eq!(
            parse_opacity(raw),
            None,
            "expected None for malformed opacity {raw:?}"
        );
    }
    assert_eq!(parse_opacity("-10"), Some(0.0));
    assert_eq!(parse_opacity("999"), Some(1.0));
    assert_eq!(parse_opacity("250%"), Some(1.0));
    assert_eq!(parse_opacity("-50%"), Some(0.0));

    let bad_weights = [
        "", "0", "99", "901", "-400", "NaN", "Infinity", "heavy", "700px",
    ];
    for raw in bad_weights {
        assert_eq!(
            parse_font_weight(raw, 400),
            None,
            "expected None for invalid font-weight {raw:?}"
        );
    }
}

#[test]
fn css_malformed_inline_and_style_blocks_fall_back_deterministically_and_clamp_bounds() {
    let html = concat!(
        "<!doctype html><html><head><style>",
        "#malformed { ",
        "  color: #zzzzzz; ",
        "  background-color: hsl(120, 100%, 50%); ",
        "  border-color: rgb(1, 2); ",
        "  border-width: -50px; ",
        "  border-radius: NaNpx; ",
        "  font-size: -12px; ",
        "  font-weight: 9999; ",
        "  opacity: Infinity; ",
        "  text-align: justify-invalid; ",
        "}",
        "#clamped { ",
        "  font-size: 999999px; ",
        "  border-width: 999999px; ",
        "  border-radius: 999999px; ",
        "  opacity: 999; ",
        "}",
        "#clamped-low { ",
        "  font-size: 0.01px; ",
        "  opacity: -5; ",
        "}",
        "</style></head><body>",
        "<div id=\"malformed\" style=\"color: rgba(NaN,0,0,1); opacity: NaN; border-radius: -10px; font-size: Infinitypx;\">Bad</div>",
        "<div id=\"clamped\">Huge</div>",
        "<div id=\"clamped-low\">Tiny</div>",
        "<div id=\"bidi\" style=\"\u{202E}\u{2066}\x01\x02color: #00ff00;\0 background-color: \u{FEFF}#112233;\">BiDi</div>",
        "</body></html>"
    );

    let doc = DomDocument::parse_html(html);

    // Malformed properties must leave deterministic defaults untouched.
    let malformed = doc.computed_style(find_element_by_id(&doc, "malformed"));
    let defaults = ComputedStyle::default();
    assert_eq!(malformed.color, defaults.color);
    assert_eq!(malformed.background_color, defaults.background_color);
    assert_eq!(malformed.border_color, defaults.border_color);
    assert_eq!(malformed.border_width, defaults.border_width);
    assert_eq!(malformed.border_radius, defaults.border_radius);
    assert_eq!(malformed.font_size, defaults.font_size);
    assert_eq!(malformed.font_weight, defaults.font_weight);
    assert_eq!(malformed.opacity, defaults.opacity);
    assert_eq!(malformed.text_align, CssTextAlign::Left);

    // Huge finite values must clamp to safe bounded limits.
    let clamped = doc.computed_style(find_element_by_id(&doc, "clamped"));
    assert_eq!(clamped.font_size, Some(256.0));
    assert_eq!(clamped.border_width, 128.0);
    assert_eq!(clamped.border_radius, 512.0);
    assert_eq!(clamped.opacity, 1.0);

    // Tiny/negative finite values must clamp to lower bounds.
    let clamped_low = doc.computed_style(find_element_by_id(&doc, "clamped-low"));
    assert_eq!(clamped_low.font_size, Some(1.0));
    assert_eq!(clamped_low.opacity, 0.0);

    // BiDi/control/NUL bytes in inline style must not panic and must produce finite visual style.
    let bidi = doc.computed_style(find_element_by_id(&doc, "bidi"));
    assert!(bidi.opacity.is_finite() && (0.0..=1.0).contains(&bidi.opacity));
    assert!(bidi.border_width.is_finite() && (0.0..=128.0).contains(&bidi.border_width));
    assert!(bidi.border_radius.is_finite() && (0.0..=512.0).contains(&bidi.border_radius));
}

#[test]
fn css_deeply_nested_calc_and_selector_chains_and_256kib_payloads_are_bounded_and_panic_free() {
    // 1. Deeply nested `calc(...)` expressions (both inline and stylesheet).
    let depth = 128usize;
    let mut nested_calc = String::with_capacity(depth * 8 + 16);
    for _ in 0..depth {
        nested_calc.push_str("calc(1px + ");
    }
    nested_calc.push_str("1px");
    for _ in 0..depth {
        nested_calc.push(')');
    }
    let decls = parse_css_declarations(&format!(
        "width: {nested_calc}; border-radius: {nested_calc}; color: #123456;"
    ));
    assert!(decls.iter().any(|(k, _)| k == "color"));

    // 2. Deeply nested selector chains & malformed combinators.
    let mut long_selector = String::new();
    for i in 0..120 {
        if i > 0 {
            long_selector.push_str(" > ");
        }
        long_selector.push_str("div");
    }
    let bad_combinators = format!(
        "{long_selector} {{ color: #ff0000; }} \
         > div {{ color: red; }} \
         div > > span {{ color: blue; }} \
         div + ~ p {{ color: green; }} \
         div > {{ color: black; }} \
         #target {{ color: #00aa00; }}"
    );
    let rules = parse_css_rules(&bad_combinators);
    assert!(!rules.is_empty());

    // 3. Giant 256 KiB stylesheet + 256 KiB inline style payload.
    let mut giant_css = String::with_capacity(270 * 1024);
    let mut rule_idx = 0usize;
    while giant_css.len() < 256 * 1024 {
        giant_css.push_str(&format!(
            ".c{rule_idx} {{ background-color: #123456; border-radius: 4px; opacity: 0.9; }}\n"
        ));
        rule_idx += 1;
    }
    giant_css.push_str("#after-giant { color: #0000ff; }\n");

    let mut giant_inline = String::with_capacity(260 * 1024);
    while giant_inline.len() < 256 * 1024 {
        giant_inline.push_str("padding: 4px; margin: 2px; ");
    }
    giant_inline.push_str("border-radius: 12px;");

    let html = format!(
        "<!doctype html><html><head><style>{giant_css}</style><style>{bad_combinators}</style></head>\
         <body><div id=\"target\" style=\"{giant_inline}\">Target</div>\
         <div id=\"after-giant\">After</div></body></html>"
    );
    let doc = DomDocument::parse_html(&html);
    let target_style = doc.computed_style(find_element_by_id(&doc, "target"));
    assert_eq!(target_style.color, Some([0, 170, 0, 255]));
    assert_eq!(target_style.border_radius, 12.0);
    let after_style = doc.computed_style(find_element_by_id(&doc, "after-giant"));
    assert_eq!(after_style.color, Some([0, 0, 255, 255]));
}

#[test]
fn css_oversized_inline_style_and_deep_delimiters_are_utf8_safe_and_bounded() {
    // 1. Deeply nested inline and stylesheet delimiters (`calc(...)`, `(...)`, `[...]`).
    let depth = 256usize;
    let mut nested_parens = String::with_capacity(depth * 2 + 8);
    for _ in 0..depth {
        nested_parens.push('(');
    }
    nested_parens.push_str("1px");
    for _ in 0..depth {
        nested_parens.push(')');
    }
    let nested_decls = parse_css_declarations(&format!("width: {nested_parens}; color: #224466;"));
    assert!(
        nested_decls
            .iter()
            .any(|(k, v)| k == "color" && v == "#224466")
    );
    for (_, val) in &nested_decls {
        assert!(val.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
    }

    let nested_rules = parse_css_rules(&format!(
        ".deep {{ margin: {nested_parens}; opacity: 0.5; }}"
    ));
    assert_eq!(nested_rules.len(), 1);
    for (_, val) in &nested_rules[0].declarations {
        assert!(val.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
    }

    // 2. Oversized (> 512 KiB) inline `style` attribute with multi-byte UTF-8 straddling
    //    `MAX_INLINE_STYLE_BYTES` in `DomDocument::parse_html`.
    let mut oversized_inline = String::with_capacity(MAX_INLINE_STYLE_BYTES + 128);
    oversized_inline.push_str("color: #112233; /* ");
    while oversized_inline.len() < MAX_INLINE_STYLE_BYTES + 16 {
        oversized_inline.push('🚀');
    }
    oversized_inline.push_str(" */ border-radius: 44px;");

    let html = format!(
        "<!doctype html><html><body><div id=\"capped\" style=\"{oversized_inline}\">Capped</div></body></html>"
    );
    let doc = DomDocument::parse_html(&html);
    let capped = doc.computed_style(find_element_by_id(&doc, "capped"));
    assert_eq!(capped.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(
        capped.border_radius, 0.0,
        "declarations beyond MAX_INLINE_STYLE_BYTES must not be applied"
    );

    // 3. Oversized (> 1 MiB) stylesheet with multi-byte UTF-8 straddling `MAX_MEDIA_CSS_BYTES`.
    let mut oversized_css = String::with_capacity(MAX_MEDIA_CSS_BYTES + 128);
    oversized_css.push_str("#kept { opacity: 0.25; } /* ");
    while oversized_css.len() < MAX_MEDIA_CSS_BYTES + 16 {
        oversized_css.push('é');
    }
    oversized_css.push_str(" */ #dropped { opacity: 0.75; }");
    let rules = parse_css_rules(&oversized_css);
    assert!(rules.iter().any(|r| r.selector == "#kept"));
    assert!(!rules.iter().any(|r| r.selector == "#dropped"));
}

#[test]
fn css_visual_inheritance_propagates_inherited_properties_and_isolates_box_paint_properties() {
    let html = r#"<!doctype html>
    <html style="font-size: 20px;">
      <body>
        <section id="parent" style="color: #112233; background-color: #ffeeaa; border: 3px solid #cc0000; border-radius: 10px; opacity: 0.5; font-size: 1.5rem; font-weight: bold; text-align: right;">
          <div id="child">
            <span id="grandchild" style="font-size: 0.5em;">Inherited</span>
          </div>
        </section>
      </body>
    </html>"#;

    let doc = DomDocument::parse_html(html);
    let parent = doc.computed_style(find_element_by_id(&doc, "parent"));
    let child = doc.computed_style(find_element_by_id(&doc, "child"));
    let grandchild = doc.computed_style(find_element_by_id(&doc, "grandchild"));

    // Parent values: 1.5rem * 20px root = 30px
    assert_eq!(parent.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(parent.background_color, Some([0xff, 0xee, 0xaa, 255]));
    assert_eq!(parent.border_color, Some([0xcc, 0x00, 0x00, 255]));
    assert_eq!(parent.border_width, 3.0);
    assert_eq!(parent.border_radius, 10.0);
    assert_eq!(parent.opacity, 0.5);
    assert_eq!(parent.font_size, Some(30.0));
    assert_eq!(parent.font_weight, 700);
    assert_eq!(parent.text_align, CssTextAlign::Right);

    // Inherited properties propagate to child; non-inherited box properties reset to defaults.
    assert_eq!(child.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(child.font_size, Some(30.0));
    assert_eq!(child.font_weight, 700);
    assert_eq!(child.text_align, CssTextAlign::Right);
    assert_eq!(child.background_color, None);
    assert_eq!(child.border_color, None);
    assert_eq!(child.border_width, 0.0);
    assert_eq!(child.border_radius, 0.0);
    assert_eq!(child.opacity, 1.0);

    // Grandchild `0.5em` resolves against inherited parent font-size (30px -> 15px).
    assert_eq!(grandchild.font_size, Some(15.0));
    assert_eq!(grandchild.color, Some([0x11, 0x22, 0x33, 255]));
}

#[test]
fn compatibility_diagnostics_emit_warnings_for_all_unsupported_css_paint_properties() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <style>
          .a { background: LINEAR-GRADIENT(45deg, #fff, #000); }
          .b { background-image: radial-gradient(circle, red, blue); }
          .c { background: conic-gradient(from 90deg, yellow, green); }
          .d { filter: blur(4px); }
          .e { backdrop-filter: saturate(180%) blur(12px); }
        </style>
      </head>
      <body>
        <div style="box-shadow: 0 8px 24px rgba(0, 0, 0, 0.3);">Card</div>
      </body>
    </html>"#;

    let doc = DomDocument::parse_html(html);
    let diags = CompatibilityAnalyzer::analyze_document(&doc);

    for expected in [
        "linear-gradient",
        "radial-gradient",
        "conic-gradient",
        "filter",
        "backdrop-filter",
        "box-shadow",
    ] {
        assert!(
            diags.iter().any(|d| {
                d.category == WebFeatureCategory::NonStandardCss
                    && d.severity == CompatibilitySeverity::Warning
                    && d.feature == expected
            }),
            "expected Warning diagnostic for {expected:?}, got {diags:?}"
        );
    }

    // Prefixed `backdrop-filter` / `-ms-filter` alone must NOT emit a false-positive `filter`.
    let prefixed_only = CompatibilityAnalyzer::analyze_css(
        ".x { backdrop-filter: blur(6px); -ms-filter: 'progid:DXImageTransform'; }",
    );
    assert!(prefixed_only.iter().any(|d| d.feature == "backdrop-filter"));
    assert!(prefixed_only.iter().any(|d| d.feature == "-ms-filter"));
    assert!(
        !prefixed_only.iter().any(|d| d.feature == "filter"),
        "prefixed filter properties must not falsely trigger standalone `filter`: {prefixed_only:?}"
    );
}

#[test]
fn visual_styles_add_zero_token_and_hash_overhead_and_zero_serialized_json_overhead() {
    let mut unstyled = SemanticGraph::new("https://example.org/zero-overhead", "Zero Overhead");
    let mut styled = SemanticGraph::new("https://example.org/zero-overhead", "Zero Overhead");

    for graph in [&mut unstyled, &mut styled] {
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::Document, "Zero Overhead").with_bounds(
                BoundingBox {
                    x: 0.0,
                    y: 0.0,
                    width: 800.0,
                    height: 600.0,
                },
            ),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Button, "Checkout").with_bounds(BoundingBox {
                x: 20.0,
                y: 20.0,
                width: 140.0,
                height: 40.0,
            }),
        );
        graph.root_id = Some(NodeId(1));
        graph.rebuild_hash_cache();
    }

    styled.set_visual_style(
        NodeId(2),
        NodeVisualStyle {
            color: Some([255, 255, 255, 255]),
            background_color: Some([220, 38, 38, 255]),
            border_color: Some([153, 27, 27, 255]),
            border_width: 3.0,
            border_radius: 12.0,
            font_size: Some(18.0),
            font_weight: 700,
            text_align: CssTextAlign::Center,
            opacity: 0.85,
            padding: 8.0,
            ..NodeVisualStyle::default()
        },
    );
    styled.rebuild_hash_cache();

    // Merkle root hash, estimated LLM tokens, and compact projection must be identical.
    assert_eq!(unstyled.merkle_root_hash(), styled.merkle_root_hash());
    let unstyled_tokens: usize = unstyled
        .nodes
        .values()
        .map(SemanticNode::estimated_tokens)
        .sum();
    let styled_tokens: usize = styled
        .nodes
        .values()
        .map(SemanticNode::estimated_tokens)
        .sum();
    assert_eq!(unstyled_tokens, styled_tokens);

    assert_eq!(
        unstyled.project_compact(256).nodes,
        styled.project_compact(256).nodes
    );

    // Under `js` (default / all-features), verify byte-for-byte identical JSON serialization.
    #[cfg(feature = "js")]
    {
        let json_unstyled =
            serde_json::to_string(&unstyled).expect("serialize unstyled SemanticGraph");
        let json_styled = serde_json::to_string(&styled).expect("serialize styled SemanticGraph");
        assert_eq!(
            json_unstyled, json_styled,
            "#[serde(skip)] visual_styles must add zero serialized JSON bytes"
        );
        assert!(!json_styled.contains("visual_styles"));
        assert!(!json_styled.contains("background_color"));
        assert!(!json_styled.contains("border_radius"));
    }
}

// ============================================================================
// 2. Adversarial Vector (`vello_cpu`+`parley`) & Wireframe Fallback Parity (PR #226)
// ============================================================================

#[test]
fn rasterizer_handles_extreme_unicode_bidi_emoji_zwj_combining_and_control_text() {
    let mut graph = SemanticGraph::new("https://example.org/text-stress", "Text Stress");

    // 1. 2,048-char unbroken ASCII + multibyte token (tests MAX_NODE_TEXT_CHARS = 512 UTF-8 boundary truncation).
    let long_unbroken = format!("{}{}", "A".repeat(400), "漢".repeat(600));
    // 2. RTL / BiDi overrides & isolates.
    let bidi_text = "\u{202E}שלום \u{2066}مرحبا بالعالم\u{2069} \u{202D}ABC123\u{202C}";
    // 3. Emoji ZWJ sequences, flags, and skin-tone modifiers.
    let emoji_zwj = "👨‍👩‍👧‍👦 🏳️‍🌈 👩🏽‍💻 🇺🇸 🇯🇵 ".repeat(20);
    // 4. Heavy combining diacritical marks (Zalgo).
    let mut zalgo = String::new();
    for ch in "ZalgoStressTest".chars() {
        zalgo.push(ch);
        for _ in 0..16 {
            zalgo.push('\u{0301}');
            zalgo.push('\u{0323}');
            zalgo.push('\u{0308}');
        }
    }
    // 5. NUL and ASCII control characters.
    let control_text = "\0\x01\x02\x07\x08\x0B\x0C\x1B[31mRED\r\n\t\u{0085}\u{007F}End\0";

    let payloads: &[(u64, AriaRole, &str, f32)] = &[
        (1, AriaRole::Paragraph, &long_unbroken, 10.0),
        (2, AriaRole::Heading, bidi_text, 60.0),
        (3, AriaRole::Button, &emoji_zwj, 110.0),
        (4, AriaRole::Link, &zalgo, 160.0),
        (5, AriaRole::CodeBlock, control_text, 210.0),
    ];

    for &(id, ref role, text, y) in payloads {
        graph.upsert_node(
            SemanticNode::new(NodeId(id), role.clone(), text).with_bounds(BoundingBox {
                x: 12.0,
                y,
                width: 280.0,
                height: 40.0,
            }),
        );
    }

    let renderer = CpuSoftwareRenderer::new();
    let viewport = LayoutViewport::from_dimensions(320, 280);
    let frame_a = renderer
        .render_png(&graph, None, viewport)
        .expect("extreme text render must succeed");
    let frame_b = renderer
        .render_png(&graph, None, viewport)
        .expect("second extreme text render must succeed");

    assert_eq!(frame_a.width, 320);
    assert_eq!(frame_a.height, 280);
    assert_eq!(frame_a.mode_used, RenderMode::CpuSoftware);
    assert_eq!(
        frame_a.png_bytes, frame_b.png_bytes,
        "rasterizer must be byte-for-byte deterministic on extreme text"
    );
    verify_valid_png(&frame_a.png_bytes, 320, 280);
}

#[test]
fn rasterizer_handles_extreme_viewports_overlapping_rounded_borders_opacity_and_som_parity() {
    let mut graph = SemanticGraph::new("https://example.org/layers", "Layers");

    // Overlapping rounded borders, extreme radii, NaN/Inf/negative visual fields, and opacity layers.
    let boxes: &[(u64, AriaRole, &str, BoundingBox, NodeVisualStyle)] = &[
        (
            1,
            AriaRole::Region,
            "Huge radius",
            BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 90.0,
                height: 60.0,
            },
            NodeVisualStyle {
                color: Some([255, 255, 255, 255]),
                background_color: Some([220, 38, 38, 255]),
                border_color: Some([0, 0, 0, 255]),
                border_width: 8.0,
                border_radius: 500.0,
                font_size: Some(16.0),
                font_weight: 700,
                text_align: CssTextAlign::Center,
                opacity: 1.0,
                padding: 4.0,
                ..NodeVisualStyle::default()
            },
        ),
        (
            2,
            AriaRole::Region,
            "Overlapping 50%",
            BoundingBox {
                x: 40.0,
                y: 30.0,
                width: 100.0,
                height: 70.0,
            },
            NodeVisualStyle {
                color: Some([15, 23, 42, 200]),
                background_color: Some([37, 99, 235, 180]),
                border_color: Some([29, 78, 216, 255]),
                border_width: 4.0,
                border_radius: 24.0,
                font_size: Some(14.0),
                font_weight: 600,
                text_align: CssTextAlign::Right,
                opacity: 0.5,
                padding: 6.0,
                ..NodeVisualStyle::default()
            },
        ),
        (
            3,
            AriaRole::Button,
            "Fully transparent",
            BoundingBox {
                x: 15.0,
                y: 80.0,
                width: 80.0,
                height: 30.0,
            },
            NodeVisualStyle {
                background_color: Some([0, 255, 0, 255]),
                opacity: 0.0,
                ..NodeVisualStyle::default()
            },
        ),
        (
            4,
            AriaRole::Button,
            "NaN style",
            BoundingBox {
                x: 60.0,
                y: 60.0,
                width: 80.0,
                height: 40.0,
            },
            NodeVisualStyle {
                color: Some([0, 0, 0, 255]),
                background_color: Some([255, 255, 0, 128]),
                border_color: Some([0, 0, 0, 255]),
                border_width: f32::NAN,
                border_radius: f32::INFINITY,
                font_size: Some(f32::NAN),
                font_weight: u16::MAX,
                text_align: CssTextAlign::Left,
                opacity: f32::NAN,
                padding: f32::NAN,
                ..NodeVisualStyle::default()
            },
        ),
        (
            5,
            AriaRole::Link,
            "Zero-area",
            BoundingBox {
                x: 10.0,
                y: 10.0,
                width: 0.0,
                height: -10.0,
            },
            NodeVisualStyle::default(),
        ),
    ];

    for (id, role, text, bounds, style) in boxes {
        graph.upsert_node(SemanticNode::new(NodeId(*id), role.clone(), *text).with_bounds(*bounds));
        graph.set_visual_style(NodeId(*id), *style);
    }

    let som = SetOfMarkOverlay {
        viewport_width: 160,
        viewport_height: 120,
        items: vec![
            SetOfMarkItem {
                mark_id: 1,
                node_id: NodeId(1),
                bounds: BoundingBox {
                    x: 10.0,
                    y: 10.0,
                    width: 90.0,
                    height: 60.0,
                },
                role: AriaRole::Button,
                label: "Primary".to_owned(),
            },
            SetOfMarkItem {
                mark_id: u32::MAX,
                node_id: NodeId(2),
                bounds: BoundingBox {
                    x: -20.0,
                    y: -20.0,
                    width: 400.0,
                    height: 400.0,
                },
                role: AriaRole::Link,
                label: "Oversized".to_owned(),
            },
            SetOfMarkItem {
                mark_id: 3,
                node_id: NodeId(5),
                bounds: BoundingBox {
                    x: f32::NAN,
                    y: f32::NEG_INFINITY,
                    width: 50.0,
                    height: 20.0,
                },
                role: AriaRole::Button,
                label: "Invalid".to_owned(),
            },
        ],
    };

    // Test 0x0, 1x1, normal 160x120, and oversized clamped viewports.
    let cases: &[(u32, LayoutViewport, u32, u32, usize)] = &[
        (
            MAX_RENDER_DIMENSION,
            LayoutViewport {
                width: 0,
                height: 0,
                scale_factor: f32::NAN,
                font_scale: f32::NEG_INFINITY,
            },
            1,
            1,
            1, // only Oversized (-20..380) intersects 1x1
        ),
        (
            MAX_RENDER_DIMENSION,
            LayoutViewport::new(1, 1, 0.0, -2.0),
            1,
            1,
            1,
        ),
        (
            MAX_RENDER_DIMENSION,
            LayoutViewport::new(160, 120, 2.0, 1.5),
            160,
            120,
            2, // Primary + Oversized intersect 160x120; Invalid NaN is skipped
        ),
        (
            64,
            LayoutViewport::new(u32::MAX, u32::MAX, 100.0, 100.0),
            64,
            64,
            2,
        ),
        (0, LayoutViewport::from_dimensions(200, 200), 1, 1, 1),
    ];

    for &(max_dim, vp, exp_w, exp_h, exp_som) in cases {
        let cpu = CpuSoftwareRenderer::with_max_dimension(max_dim);
        for mode in [
            RenderMode::Auto,
            RenderMode::CpuSoftware,
            RenderMode::GpuVello,
        ] {
            let renderer = AutoFallbackRenderer::new(mode).with_cpu_renderer(cpu);
            let frame = renderer
                .render_png(&graph, Some(&som), vp)
                .expect("bounded render must never fail");
            assert_eq!(frame.width, exp_w);
            assert_eq!(frame.height, exp_h);
            assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
            assert_eq!(frame.som_marker_count, exp_som);
            verify_valid_png(&frame.png_bytes, exp_w, exp_h);
        }
    }
}

// ============================================================================
// 3. Adversarial W3C AccName, `lang`, `aria-describedby` & `AriaRole::Group` (PR #233 & #243)
// ============================================================================

#[test]
fn accname_aria_labelledby_and_describedby_cycles_terminate_cleanly() {
    // Self-cycle, 2-node mutual cycle, 3-node cycle, and 32-node chain (> MAX_IDREF_DEPTH = 16).
    let mut chain_html = String::new();
    for i in 0..32 {
        let next = i + 1;
        chain_html.push_str(&format!(
            "<span id=\"c{i}\" aria-labelledby=\"c{next}\">Fallback {i}</span>"
        ));
    }
    chain_html.push_str("<span id=\"c32\">Leaf Label</span>");

    let html = format!(
        r#"<!doctype html>
        <html>
          <body>
            <button id="self-btn" aria-labelledby="self-btn">Self Fallback</button>
            <button id="cyc-a" aria-labelledby="cyc-b">Alpha</button>
            <button id="cyc-b" aria-labelledby="cyc-a">Beta</button>
            <button id="tri-a" aria-labelledby="tri-b">One</button>
            <button id="tri-b" aria-labelledby="tri-c">Two</button>
            <button id="tri-c" aria-labelledby="tri-a">Three</button>
            <button id="desc-a" aria-describedby="desc-a desc-b missing-id">Desc A</button>
            <div id="desc-b" aria-labelledby="desc-a">Helper B</div>
            <button id="deep-chain" aria-labelledby="c0">Deep Fallback</button>
            {chain_html}
          </body>
        </html>"#
    );

    let doc = DomDocument::parse_html(&html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/cycles", &doc, &bounds);

    // Self-cycle skips itself and falls back to its own visible text.
    assert_eq!(
        find_semantic_by_id(&graph, "self-btn").text,
        "Self Fallback"
    );

    // 2-node cycle A -> B -> A terminates without stack overflow and resolves B's text.
    assert_eq!(find_semantic_by_id(&graph, "cyc-a").text, "Beta");
    assert_eq!(find_semantic_by_id(&graph, "cyc-b").text, "Alpha");

    // 3-node cycle A -> B -> C -> A terminates cleanly and resolves C's text.
    assert_eq!(find_semantic_by_id(&graph, "tri-a").text, "Three");
    assert_eq!(find_semantic_by_id(&graph, "tri-b").text, "One");
    assert_eq!(find_semantic_by_id(&graph, "tri-c").text, "Two");

    // `aria-describedby` self-reference + back-edge resolves cleanly without infinite recursion.
    let desc_a = find_semantic_by_id(&graph, "desc-a");
    assert_eq!(
        desc_a
            .attributes
            .get("aria-description")
            .map(String::as_str),
        Some("Helper B")
    );

    // Deep chain exceeding MAX_IDREF_DEPTH terminates cleanly and falls back deterministically.
    let deep = find_semantic_by_id(&graph, "deep-chain");
    assert!(!deep.text.is_empty());
}

#[test]
fn lang_deep_nesting_and_whitespace_fallback_behave_deterministically() {
    // 1. `<html lang="fr">` inherited onto root when `<body>` has whitespace-only `lang="   "`.
    let mut nested = String::from("<p id=\"leaf\" lang=\"ja\">こんにちは</p>");
    for i in (0..64).rev() {
        let lang = if i % 2 == 0 { "es" } else { "   \t  " };
        nested = format!("<span id=\"s{i}\" lang=\"{lang}\">{nested}</span>");
    }
    let html_fallback = format!(
        "<!doctype html><html lang=\"  fr-CA  \"><body lang=\"   \t \">{nested}</body></html>"
    );

    let doc = DomDocument::parse_html(&html_fallback);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/lang", &doc, &bounds);

    let root_id = graph.root_id.expect("root_id exists");
    let root = graph.nodes.get(&root_id).expect("root node exists");
    assert_eq!(
        root.attributes.get("lang").map(String::as_str),
        Some("fr-CA"),
        "whitespace-only body lang must fall back to trimmed <html lang>"
    );

    // Non-empty nested `lang` attributes are preserved; whitespace-only `lang` attributes are omitted.
    assert_eq!(
        find_semantic_by_id(&graph, "s0")
            .attributes
            .get("lang")
            .map(String::as_str),
        Some("es")
    );
    assert_eq!(
        find_semantic_by_id(&graph, "s1").attributes.get("lang"),
        None,
        "whitespace-only lang must not be emitted on element"
    );
    assert_eq!(
        find_semantic_by_id(&graph, "leaf")
            .attributes
            .get("lang")
            .map(String::as_str),
        Some("ja")
    );

    // 2. Explicit non-empty `<body lang="de">` overrides `<html lang="fr">`.
    let html_override =
        r#"<!doctype html><html lang="fr"><body lang=" de-DE "><p>Hallo</p></body></html>"#;
    let doc_ov = DomDocument::parse_html(html_override);
    let graph_ov = extract_semantic_graph_from_dom(
        "https://example.org/lang-override",
        &doc_ov,
        &compute_layout(&doc_ov, 1280, 720),
    );
    let root_ov = graph_ov
        .nodes
        .get(&graph_ov.root_id.expect("root_id"))
        .expect("root");
    assert_eq!(
        root_ov.attributes.get("lang").map(String::as_str),
        Some("de-DE")
    );
}

#[test]
fn fieldset_legend_group_role_hidden_dom_exclusion_and_aria_describedby_propagation() {
    let html = r#"<!doctype html>
    <html>
      <body>
        <fieldset id="billing-group">
          <legend>Billing Details<span style="display: none">SECRET_LEGEND_INJECT</span></legend>
          <label for="card-input">Card Number<span hidden>SECRET_LABEL_INJECT</span></label>
          <input id="card-input" type="text" aria-describedby="hint-1 hint-2 evil-script evil-style" />
          <span id="hint-1" hidden>16 digits</span>
          <span id="hint-2">No dashes</span>
          <script id="evil-script">alert('xss')</script>
          <style id="evil-style">.x { color: red; }</style>
        </fieldset>

        <fieldset id="hidden-legend-group" aria-label="Fallback Group Name">
          <legend style="display: none">HIDDEN_LEGEND_ONLY</legend>
          <button id="pay-btn">Pay Now<span style="visibility: hidden">SECRET_VIS</span><span aria-hidden="true">SECRET_ARIA</span></button>
        </fieldset>

        <div id="explicit-group" role="group" aria-label="Custom Controls">
          <label>
            Accept Terms<span style="display: none">SECRET_WRAP_LABEL</span>
            <input id="terms-cb" type="checkbox" />
          </label>
        </div>

        <p style="display: none">HIDDEN_PARAGRAPH_NONE</p>
        <p style="visibility: hidden">HIDDEN_PARAGRAPH_VIS</p>
        <p aria-hidden="true">HIDDEN_PARAGRAPH_ARIA</p>
        <p hidden>HIDDEN_PARAGRAPH_ATTR</p>
      </body>
    </html>"#;

    let mut engine = PureRustWebEngine::new();
    engine.load_html("https://example.org/a11y", html);
    let graph = engine.extract_semantic_graph();

    // 1. `<fieldset><legend>` -> `AriaRole::Group` with legend AccName (excluding hidden child).
    let billing = find_semantic_by_id(&graph, "billing-group");
    assert_eq!(billing.role, AriaRole::Group);
    assert_eq!(billing.text, "Billing Details");

    // 2. Hidden `<legend>` does not hijack AccName; `aria-label` is used.
    let hidden_legend_group = find_semantic_by_id(&graph, "hidden-legend-group");
    assert_eq!(hidden_legend_group.role, AriaRole::Group);
    assert_eq!(hidden_legend_group.text, "Fallback Group Name");

    // 3. Explicit `role="group"` maps to `AriaRole::Group`.
    let explicit_group = find_semantic_by_id(&graph, "explicit-group");
    assert_eq!(explicit_group.role, AriaRole::Group);
    assert_eq!(explicit_group.text, "Custom Controls");

    // 4. `<label for="...">` and wrapping `<label>` exclude hidden children.
    let card_input = find_semantic_by_id(&graph, "card-input");
    assert_eq!(card_input.text, "Card Number");
    let terms_cb = find_semantic_by_id(&graph, "terms-cb");
    assert_eq!(terms_cb.text, "Accept Terms");

    // 5. `aria-describedby` propagates visible + hidden helper text into `aria-description`
    //    while ignoring `<script>` and `<style>` targets.
    assert_eq!(
        card_input
            .attributes
            .get("aria-description")
            .map(String::as_str),
        Some("16 digits No dashes")
    );

    // 6. Button AccName excludes `visibility: hidden` and `aria-hidden="true"` children.
    let pay_btn = find_semantic_by_id(&graph, "pay-btn");
    assert_eq!(pay_btn.text, "Pay Now");

    // 7. No hidden markers leak into any SemanticGraph node text or `collect_visible_text`.
    let doc = DomDocument::parse_html(html);
    let visible_text = doc.collect_visible_text(doc.body_or_root());
    let graph_texts: String = graph
        .nodes
        .values()
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let forbidden = [
        "SECRET_LEGEND_INJECT",
        "SECRET_LABEL_INJECT",
        "SECRET_VIS",
        "SECRET_ARIA",
        "SECRET_WRAP_LABEL",
        "HIDDEN_LEGEND_ONLY",
        "HIDDEN_PARAGRAPH_NONE",
        "HIDDEN_PARAGRAPH_VIS",
        "HIDDEN_PARAGRAPH_ARIA",
        "HIDDEN_PARAGRAPH_ATTR",
        "alert('xss')",
    ];
    for marker in forbidden {
        assert!(
            !graph_texts.contains(marker),
            "hidden marker {marker:?} leaked into SemanticGraph"
        );
        assert!(
            !visible_text.contains(marker),
            "hidden marker {marker:?} leaked into collect_visible_text"
        );
    }

    assert_ne!(
        doc.computed_style(find_element_by_id(&doc, "billing-group"))
            .display,
        CssDisplay::None
    );
}

#[test]
fn deep_lang_nesting_beyond_max_dom_depth_terminates_without_stack_overflow() {
    let mut html = String::from("<!doctype html><html lang=\"en\"><body>");
    for i in 0..600 {
        let lang = if i % 3 == 0 { "fr" } else { "   " };
        html.push_str(&format!("<span lang=\"{lang}\">"));
    }
    html.push_str("Deepest");
    for _ in 0..600 {
        html.push_str("</span>");
    }
    html.push_str("</body></html>");

    let doc = DomDocument::parse_html(&html);
    let bounds = compute_layout(&doc, 800, 600);
    let graph = extract_semantic_graph_from_dom("https://example.org/deep-lang", &doc, &bounds);
    let root_id = graph.root_id.expect("root_id exists");
    let root = graph.nodes.get(&root_id).expect("root node exists");
    assert_eq!(root.attributes.get("lang").map(String::as_str), Some("en"));
}

#[test]
fn end_to_end_adversarial_page_renders_valid_png_with_som_under_vector_and_wireframe() {
    let html = concat!(
        "<!doctype html><html lang=\"en\"><head><style>",
        "button { background: linear-gradient(90deg, #ff0000, #0000ff); background-color: #2563eb; ",
        "color: #ffffff; border: 2px solid #1e40af; border-radius: 999px; opacity: 0.85; }",
        "fieldset { border: 3px solid rgb(16, 185, 129); border-radius: 12px; box-shadow: 0 4px 12px black; }",
        ".ghost { opacity: 0; backdrop-filter: blur(8px); filter: contrast(150%); }",
        "</style></head><body>",
        "<fieldset><legend>Controls<span style=\"display:none\">HIDDEN_INJECT</span></legend>",
        "<button id=\"b1\" aria-labelledby=\"b2\" aria-describedby=\"h1\" style=\"width: 160px; height: 40px;\">",
        "Submit 👨‍👩‍👧‍👦 \u{202E}RTL\u{202C}",
        "</button>",
        "<button id=\"b2\" aria-labelledby=\"b1\" style=\"width: 160px; height: 40px;\">Confirm</button>",
        "<span id=\"h1\" hidden>Keyboard shortcut: Enter</span>",
        "<div class=\"ghost\" style=\"width: 100px; height: 30px;\">Transparent</div>",
        "</fieldset></body></html>"
    );

    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(480, 320);
    engine.load_html("https://example.org/e2e-adversarial", html);

    let diags = engine.diagnostics();
    for expected in ["linear-gradient", "box-shadow", "backdrop-filter", "filter"] {
        assert!(
            diags.iter().any(|d| d.feature == expected),
            "expected diagnostic for {expected:?}, got {diags:?}"
        );
    }

    let frame = engine
        .render_viewport_png(true)
        .expect("end-to-end adversarial render must succeed");
    assert_eq!(frame.width, 480);
    assert_eq!(frame.height, 320);
    assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
    assert!(frame.som_marker_count >= 2);
    verify_valid_png(&frame.png_bytes, 480, 320);
}
