use super::*;

#[test]
fn computes_non_zero_bounding_boxes_for_interactive_elements() {
    let html = r#"<html><body>
        <h1>Dashboard</h1>
        <button style="width: 140px; height: 42px;">Submit</button>
        <a href="/docs">Documentation</a>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);

    let button = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "button"))
        .expect("button should exist");
    let bbox = bounds
        .get(&button.id)
        .expect("button should have layout bounds");
    assert!((bbox.width - 140.0).abs() < 0.01);
    assert!((bbox.height - 42.0).abs() < 0.01);
}

#[test]
fn compute_layout_handles_deeply_nested_html_without_stack_overflow() {
    let depth = 5000;
    let mut html = String::with_capacity(depth * 11 + 64);
    html.push_str("<html><body>");
    for _ in 0..depth {
        html.push_str("<div>");
    }
    html.push_str("<button>Click</button>");
    for _ in 0..depth {
        html.push_str("</div>");
    }
    html.push_str("</body></html>");

    let doc = DomDocument::parse_html(&html);
    let bounds = compute_layout(&doc, 1280, 720);
    assert!(bounds.contains_key(&doc.body_or_root()));
    assert!(bounds.len() <= MAX_DOM_DEPTH + 1);
}

#[test]
fn layout_viewport_clamps_dimensions_scale_factor_and_font_scale() {
    let clamped_low = LayoutViewport::new(0, 0, -2.0, 0.1);
    assert_eq!(clamped_low.width, 1);
    assert_eq!(clamped_low.height, 1);
    assert!((clamped_low.scale_factor - 1.0).abs() < f32::EPSILON);
    assert!((clamped_low.font_scale - 0.5).abs() < f32::EPSILON);

    let clamped_high = LayoutViewport::new(1920, 1080, 50.0, 10.0);
    assert!((clamped_high.scale_factor - 10.0).abs() < f32::EPSILON);
    assert!((clamped_high.font_scale - 3.0).abs() < f32::EPSILON);

    for non_finite in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        let vp = LayoutViewport::new(1280, 720, non_finite, non_finite);
        assert!((vp.scale_factor - 1.0).abs() < f32::EPSILON);
        assert!((vp.font_scale - 1.0).abs() < f32::EPSILON);
    }
}

#[test]
fn compute_layout_with_scale_increases_heading_button_and_wrapped_paragraph_heights_at_200_percent()
{
    let html = r#"<html><body>
        <h1>Cross-Device Architecture</h1>
        <p>Modern desktop browser shells decouple rendering pipelines from host window chrome so that high-DPI scaling and 200 percent accessibility text zoom never clip navigation controls or distort page layout across displays.</p>
        <button>Submit Feedback</button>
        <a href="/docs">Documentation</a>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);

    let base = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 1.0, 1.0));
    let zoomed = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 2.0, 2.0));
    let shrunk = compute_layout_with_scale(&doc, LayoutViewport::new(640, 800, 1.0, 0.5));

    let find_tag = |tag: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
            .expect("tag should exist")
            .id
    };

    let h1_id = find_tag("h1");
    let p_id = find_tag("p");
    let btn_id = find_tag("button");
    let link_id = find_tag("a");

    assert!(zoomed[&h1_id].height > base[&h1_id].height);
    assert!(zoomed[&p_id].height > base[&p_id].height * 2.0);
    assert!(zoomed[&btn_id].height > base[&btn_id].height);
    assert!(zoomed[&btn_id].width > base[&btn_id].width);
    assert!(zoomed[&link_id].height > base[&link_id].height);

    // Interactive controls maintain WCAG 2.2 SC 2.5.8 >= 24px height even at 0.5x zoom.
    assert!(shrunk[&btn_id].height >= 24.0);
    assert!(shrunk[&link_id].height >= 24.0);

    // All output coordinates are snapped to the scale_factor pixel grid.
    for bbox in zoomed.values() {
        for val in [bbox.x, bbox.y, bbox.width, bbox.height] {
            let scaled = val * 2.0;
            assert!(
                (scaled - scaled.round()).abs() < 1e-4,
                "expected {val} to be snapped to 2.0x pixel grid"
            );
        }
    }
}

#[cfg(feature = "layout")]
#[test]
fn taffy_and_fallback_engines_have_scale_and_snapping_parity() {
    let html = r#"<html><body>
        <h1>Heading</h1>
        <p>Long paragraph text that wraps across multiple lines when text zoom reaches two hundred percent on a narrow viewport.</p>
        <button>Continue</button>
        <a href="/next">Next Page</a>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);

    for vp in [
        LayoutViewport::new(400, 800, 1.0, 1.0),
        LayoutViewport::new(400, 800, 2.0, 2.0),
        LayoutViewport::new(400, 800, 3.0, 1.5),
    ] {
        let taffy_bounds = compute_taffy_layout(&doc, vp);
        let fallback_bounds = compute_fallback_layout(&doc, vp);

        for tag in ["h1", "p", "button", "a"] {
            let id = doc
                .nodes
                .iter()
                .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
                .expect("tag should exist")
                .id;
            let tb = taffy_bounds.get(&id).expect("taffy bounds");
            let fb = fallback_bounds.get(&id).expect("fallback bounds");
            assert!(
                (tb.width - fb.width).abs() < 1e-3,
                "width mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                tb.width,
                fb.width
            );
            assert!(
                (tb.height - fb.height).abs() < 1e-3,
                "height mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                tb.height,
                fb.height
            );
            assert!(
                (tb.y - fb.y).abs() < 1e-3,
                "y mismatch for <{tag}> at {vp:?}: taffy={} fallback={}",
                tb.y,
                fb.y
            );
        }
    }
}

#[test]
fn fallback_layout_honors_explicit_container_height_and_advances_cursor() {
    let html = r#"<html><body>
        <header style="width: 800px; height: 80px;"><h1>Header</h1></header>
        <main style="width: 800px; height: 1800px;">
            <input type="text" style="width: 400px; height: 40px;" />
            <button style="width: 120px; height: 36px;">Search</button>
        </main>
        <footer style="width: 800px; height: 60px;"><p>Footer</p></footer>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_fallback_layout(&doc, LayoutViewport::from_dimensions(1280, 720));

    let find_tag = |tag: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
            .expect("tag should exist")
            .id
    };

    let header = bounds
        .get(&find_tag("header"))
        .expect("header should have layout bounds");
    let main = bounds
        .get(&find_tag("main"))
        .expect("main should have layout bounds");
    let footer = bounds
        .get(&find_tag("footer"))
        .expect("footer should have layout bounds");
    let body = bounds
        .get(&doc.body_or_root())
        .expect("body should have layout bounds");

    assert!((header.height - 80.0).abs() < 0.01);
    assert!(
        (main.y - 80.0).abs() < 0.01,
        "main should start after header, got y={}",
        main.y
    );
    assert!(
        (main.height - 1800.0).abs() < 0.01,
        "main should honor explicit 1800px height, got {}",
        main.height
    );
    assert!(
        footer.y >= main.y + main.height - 0.01,
        "footer (y={}) must not overlap main (bottom={})",
        footer.y,
        main.y + main.height
    );
    assert!((footer.height - 60.0).abs() < 0.01);
    assert!(
        (body.height - 1940.0).abs() < 0.01,
        "body height should span all containers, got {}",
        body.height
    );
}

#[test]
fn tall_mobile_page_expands_beyond_viewport_without_vertical_overlap() {
    let mut html = String::from("<html><body>");
    for i in 1..=12 {
        html.push_str(&format!(
            "<section><h2>Section {i}: Mobile Layout Verification</h2>\
             <p>This paragraph contains enough text to wrap across multiple lines on a 390px \
             logical mobile viewport so the document naturally exceeds 700px in total height.</p>\
             <button>Action {i}</button></section>"
        ));
    }
    html.push_str("</body></html>");

    let doc = DomDocument::parse_html(&html);
    let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
    let bounds = compute_layout_with_scale(&doc, vp);

    let body = bounds
        .get(&doc.body_or_root())
        .expect("body should have layout bounds");
    assert!(
        body.height > 700.0,
        "tall mobile page must expand beyond 700px viewport height instead of crushing, got {}",
        body.height
    );

    let mut leaf_boxes: Vec<(&str, BoundingBox)> = doc
        .nodes
        .iter()
        .filter_map(|n| {
            let DomNodeData::Element(el) = &n.data else {
                return None;
            };
            if !matches!(el.tag_name.as_str(), "h2" | "p" | "button") {
                return None;
            }
            let bbox = bounds.get(&n.id).copied()?;
            Some((el.tag_name.as_str(), bbox))
        })
        .collect();
    assert_eq!(leaf_boxes.len(), 36);
    leaf_boxes.sort_by(|a, b| a.1.y.total_cmp(&b.1.y));

    for window in leaf_boxes.windows(2) {
        let (tag_a, a) = window[0];
        let (tag_b, b) = window[1];
        assert!(
            a.height >= 24.0,
            "<{tag_a}> height was crushed: {}",
            a.height
        );
        assert!(
            a.y + a.height <= b.y + 0.01,
            "overlapping vertical intervals: <{tag_a}> ({:?}) overlaps <{tag_b}> ({:?})",
            a,
            b
        );
    }
}

#[cfg(feature = "layout")]
#[test]
fn row_and_inline_links_wrap_cleanly_on_narrow_mobile_viewport_without_overlap() {
    let html = r#"<html><body>
        <nav style="display: flex; flex-direction: row;">
            <a href="/home">Home Page</a>
            <a href="/news">Latest News</a>
            <a href="/docs">Documentation</a>
            <a href="/guides">Developer Guides</a>
            <a href="/community">Community Forum</a>
            <a href="/settings">Account Settings</a>
        </nav>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
    let bounds = compute_layout_with_scale(&doc, vp);

    let link_boxes: Vec<BoundingBox> = doc
        .nodes
        .iter()
        .filter_map(|n| match &n.data {
            DomNodeData::Element(el) if el.tag_name == "a" => bounds.get(&n.id).copied(),
            _ => None,
        })
        .collect();
    assert_eq!(link_boxes.len(), 6);

    let min_y = link_boxes.iter().map(|b| b.y).fold(f32::INFINITY, f32::min);
    let max_y = link_boxes
        .iter()
        .map(|b| b.y)
        .fold(f32::NEG_INFINITY, f32::max);
    assert!(
        max_y > min_y,
        "row links should wrap onto multiple lines on a 390px viewport, got boxes: {link_boxes:?}"
    );

    let snap_eps = (1.0 / vp.scale_factor) + 0.01;
    for (i, a) in link_boxes.iter().enumerate() {
        assert!(
            a.x + a.width <= 390.0 + snap_eps,
            "link {i} overflowed 390px viewport: {a:?}"
        );
        for (j, b) in link_boxes.iter().enumerate().skip(i + 1) {
            let overlaps_x = a.x < b.x + b.width - snap_eps && a.x + a.width > b.x + snap_eps;
            let overlaps_y = a.y < b.y + b.height - snap_eps && a.y + a.height > b.y + snap_eps;
            assert!(
                !(overlaps_x && overlaps_y),
                "links {i} ({a:?}) and {j} ({b:?}) must not overlap"
            );
        }
    }
}

#[test]
fn long_link_and_button_labels_compute_multiline_heights_on_narrow_viewport() {
    let html = r#"<html><body>
        <a href="/long">This is a very long hyperlink label that definitely exceeds three hundred ninety pixels on a mobile viewport</a>
        <button>This is a very long button call to action label that must wrap onto multiple lines cleanly</button>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.0));

    let find_tag = |tag: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
            .expect("tag should exist")
            .id
    };

    let link = bounds[&find_tag("a")];
    let button = bounds[&find_tag("button")];
    assert!(
        link.height > 24.0,
        "wrapped link height should exceed single-line 24px, got {}",
        link.height
    );
    assert!(
        button.height > 36.0,
        "wrapped button height should exceed single-line 36px, got {}",
        button.height
    );
}

#[test]
fn mobile_wrapped_heading_link_computes_multiline_height() {
    let html = r#"<html><body>
        <article style="padding: 16px;">
            <h2><a href="https://example.org/repo">Rust-browser: Pure-Rust AI-Native Browser</a></h2>
        </article>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);

    let find_tag = |tag: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == tag))
            .expect("tag should exist")
            .id
    };
    let h2_id = find_tag("h2");
    let a_id = find_tag("a");

    // <a> nested inside <h2> inherits heading font_size (22px UA default).
    assert_eq!(doc.computed_style(a_id).font_size, Some(22.0));

    let bounds_1x = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.0));
    let bounds_13x = compute_layout_with_scale(&doc, LayoutViewport::new(390, 700, 3.0, 1.3));

    let a_1x = bounds_1x[&a_id];
    let h2_1x = bounds_1x[&h2_id];
    let a_13x = bounds_13x[&a_id];

    assert!(
        a_1x.height >= 56.0,
        "wrapped <h2><a> heading link on 390px mobile viewport must have multi-line height (>= 56px), got {}",
        a_1x.height
    );
    assert!(
        h2_1x.height >= a_1x.height - 0.01,
        "<h2> height ({}) must enclose wrapped <a> ({})",
        h2_1x.height,
        a_1x.height
    );
    assert!(
        a_13x.height > a_1x.height,
        "1.3x font scale heading link height ({}) must exceed 1.0x height ({})",
        a_13x.height,
        a_1x.height
    );
}

#[test]
fn mixed_inline_paragraph_flows_as_single_block_without_vertical_stacking() {
    let mixed_html = r#"<html><body>
        <p>A <span>memory-safe</span>, <strong>cross-platform</strong> browser engineered in <em>Rust 2024</em> with desktop and Android shells.</p>
    </body></html>"#;
    let plain_html = r#"<html><body>
        <p>A memory-safe, cross-platform browser engineered in Rust 2024 with desktop and Android shells.</p>
    </body></html>"#;

    let doc_mixed = DomDocument::parse_html(mixed_html);
    let doc_plain = DomDocument::parse_html(plain_html);

    let find_p = |doc: &DomDocument| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "p"))
            .expect("p should exist")
            .id
    };

    for vp in [
        LayoutViewport::from_dimensions(1280, 800),
        LayoutViewport::new(390, 700, 3.0, 1.3),
    ] {
        let b_mixed = compute_layout_with_scale(&doc_mixed, vp);
        let b_plain = compute_layout_with_scale(&doc_plain, vp);
        let p_mixed = b_mixed[&find_p(&doc_mixed)];
        let p_plain = b_plain[&find_p(&doc_plain)];
        assert!(
            (p_mixed.height - p_plain.height).abs() < 0.01,
            "mixed inline <p> height ({}) should match plain <p> height ({}) at {vp:?}",
            p_mixed.height,
            p_plain.height
        );
    }
}

#[test]
fn img_non_finite_and_oversized_dimensions_stay_finite_and_bounded() {
    let html = r#"<html><body>
        <img id="bad-inf" width="NaN" height="inf" alt="Non-finite image" />
        <img id="bad-neg" width="-40" height="-10" alt="Negative image" />
        <img id="huge" width="9999999999" height="9999999999" alt="Oversized image" />
        <button>After Images</button>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let vp = LayoutViewport::new(390, 700, 3.0, 1.0);
    let bounds = compute_layout_with_scale(&doc, vp);

    for (dom_id, bbox) in &bounds {
        assert!(
            bbox.x.is_finite()
                && bbox.y.is_finite()
                && bbox.width.is_finite()
                && bbox.height.is_finite(),
            "node {dom_id} produced non-finite bounds: {bbox:?}"
        );
        assert!(
            bbox.width >= 0.0 && bbox.height >= 0.0,
            "node {dom_id} produced negative dimensions: {bbox:?}"
        );
    }

    let find_by_id = |attr_id: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(attr_id)))
            .expect("element with id should exist")
            .id
    };
    let bad_inf = bounds[&find_by_id("bad-inf")];
    assert!(
        (bad_inf.width - 160.0).abs() < 1.0 && (bad_inf.height - 120.0).abs() < 1.0,
        "width=\"NaN\" height=\"inf\" should fall back to default 160x120, got {bad_inf:?}"
    );

    let bad_neg = bounds[&find_by_id("bad-neg")];
    assert!(
        (bad_neg.width - 160.0).abs() < 1.0 && (bad_neg.height - 120.0).abs() < 1.0,
        "negative img dimensions should fall back to default 160x120, got {bad_neg:?}"
    );

    let huge = bounds[&find_by_id("huge")];
    assert!(
        huge.width <= 390.0 + 1.0 && huge.height <= MAX_LAYOUT_DIMENSION_PX + 1.0,
        "oversized img dimensions should be clamped, got {huge:?}"
    );

    let button = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.tag_name == "button"))
        .expect("button should exist");
    let btn_bbox = bounds[&button.id];
    assert!(
        btn_bbox.y.is_finite() && btn_bbox.y > 0.0 && btn_bbox.height >= 24.0,
        "subsequent button must remain finite after adversarial img elements: {btn_bbox:?}"
    );
}

#[test]
fn snap_to_pixel_grid_and_cursor_y_guard_large_finite_coordinates_at_3x_scale() {
    for value in [f32::MAX, f32::MAX * 0.5, -f32::MAX, 2.0e38_f32] {
        let snapped = snap_to_pixel_grid(value, 3.0);
        assert!(
            snapped.is_finite(),
            "snap_to_pixel_grid({value}, 3.0) overflowed to {snapped}"
        );
    }
    assert_eq!(snap_to_pixel_grid(f32::NAN, 3.0), 0.0);
    assert_eq!(snap_to_pixel_grid(f32::INFINITY, 3.0), 0.0);
    assert_eq!(snap_to_pixel_grid(f32::NEG_INFINITY, 3.0), 0.0);

    let huge_bbox = snap_bounding_box(
        BoundingBox {
            x: 2.0e38_f32,
            y: f32::MAX,
            width: 2.0e38_f32,
            height: f32::MAX,
        },
        3.0,
    );
    assert!(
        huge_bbox.x.is_finite()
            && huge_bbox.y.is_finite()
            && huge_bbox.width.is_finite()
            && huge_bbox.height.is_finite(),
        "snap_bounding_box overflowed on large finite coordinates at 3.0x: {huge_bbox:?}"
    );

    let next_cursor = advance_cursor_y(f32::MAX, 120.0);
    assert!(
        next_cursor.is_finite(),
        "advance_cursor_y overflowed to {next_cursor}"
    );
    assert_eq!(advance_cursor_y(100.0, f32::INFINITY), 100.0);
    assert_eq!(advance_cursor_y(100.0, f32::NAN), 100.0);
}

#[test]
fn edge_based_snap_bounding_box_prevents_1px_sibling_overlaps_across_scales() {
    for scale in [1.0_f32, 1.5, 2.0, 3.0] {
        let mut y = 10.3_f32;
        let mut snapped_boxes = Vec::new();
        for i in 0..24 {
            let h = 19.4 + (i % 5) as f32 * 0.13;
            let bbox = snap_bounding_box(
                BoundingBox {
                    x: 12.4,
                    y,
                    width: 300.6,
                    height: h,
                },
                scale,
            );
            snapped_boxes.push(bbox);
            y += h;
        }

        for pair in snapped_boxes.windows(2) {
            let prev = pair[0];
            let next = pair[1];
            assert!(
                prev.y + prev.height <= next.y,
                "edge-snapped siblings overlapped at scale {scale}: prev={prev:?} (bottom={}) > next={next:?}",
                prev.y + prev.height
            );
        }
    }
}

#[test]
fn responsive_css_grid_and_absolute_badges_layout_across_desktop_and_phone() {
    let html = r#"<!doctype html>
<html>
<head>
<style>
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; padding: 12px; }
  .tile { position: relative; padding: 12px; }
  .badge { position: absolute; top: 4px; right: 4px; }
</style>
</head>
<body>
  <section class="grid">
    <article id="t1" class="tile"><span id="b1" class="badge">LIVE</span><h3 id="h1">Tile One</h3></article>
    <article id="t2" class="tile"><span id="b2" class="badge">HD</span><h3 id="h2">Tile Two</h3></article>
    <article id="t3" class="tile"><span id="b3" class="badge">4K</span><h3 id="h3">Tile Three</h3></article>
  </section>
</body>
</html>"#;
    let doc = crate::dom::DomDocument::parse_html(html);

    let find_id = |id: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
            .expect("element id must exist")
            .id
    };

    // Desktop: 3 columns side-by-side horizontally when the `layout` feature is enabled,
    // or clean non-overlapping vertical stacking in the minimal fallback layout.
    let desktop_bounds = compute_layout(&doc, 1280, 800);
    let t1 = desktop_bounds[&find_id("t1")];
    let t2 = desktop_bounds[&find_id("t2")];
    let t3 = desktop_bounds[&find_id("t3")];
    #[cfg(feature = "layout")]
    {
        assert!(
            (t1.y - t2.y).abs() <= 1.0 && (t2.y - t3.y).abs() <= 1.0,
            "Desktop 3-column grid should place tiles on the same row: t1={t1:?}, t2={t2:?}, t3={t3:?}"
        );
        assert!(
            t1.x + t1.width <= t2.x && t2.x + t2.width <= t3.x,
            "Desktop 3-column grid tiles must not horizontally overlap: t1={t1:?}, t2={t2:?}, t3={t3:?}"
        );
    }
    #[cfg(not(feature = "layout"))]
    {
        assert!(
            t1.y + t1.height <= t2.y && t2.y + t2.height <= t3.y,
            "Fallback layout tiles must stack cleanly without overlap: t1={t1:?}, t2={t2:?}, t3={t3:?}"
        );
    }

    let b1 = desktop_bounds[&find_id("b1")];
    let h1 = desktop_bounds[&find_id("h1")];
    assert!(
        b1.y + b1.height <= h1.y || b1.x + b1.width <= h1.x || h1.x + h1.width <= b1.x,
        "Absolute badge must not overlap tile heading on Desktop: badge={b1:?}, heading={h1:?}"
    );

    // Phone: collapses cleanly to 1 column without vertical overlaps.
    let phone_bounds = compute_layout_with_scale(&doc, LayoutViewport::new(390, 844, 3.0, 1.0));
    let pt1 = phone_bounds[&find_id("t1")];
    let pt2 = phone_bounds[&find_id("t2")];
    let pt3 = phone_bounds[&find_id("t3")];
    assert!(
        pt1.y + pt1.height <= pt2.y && pt2.y + pt2.height <= pt3.y,
        "Phone collapsed grid tiles must stack cleanly without overlap: pt1={pt1:?}, pt2={pt2:?}, pt3={pt3:?}"
    );
}

#[test]
fn intrinsic_size_and_cached_positioned_badges_preserve_control_and_fixed_geometry() {
    let html = r#"<!doctype html>
<html>
<head>
<style>
  .card { position: relative; padding: 8px; }
  .badge-abs { position: absolute; top: 4px; right: 4px; }
  .badge-fixed { position: fixed; top: 6px; left: 6px; }
  .btn { padding: 6px 12px; }
</style>
</head>
<body>
  <div id="card" class="card">
    <span id="abs" class="badge-abs">NEW</span>
    <span id="fixed" class="badge-fixed">PINNED</span>
    <h2 id="heading">Control Parity</h2>
    <button id="btn" class="btn">Submit Order</button>
    <a id="link" href="https://example.com">Read Documentation</a>
    <pre id="code">fn main() {
    println!("hi");
}</pre>
  </div>
</body>
</html>"#;
    let doc = crate::dom::DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 800);

    let find_box = |id: &str| {
        let node_id = doc
            .nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
            .expect("element id must exist")
            .id;
        bounds[&node_id]
    };

    let abs = find_box("abs");
    let fixed = find_box("fixed");
    let heading = find_box("heading");
    let btn = find_box("btn");
    let link = find_box("link");
    let code = find_box("code");

    assert!(abs.width > 0.0 && abs.height > 0.0);
    assert!(fixed.width > 0.0 && fixed.height > 0.0);
    assert!(
        abs.y + abs.height <= heading.y && fixed.y + fixed.height <= heading.y,
        "Top-positioned badges must clear in-flow heading: abs={abs:?}, fixed={fixed:?}, heading={heading:?}"
    );
    assert!(btn.height >= WCAG_MIN_CONTROL_HEIGHT_PX && btn.width > 40.0);
    assert!(link.height >= WCAG_MIN_CONTROL_HEIGHT_PX && link.width > 40.0);
    assert!(
        code.height >= 40.0,
        "multi-line <pre> must size vertically: {code:?}"
    );
}

#[test]
fn styled_wide_sibling_and_badge_document_cascade_and_layout_regression() {
    let mut cards = String::new();
    for i in 0..90 {
        cards.push_str(&format!(
            r#"<!-- card {i} --><article class="tile"><span class="badge">B{i}</span><h3>Card {i}</h3><button>Action {i}</button><a href="https://example.com/{i}">Details {i}</a></article>"#
        ));
    }
    let html = format!(
        r##"<!doctype html>
<html><head><style>
  .grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; padding: 12px; color: #222222; font-family: sans-serif; }}
  .tile {{ position: relative; padding: 10px; background-color: #f8f8f8; }}
  .tile + .tile {{ border-width: 1px; }}
  .tile ~ .tile {{ color: #111111 !IMPORTANT; }}
  .badge {{ position: absolute; top: 4px; right: 4px; }}
</style></head>
<body><section class="grid">{cards}</section></body></html>"##
    );

    let start = std::time::Instant::now();
    let doc = crate::dom::DomDocument::parse_html(&html);
    let style_elapsed = start.elapsed();

    let layout_start = std::time::Instant::now();
    let bounds = compute_layout(&doc, 1280, 800);
    let layout_elapsed = layout_start.elapsed();

    assert!(
        bounds.len() >= 90 * 4,
        "expected layout bounds for all cards and controls, got {}",
        bounds.len()
    );
    assert!(
        style_elapsed.as_secs() < 5 && layout_elapsed.as_secs() < 5,
        "style/layout regression: style={style_elapsed:?}, layout={layout_elapsed:?}"
    );
}
