use super::*;
use crate::dom::parse_css_calc_expr;
#[cfg(feature = "layout")]
use crate::dom::{CssGridAutoFlow, CssLength};

#[cfg(feature = "layout")]
fn find_id(doc: &DomDocument, id: &str) -> DomNodeId {
    doc.nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
        .expect("element id must exist")
        .id
}

#[cfg(feature = "layout")]
#[test]
fn native_grid_asymmetric_tracks_200px_1fr_2fr() {
    let html = r#"<!doctype html>
<html><head><style>
  .grid {
    display: grid;
    width: 820px;
    grid-template-columns: 200px 1fr 2fr;
    column-gap: 10px;
  }
</style></head>
<body>
  <div class="grid">
    <div id="a" style="height: 40px;">Sidebar</div>
    <div id="b" style="height: 40px;">Main</div>
    <div id="c" style="height: 40px;">Wide</div>
  </div>
</body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 800);

    let a = bounds[&find_id(&doc, "a")];
    let b = bounds[&find_id(&doc, "b")];
    let c = bounds[&find_id(&doc, "c")];

    // Remaining space after 200px + two 10px gaps = 600px -> 1fr = 200px, 2fr = 400px.
    assert!((a.width - 200.0).abs() <= 1.0, "expected 200px, got {a:?}");
    assert!((b.width - 200.0).abs() <= 1.0, "expected 200px, got {b:?}");
    assert!((c.width - 400.0).abs() <= 1.0, "expected 400px, got {c:?}");
    assert!((a.x - 0.0).abs() <= 1.0);
    assert!((b.x - 210.0).abs() <= 1.0, "expected b.x=210, got {b:?}");
    assert!((c.x - 420.0).abs() <= 1.0, "expected c.x=420, got {c:?}");
    assert!((a.y - b.y).abs() <= 1.0 && (b.y - c.y).abs() <= 1.0);
}

#[cfg(feature = "layout")]
#[test]
fn native_grid_repeat_auto_fit_minmax_wraps_responsively() {
    let html = r#"<!doctype html>
<html><head><style>
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 16px;
  }
  .card { height: 60px; }
</style></head>
<body>
  <section class="grid">
    <div id="c1" class="card">One</div>
    <div id="c2" class="card">Two</div>
    <div id="c3" class="card">Three</div>
    <div id="c4" class="card">Four</div>
  </section>
</body></html>"#;
    let doc = DomDocument::parse_html(html);

    // Desktop (1000px): all 4 cards fit on one row (4 * 180 + 3 * 16 = 768 <= 1000).
    let desktop = compute_layout(&doc, 1000, 800);
    let d1 = desktop[&find_id(&doc, "c1")];
    let d2 = desktop[&find_id(&doc, "c2")];
    let d3 = desktop[&find_id(&doc, "c3")];
    let d4 = desktop[&find_id(&doc, "c4")];
    assert!(
        (d1.y - d4.y).abs() <= 1.0,
        "all 4 auto-fit cards should share one row on desktop: d1={d1:?}, d4={d4:?}"
    );
    assert!(d1.x + d1.width < d2.x && d2.x + d2.width < d3.x && d3.x + d3.width < d4.x);

    // Narrow phone (320px): only 1 column of >=180px fits, so cards wrap vertically without overflow.
    let phone = compute_layout(&doc, 320, 800);
    let p1 = phone[&find_id(&doc, "c1")];
    let p2 = phone[&find_id(&doc, "c2")];
    assert!(
        p1.x + p1.width <= 320.5,
        "auto-fit card must not overflow 320px viewport: {p1:?}"
    );
    assert!(
        p2.y >= p1.y + p1.height + 15.0,
        "second card must wrap to row 2 with 16px row-gap on 320px viewport: p1={p1:?}, p2={p2:?}"
    );
}

#[cfg(feature = "layout")]
#[test]
fn native_grid_template_rows_span_and_area_placement() {
    let html = r#"<!doctype html>
<html><head><style>
  .grid {
    display: grid;
    width: 620px;
    grid-template-columns: 200px 200px 200px;
    grid-template-rows: 80px 120px;
    gap: 10px;
  }
  #hero { grid-column: span 2; }
  #aside { grid-row: 1 / 3; grid-column: 3; }
  #footer { grid-area: 2 / 1 / 3 / 3; }
</style></head>
<body>
  <div class="grid">
    <div id="hero">Hero</div>
    <div id="aside">Aside</div>
    <div id="footer">Footer</div>
  </div>
</body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 800);

    let hero = bounds[&find_id(&doc, "hero")];
    let aside = bounds[&find_id(&doc, "aside")];
    let footer = bounds[&find_id(&doc, "footer")];

    // Hero spans 2 columns (200 + 10 + 200 = 410px) in row 1 (80px tall).
    assert!(
        (hero.width - 410.0).abs() <= 1.0,
        "hero span 2 width should be 410px, got {hero:?}"
    );
    assert!(
        (hero.height - 80.0).abs() <= 1.0,
        "hero row 1 height should be 80px, got {hero:?}"
    );

    // Aside is in column 3 (x = 420) spanning rows 1..3 (80 + 10 + 120 = 210px tall).
    assert!(
        (aside.x - 420.0).abs() <= 1.0,
        "aside x should be 420px, got {aside:?}"
    );
    assert!(
        (aside.width - 200.0).abs() <= 1.0,
        "aside width should be 200px, got {aside:?}"
    );
    assert!(
        (aside.height - 210.0).abs() <= 1.0,
        "aside height spanning 2 rows should be 210px, got {aside:?}"
    );

    // Footer uses grid-area: 2 / 1 / 3 / 3 -> y = 90, x = 0, width = 410, height = 120.
    assert!(
        (footer.y - 90.0).abs() <= 1.0,
        "footer y should be 90px, got {footer:?}"
    );
    assert!(
        (footer.width - 410.0).abs() <= 1.0,
        "footer width should be 410px, got {footer:?}"
    );
    assert!(
        (footer.height - 120.0).abs() <= 1.0,
        "footer height should be 120px, got {footer:?}"
    );
}

#[cfg(feature = "layout")]
#[test]
fn native_grid_auto_flow_column_places_items_column_first() {
    let html = r#"<!doctype html>
<html><head><style>
  .grid {
    display: grid;
    width: 400px;
    grid-template-columns: 200px 200px;
    grid-template-rows: 50px 50px;
    grid-auto-flow: column;
  }
</style></head>
<body>
  <div id="g" class="grid">
    <div id="i1">1</div>
    <div id="i2">2</div>
    <div id="i3">3</div>
  </div>
</body></html>"#;
    let doc = DomDocument::parse_html(html);
    assert_eq!(
        doc.computed_style(find_id(&doc, "g")).grid_auto_flow,
        Some(CssGridAutoFlow::Column)
    );
    let bounds = compute_layout(&doc, 1280, 800);
    let i1 = bounds[&find_id(&doc, "i1")];
    let i2 = bounds[&find_id(&doc, "i2")];
    let i3 = bounds[&find_id(&doc, "i3")];

    // Column flow: i1=(col1,row1), i2=(col1,row2), i3=(col2,row1).
    assert!((i1.x - 0.0).abs() <= 1.0 && (i1.y - 0.0).abs() <= 1.0);
    assert!((i2.x - 0.0).abs() <= 1.0 && (i2.y - 50.0).abs() <= 1.0);
    assert!((i3.x - 200.0).abs() <= 1.0 && (i3.y - 0.0).abs() <= 1.0);
}

#[cfg(feature = "layout")]
#[test]
fn calc_width_padding_and_gap_resolve_accurately_against_parent_basis() {
    let html = r#"<!doctype html>
<html><head><style>
  #outer {
    width: 800px;
    padding: calc(2% + 4px);
  }
  #inner {
    width: calc(100% - 24px);
    height: 50px;
  }
  #gap-grid {
    display: grid;
    width: 500px;
    grid-template-columns: 100px 100px;
    column-gap: calc(4% + 10px);
  }
</style></head>
<body>
  <div id="outer">
    <div id="inner">Calc Width</div>
  </div>
  <div id="gap-grid">
    <div id="g1" style="height: 30px;">A</div>
    <div id="g2" style="height: 30px;">B</div>
  </div>
</body></html>"#;
    let doc = DomDocument::parse_html(html);
    let inner_style = doc.computed_style(find_id(&doc, "inner"));
    assert!(matches!(inner_style.width, Some(CssLength::Calc(_))));

    let bounds = compute_layout(&doc, 1000, 800);
    let outer = bounds[&find_id(&doc, "outer")];
    let inner = bounds[&find_id(&doc, "inner")];
    let g1 = bounds[&find_id(&doc, "g1")];
    let g2 = bounds[&find_id(&doc, "g2")];

    // outer padding = 2% of 1000 + 4 = 24px on each side -> inner content basis = 800 - 48 = 752px.
    // inner width = calc(100% - 24px) = 752 - 24 = 728px, x = 24px.
    assert!((outer.width - 800.0).abs() <= 1.0, "outer={outer:?}");
    assert!(
        (inner.x - 24.0).abs() <= 1.0,
        "calc padding should inset inner.x to 24px, got {inner:?}"
    );
    assert!(
        (inner.width - 728.0).abs() <= 1.0,
        "calc(100% - 24px) width should resolve to 728px, got {inner:?}"
    );

    // gap-grid width = 500px -> column-gap = calc(4% + 10px) = 20 + 10 = 30px -> g2.x = 130px.
    assert!(
        (g2.x - (g1.x + g1.width + 30.0)).abs() <= 1.0,
        "calc column-gap should be 30px: g1={g1:?}, g2={g2:?}"
    );
}

#[test]
fn calc_and_grid_dos_bounds_reject_adversarial_inputs_without_panicking() {
    // 1. Deeply nested calc() exceeding MAX_CALC_NESTING_DEPTH.
    let mut deep_calc = String::from("calc(");
    for _ in 0..40 {
        deep_calc.push_str("calc(");
    }
    deep_calc.push_str("100% - 10px");
    for _ in 0..41 {
        deep_calc.push(')');
    }
    assert!(parse_css_calc_expr(&deep_calc, 16.0, 16.0, None).is_none());

    // 2. Division by literal zero and runtime zero.
    assert!(parse_css_calc_expr("calc(100px / 0)", 16.0, 16.0, None).is_none());
    let runtime_zero =
        parse_css_calc_expr("calc(100px / (5 - 5))", 16.0, 16.0, None).expect("parses");
    assert_eq!(runtime_zero.eval(500.0, true), 0.0);

    // 3. Non-ASCII UTF-8 inside calc() never panics.
    assert!(parse_css_calc_expr("calc(🦀 + 10px)", 16.0, 16.0, None).is_none());

    // 4. Huge repeat() counts and invalid auto-fit tracks never panic or exhaust memory.
    let html = format!(
        r#"<!doctype html>
<html><head><style>
  .huge {{ display: grid; grid-template-columns: repeat(999999, 10px); }}
  .bad-autofit {{ display: grid; grid-template-columns: repeat(auto-fit, 1fr); }}
  .bad-calc {{ width: {deep_calc}; padding: calc(100px / 0); }}
</style></head>
<body>
  <div id="h" class="huge"><div id="hc">A</div></div>
  <div id="b" class="bad-autofit"><div id="bc">B</div></div>
  <div id="c" class="bad-calc">C</div>
</body></html>"#
    );
    let doc = DomDocument::parse_html(&html);
    let bounds = compute_layout(&doc, 1280, 800);
    for bbox in bounds.values() {
        assert!(
            bbox.x.is_finite()
                && bbox.y.is_finite()
                && bbox.width.is_finite()
                && bbox.height.is_finite(),
            "adversarial grid/calc layout produced non-finite bbox: {bbox:?}"
        );
    }
}
