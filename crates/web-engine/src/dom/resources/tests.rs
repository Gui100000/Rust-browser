use std::collections::BTreeMap;

use super::StylesheetResource;
use super::css_media::{balance_stylesheet_braces, wrap_stylesheet_with_media};
use crate::dom::{
    CssDisplay, DomDocument, DomNodeData, DomNodeId, MediaQueryContext, PreferredColorScheme,
    parse_stylesheet_for_media,
};

fn find_by_id(doc: &DomDocument, target_id: &str) -> DomNodeId {
    doc.nodes
        .iter()
        .find_map(|node| match &node.data {
            DomNodeData::Element(el) if el.attr("id") == Some(target_id) => Some(node.id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing element #{target_id}"))
}

#[test]
fn inline_style_media_print_is_skipped_on_screen_and_applied_on_print() {
    let html = r#"<!doctype html>
<html>
<head>
  <style media="print">.banner { display: none; }</style>
</head>
<body>
  <div id="banner" class="banner">Welcome</div>
</body>
</html>"#;

    let mut doc = DomDocument::parse_html(html);
    assert_eq!(doc.resources.stylesheets.len(), 1);
    assert!(matches!(
        &doc.resources.stylesheets[0],
        StylesheetResource::Inline { css, media, .. }
            if css.contains(".banner") && media.as_deref() == Some("print")
    ));

    let banner_id = find_by_id(&doc, "banner");
    // Default parse computes styles for screen desktop viewport: print rules must not apply.
    assert_ne!(doc.computed_style(banner_id).display, CssDisplay::None);

    // Switching to a print context activates the wrapped inline `@media print` rule.
    doc.compute_styles_with_media(&MediaQueryContext::desktop().with_print(true));
    assert_eq!(doc.computed_style(banner_id).display, CssDisplay::None);
}

#[test]
fn inline_style_responsive_media_query_honors_viewport_width() {
    let html = r#"<!doctype html>
<html>
<head>
  <style media="screen and (max-width: 600px)">
    #sidebar { display: none; }
  </style>
</head>
<body>
  <aside id="sidebar">Nav</aside>
</body>
</html>"#;

    let mut doc = DomDocument::parse_html(html);
    let sidebar_id = find_by_id(&doc, "sidebar");

    // Desktop (1280px) should keep the sidebar visible.
    doc.compute_styles_with_media(&MediaQueryContext::desktop());
    assert_ne!(doc.computed_style(sidebar_id).display, CssDisplay::None);

    // Phone (390px <= 600px) should hide the sidebar.
    doc.compute_styles_with_media(&MediaQueryContext::phone());
    assert_eq!(doc.computed_style(sidebar_id).display, CssDisplay::None);
}

#[test]
fn inline_style_media_all_and_blank_attributes_remain_unwrapped() {
    let css = "p { color: #123456; }";
    assert_eq!(wrap_stylesheet_with_media(css, None), css);
    assert_eq!(wrap_stylesheet_with_media(css, Some("")), css);
    assert_eq!(wrap_stylesheet_with_media(css, Some("   \t\n  ")), css);
    assert_eq!(wrap_stylesheet_with_media(css, Some("all")), css);
    assert_eq!(wrap_stylesheet_with_media(css, Some("  ALL  ")), css);

    let html = r#"<!doctype html>
<html>
<head>
  <style media="all">#a { display: none; }</style>
  <style media="   ">#b { display: none; }</style>
  <style media="">#c { display: none; }</style>
</head>
<body>
  <div id="a">A</div>
  <div id="b">B</div>
  <div id="c">C</div>
</body>
</html>"#;

    let doc = DomDocument::parse_html(html);
    assert_eq!(doc.stylesheets.len(), 3);
    for sheet in &doc.stylesheets {
        assert!(
            !sheet.starts_with("@media"),
            "expected unwrapped stylesheet, got: {sheet}"
        );
    }
    assert!(matches!(
        &doc.resources.stylesheets[0],
        StylesheetResource::Inline { media, .. } if media.as_deref() == Some("all")
    ));
    assert!(matches!(
        &doc.resources.stylesheets[1],
        StylesheetResource::Inline { media, .. } if media.is_none()
    ));
    assert!(matches!(
        &doc.resources.stylesheets[2],
        StylesheetResource::Inline { media, .. } if media.is_none()
    ));

    for id_name in ["a", "b", "c"] {
        let id = find_by_id(&doc, id_name);
        assert_eq!(doc.computed_style(id).display, CssDisplay::None);
    }
}

#[test]
fn wrapped_inline_style_evaluates_nested_at_media_rules() {
    let wrapped = wrap_stylesheet_with_media(
        "@media (prefers-color-scheme: dark) { #hero { display: none; } }",
        Some("screen and (max-width: 600px)"),
    );

    let desktop_light = MediaQueryContext::desktop();
    let desktop_dark = MediaQueryContext::desktop().with_color_scheme(PreferredColorScheme::Dark);
    let phone_light = MediaQueryContext::phone();
    let phone_dark = MediaQueryContext::phone().with_color_scheme(PreferredColorScheme::Dark);

    assert!(parse_stylesheet_for_media(&wrapped, &desktop_light).is_empty());
    assert!(parse_stylesheet_for_media(&wrapped, &desktop_dark).is_empty());
    assert!(parse_stylesheet_for_media(&wrapped, &phone_light).is_empty());
    let matched = parse_stylesheet_for_media(&wrapped, &phone_dark);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].selector, "#hero");

    let html = r#"<!doctype html>
<html>
<head>
  <style media="screen and (max-width: 600px)">
    @media (prefers-color-scheme: dark) {
      #hero { display: none; }
    }
  </style>
</head>
<body><div id="hero">Hero</div></body>
</html>"#;
    let mut doc = DomDocument::parse_html(html);
    let hero_id = find_by_id(&doc, "hero");

    doc.compute_styles_with_media(&phone_light);
    assert_ne!(doc.computed_style(hero_id).display, CssDisplay::None);

    doc.compute_styles_with_media(&phone_dark);
    assert_eq!(doc.computed_style(hero_id).display, CssDisplay::None);
}

#[test]
fn malformed_media_attributes_are_sanitized_and_fail_closed() {
    let payload = "#target { display: none; }";
    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);

    let malicious_queries = [
        "print } #target { display: none; } @media all {",
        "print; #target { display: none; }",
        "print, {all}",
        "{all}",
        "{}",
        "print /*",
        "screen and (max-width: 600px",
        "screen) and (max-width: 600px)",
        "\x00\x07\x1b",
    ];

    for raw in malicious_queries {
        let wrapped = wrap_stylesheet_with_media(payload, Some(raw));
        assert!(
            wrapped.starts_with("@media not all {"),
            "expected fail-closed @media wrapper for {raw:?}, got: {wrapped}"
        );
        assert!(
            parse_stylesheet_for_media(&wrapped, &screen).is_empty(),
            "malformed media {raw:?} must not match screen"
        );
        assert!(
            parse_stylesheet_for_media(&wrapped, &print).is_empty(),
            "malformed media {raw:?} must not match print"
        );
    }

    // Control characters in otherwise valid media queries are stripped cleanly.
    let with_ctrl =
        wrap_stylesheet_with_media(payload, Some("screen\x00 and\n(max-width: 600px)\x07"));
    assert!(with_ctrl.starts_with("@media screen and (max-width: 600px) {"));
    assert!(parse_stylesheet_for_media(&with_ctrl, &screen).is_empty());
    assert_eq!(
        parse_stylesheet_for_media(&with_ctrl, &MediaQueryContext::phone()).len(),
        1
    );
}

#[test]
fn interleaved_inline_style_and_external_link_merge_preserves_order_and_media() {
    let html = r#"<!doctype html>
<html>
<head>
  <style media="all">#box { color: #111111; }</style>
  <link rel="stylesheet" href="/theme.css" media="screen and (min-width: 800px)">
  <style media="print">#box { color: #222222; }</style>
  <style media="screen and (max-width: 600px)">#box { color: #333333; }</style>
</head>
<body><div id="box">Box</div></body>
</html>"#;

    let mut doc = DomDocument::parse_html(html);
    let link_node_id = doc
        .resources
        .stylesheets
        .iter()
        .find_map(|sheet| match sheet {
            StylesheetResource::External { node_id, .. } => Some(*node_id),
            StylesheetResource::Inline { .. } => None,
        })
        .expect("external stylesheet node");

    let mut fetched = BTreeMap::new();
    fetched.insert(link_node_id, "#box { color: #444444; }".to_owned());
    doc.apply_fetched_stylesheets(&fetched);

    let box_id = find_by_id(&doc, "box");

    // Desktop screen (1280px): `all` (#111111) overridden by external `min-width: 800px` (#444444);
    // inline `print` (#222222) and inline `max-width: 600px` (#333333) are skipped.
    doc.compute_styles_with_media(&MediaQueryContext::desktop());
    assert_eq!(
        doc.computed_style(box_id).color,
        Some([0x44, 0x44, 0x44, 0xff])
    );

    // Phone screen (390px): `all` (#111111) overridden by inline `max-width: 600px` (#333333);
    // external `min-width: 800px` and inline `print` are skipped.
    doc.compute_styles_with_media(&MediaQueryContext::phone());
    assert_eq!(
        doc.computed_style(box_id).color,
        Some([0x33, 0x33, 0x33, 0xff])
    );

    // Print (1280px): `all` (#111111) overridden by inline `print` (#222222);
    // screen-only external and inline rules are skipped.
    doc.compute_styles_with_media(&MediaQueryContext::desktop().with_print(true));
    assert_eq!(
        doc.computed_style(box_id).color,
        Some([0x22, 0x22, 0x22, 0xff])
    );
}

#[test]
fn balance_stylesheet_braces_blocks_media_breakout_and_preserves_strings_and_comments() {
    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);

    // Leading unmatched closing brace must be stripped so non-matching media stays closed.
    let print_breakout = wrap_stylesheet_with_media("} #banner { display: none; }", Some("print"));
    assert!(parse_stylesheet_for_media(&print_breakout, &screen).is_empty());
    assert_eq!(parse_stylesheet_for_media(&print_breakout, &print).len(), 1);

    let not_all_breakout =
        wrap_stylesheet_with_media("}}} body { display: none; } }", Some("not all"));
    assert!(parse_stylesheet_for_media(&not_all_breakout, &screen).is_empty());
    assert!(parse_stylesheet_for_media(&not_all_breakout, &print).is_empty());

    // Quoted strings (including escaped quotes) and comments containing `}` remain intact.
    let quoted_and_commented =
        r#"/* } */ #tag::after { content: "} \" }"; } #single::after { content: '} \' }'; }"#;
    let balanced = balance_stylesheet_braces(quoted_and_commented);
    assert_eq!(balanced.as_ref(), quoted_and_commented);

    let wrapped_quoted = wrap_stylesheet_with_media(quoted_and_commented, Some("print"));
    assert!(parse_stylesheet_for_media(&wrapped_quoted, &screen).is_empty());
    assert_eq!(parse_stylesheet_for_media(&wrapped_quoted, &print).len(), 2);

    // Unclosed opening braces are closed so valid wrapped rules are not dropped as truncated.
    let unclosed = "#ok { display: none; } #tail { color: #ff0000;";
    let wrapped_unclosed = wrap_stylesheet_with_media(unclosed, Some("screen"));
    assert!(!parse_stylesheet_for_media(&wrapped_unclosed, &screen).is_empty());

    // Unterminated strings, trailing escapes, unterminated comments, and deep nesting never panic.
    let edge_cases = [
        r#"#a { content: "unterminated }"#,
        r#"#a { content: "trailing escape \"#,
        "#a { color: red; } /* unterminated comment }",
        "#a { color: red; /* unterminated inside rule",
        &format!("{}#deep {{ display: none; }}", "{".repeat(512)),
        &format!("{}#extra {{ display: none; }}", "}".repeat(512)),
    ];
    for case in edge_cases {
        let wrapped = wrap_stylesheet_with_media(case, Some("print"));
        assert!(
            parse_stylesheet_for_media(&wrapped, &screen).is_empty(),
            "edge case must not escape print media: {case:?}"
        );
    }
}
