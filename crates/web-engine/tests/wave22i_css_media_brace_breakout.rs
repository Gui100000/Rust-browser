use std::collections::BTreeMap;

use web_engine::dom::StylesheetResource;
use web_engine::{
    CssDisplay, DomDocument, DomNodeData, DomNodeId, MediaQueryContext, parse_stylesheet_for_media,
};

fn find_by_id(doc: &DomDocument, target_id: &str) -> DomNodeId {
    doc.nodes
        .iter()
        .find_map(|node| match &node.data {
            DomNodeData::Element(el) if el.attr("id") == Some(target_id) => Some(node.id),
            _ => None,
        })
        .unwrap_or_else(|| panic!("expected element #{target_id} to exist"))
}

#[test]
fn inline_style_media_print_brace_breakout_produces_zero_active_rules_on_screen() {
    let html = r#"<!doctype html>
<html>
<head>
  <style media="print">} #banner { display: none; }</style>
</head>
<body>
  <div id="banner">Visible on screen</div>
</body>
</html>"#;

    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);
    let mut doc = DomDocument::parse_html_with_media(html, &screen);

    assert_eq!(doc.stylesheets.len(), 1);
    assert!(
        parse_stylesheet_for_media(&doc.stylesheets[0], &screen).is_empty(),
        "print stylesheet with leading `}}` must yield zero active rules under screen media"
    );

    let banner_id = find_by_id(&doc, "banner");
    assert_ne!(doc.computed_style(banner_id).display, CssDisplay::None);

    // Under print media, the wrapped rule inside `@media print` still applies cleanly.
    doc.compute_styles_with_media(&print);
    assert_eq!(doc.computed_style(banner_id).display, CssDisplay::None);
}

#[test]
fn inline_style_media_not_all_brace_breakout_produces_zero_active_rules_on_screen() {
    let html = r#"<!doctype html>
<html>
<head>
  <style media="not all">} body { display: none; }</style>
</head>
<body>
  <main id="content">Must stay visible</main>
</body>
</html>"#;

    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);
    let doc = DomDocument::parse_html_with_media(html, &screen);

    assert_eq!(doc.stylesheets.len(), 1);
    assert!(
        parse_stylesheet_for_media(&doc.stylesheets[0], &screen).is_empty(),
        "`not all` stylesheet with leading `}}` must yield zero active rules under screen media"
    );
    assert!(
        parse_stylesheet_for_media(&doc.stylesheets[0], &print).is_empty(),
        "`not all` stylesheet must also yield zero active rules under print media"
    );

    let body_id = doc
        .nodes
        .iter()
        .find_map(|node| match &node.data {
            DomNodeData::Element(el) if el.tag_name == "body" => Some(node.id),
            _ => None,
        })
        .expect("expected <body> element");
    assert_ne!(doc.computed_style(body_id).display, CssDisplay::None);
}

#[test]
fn external_link_media_print_brace_breakout_is_contained_after_merge() {
    let html = r#"<!doctype html>
<html>
<head>
  <link rel="stylesheet" href="/print.css" media="print">
</head>
<body>
  <div id="banner">Visible on screen</div>
</body>
</html>"#;

    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);
    let mut doc = DomDocument::parse_html_with_media(html, &screen);

    let link_node_id = doc
        .resources
        .stylesheets
        .iter()
        .find_map(|sheet| match sheet {
            StylesheetResource::External { node_id, .. } => Some(*node_id),
            StylesheetResource::Inline { .. } => None,
        })
        .expect("expected external stylesheet node");

    let mut fetched = BTreeMap::new();
    fetched.insert(
        link_node_id,
        "}}}} #banner { display: none; } } #banner { color: #ff0000; }".to_owned(),
    );
    doc.apply_fetched_stylesheets(&fetched);
    doc.compute_styles_with_media(&screen);

    assert_eq!(doc.stylesheets.len(), 1);
    assert!(parse_stylesheet_for_media(&doc.stylesheets[0], &screen).is_empty());

    let banner_id = find_by_id(&doc, "banner");
    assert_ne!(doc.computed_style(banner_id).display, CssDisplay::None);

    doc.compute_styles_with_media(&print);
    assert_eq!(doc.computed_style(banner_id).display, CssDisplay::None);
}

#[test]
fn quoted_braces_escaped_quotes_comments_unterminated_tokens_and_deep_nesting_are_handled_safely() {
    let screen = MediaQueryContext::desktop();
    let print = MediaQueryContext::desktop().with_print(true);

    // 1. Quoted `content: "}"`, escaped quotes `\"`, and `/* } */` comments stay intact.
    let html_valid = r#"<!doctype html>
<html>
<head>
  <style media="screen">
    /* } closing brace in comment */
    #card::after { content: "} \" }"; }
    #card { display: none; }
  </style>
  <style media="print">
    /* } */
    #safe::after { content: "} \" }"; }
    } #safe { display: none; }
  </style>
</head>
<body>
  <div id="card">Card</div>
  <div id="safe">Safe</div>
</body>
</html>"#;

    let doc = DomDocument::parse_html_with_media(html_valid, &screen);
    assert_eq!(
        doc.computed_style(find_by_id(&doc, "card")).display,
        CssDisplay::None
    );
    assert_ne!(
        doc.computed_style(find_by_id(&doc, "safe")).display,
        CssDisplay::None
    );
    assert!(doc.stylesheets[0].contains(r#"content: "} \" }""#));
    assert!(doc.stylesheets[0].contains("/* } closing brace in comment */"));
    assert!(parse_stylesheet_for_media(&doc.stylesheets[1], &screen).is_empty());
    assert!(!parse_stylesheet_for_media(&doc.stylesheets[1], &print).is_empty());

    // 2. Unterminated strings, trailing backslash escapes, unterminated comments, and deeply nested braces.
    let deep_open = format!("{} #victim {{ display: none; }}", "{".repeat(1024));
    let deep_close = format!("{} #victim {{ display: none; }}", "}".repeat(1024));
    let payloads = [
        r#"#victim { content: "unterminated }"#,
        "#victim { content: 'unterminated }",
        r#"#victim { content: "dangling escape \"#,
        "#victim { color: #111111; } /* unterminated comment }",
        "#victim { color: #111111; /* unterminated inside block",
        deep_open.as_str(),
        deep_close.as_str(),
    ];

    for payload in payloads {
        let html = format!(
            r#"<!doctype html><html><head><style media="print">{payload}</style></head><body><div id="victim">OK</div></body></html>"#
        );
        let doc = DomDocument::parse_html_with_media(&html, &screen);
        assert_eq!(doc.stylesheets.len(), 1);
        assert!(
            parse_stylesheet_for_media(&doc.stylesheets[0], &screen).is_empty(),
            "adversarial payload escaped print media guard: {payload:?}"
        );
        assert_ne!(
            doc.computed_style(find_by_id(&doc, "victim")).display,
            CssDisplay::None,
            "victim element must not be hidden on screen for payload: {payload:?}"
        );
    }

    // 3. Unclosed brace inside a matching media query does not cause valid rules to be dropped.
    let html_unclosed = r#"<!doctype html>
<html>
<head>
  <style media="screen">
    #visible-rule { display: none; }
    #tail { color: #222222;
  </style>
</head>
<body>
  <div id="visible-rule">Hidden on screen</div>
  <div id="tail">Tail</div>
</body>
</html>"#;
    let doc_unclosed = DomDocument::parse_html_with_media(html_unclosed, &screen);
    assert_eq!(
        doc_unclosed
            .computed_style(find_by_id(&doc_unclosed, "visible-rule"))
            .display,
        CssDisplay::None
    );
}
