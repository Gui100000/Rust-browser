use super::*;

#[test]
fn parses_html5_and_cascades_css_computed_styles() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Style Test</title>
        <style>
          .editor { white-space: pre-wrap; font-family: "JetBrains Mono", monospace; }
          #hidden-box { display: none; }
        </style>
      </head>
      <body>
        <div class="editor"><span class="line">    fn main() {}</span></div>
        <div id="hidden-box">Secret</div>
      </body>
    </html>"#;

    let doc = DomDocument::parse_html(html);
    assert_eq!(doc.title().as_deref(), Some("Style Test"));

    let span = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.has_class("line")))
        .expect("line span should exist");
    assert_eq!(span.computed_style.white_space, CssWhiteSpace::PreWrap);
    assert!(span.computed_style.white_space.preserves_indentation());
    assert!(span.computed_style.is_monospace());
    assert_eq!(doc.collect_text(span.id), "    fn main() {}");

    let hidden = doc
        .nodes
        .iter()
        .find(
            |n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("hidden-box")),
        )
        .expect("hidden-box should exist");
    assert!(hidden.computed_style.is_hidden());
}

#[test]
fn strip_css_comments_preserves_multibyte_utf8_and_handles_unclosed_comments() {
    let css = r#"
        /* コメント café 🚀 */
        .café { font-family: "Noto Sans JP", "Fira Code", monospace; /* 日本語 */ }
        .emoji-🚀 { display: none; }
        /* unclosed comment with UTF-8 漢字 🎉
    "#;
    let rules = parse_css_rules(css);
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].selector, ".café");
    assert_eq!(
        rules[0].declarations[0].1,
        "\"Noto Sans JP\", \"Fira Code\", monospace"
    );
    assert_eq!(rules[1].selector, ".emoji-🚀");
    assert_eq!(
        rules[1].declarations[0],
        ("display".to_owned(), "none".to_owned())
    );
}

#[test]
fn compound_selector_matches_colons_and_brackets_inside_attribute_selectors() {
    let html = r#"<html><head><style>
        a[href="https://example.com"] { display: none; }
        div[data-url="http://foo:8080"]:hover { white-space: pre; }
        span[data-expr="a]b:c"] { visibility: hidden; }
    </style></head><body>
        <a id="ext" href="https://example.com">External</a>
        <div id="api" data-url="http://foo:8080">  code</div>
        <span id="expr" data-expr="a]b:c">secret</span>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);

    let ext = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("ext")))
        .expect("ext link should exist");
    assert_eq!(ext.computed_style.display, CssDisplay::None);

    let api = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("api")))
        .expect("api div should exist");
    assert_eq!(api.computed_style.white_space, CssWhiteSpace::Pre);

    let expr = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("expr")))
        .expect("expr span should exist");
    assert!(expr.computed_style.visibility_hidden);
}

#[test]
fn deeply_nested_html_does_not_overflow_stack_during_parse_or_text_collection() {
    let depth = 5000;
    let mut html = String::with_capacity(depth * 11 + 64);
    html.push_str("<html><body>");
    for _ in 0..depth {
        html.push_str("<div>");
    }
    html.push_str("deep leaf");
    for _ in 0..depth {
        html.push_str("</div>");
    }
    html.push_str("</body></html>");

    let doc = DomDocument::parse_html(&html);
    assert!(doc.nodes.len() > depth);
    let _ = doc.collect_text(doc.body_or_root());
}

#[test]
fn indexed_css_selectors_match_buckets_fallbacks_and_combinators() {
    let html = r#"<html><head><style>
        * { margin: 4px; }
        [data-flag] { padding: 6px; }
        p { width: 100px; }
        .card { width: 200px; }
        #hero { width: 300px; }
        main > section .nested { display: flex; flex-direction: column; }
        div, .multi { height: 50px; }
        div { height: 25px; }
    </style></head><body>
        <main>
            <section>
                <p id="plain">Plain paragraph</p>
                <p id="classed" class="card card" data-flag="1">Classed paragraph</p>
                <p id="hero" class="card">Hero paragraph</p>
                <div id="nested" class="nested">Nested flex</div>
                <div id="multi" class="multi">Multi specificity</div>
            </section>
        </main>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    // Universal fallback + tag bucket
    let plain = find_by_id("plain");
    assert_eq!(plain.computed_style.margin_px, 4.0);
    assert_eq!(plain.computed_style.padding_px, 0.0);
    assert_eq!(plain.computed_style.width_px, Some(100.0));

    // Attribute fallback + class bucket overriding tag bucket (including duplicate class token)
    let classed = find_by_id("classed");
    assert_eq!(classed.computed_style.margin_px, 4.0);
    assert_eq!(classed.computed_style.padding_px, 6.0);
    assert_eq!(classed.computed_style.width_px, Some(200.0));

    // ID bucket overriding class & tag buckets
    let hero = find_by_id("hero");
    assert_eq!(hero.computed_style.width_px, Some(300.0));

    // Descendant / child combinator
    let nested = find_by_id("nested");
    assert_eq!(nested.computed_style.display, CssDisplay::Flex);
    assert!(!nested.computed_style.flex_direction_row);

    // Comma-separated selector takes highest matching specificity (.multi = 10 > div = 1)
    let multi = find_by_id("multi");
    assert_eq!(multi.computed_style.height_px, Some(50.0));
}
