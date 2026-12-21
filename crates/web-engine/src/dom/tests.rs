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
        div[data-url="http://foo:8080"]:not(.disabled) { font-weight: 700; }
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
    // Dynamic `:hover` fails closed in static cascade, while `:not(.disabled)` matches.
    assert_eq!(api.computed_style.white_space, CssWhiteSpace::Normal);
    assert_eq!(api.computed_style.font_weight, 700);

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

#[test]
fn css_parser_handles_quoted_braces_data_urls_comments_in_strings_and_escapes() {
    let css = r#"
        .banner {
            content: "{ not a block; still: value }";
            background-image: url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'>{}</svg>");
            font-family: "/* not a comment */", "JetBrains \"Mono\"", monospace;
            width: 320px;
        }
        .icon {
            background: url(data:image/png;base64,iVBORw0KGgo=);
            display: inline-block;
        }
    "#;

    let rules = parse_css_rules(css);
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].selector, ".banner");
    assert_eq!(rules[0].declarations.len(), 4);
    assert_eq!(
        rules[0].declarations[0],
        (
            "content".to_owned(),
            "\"{ not a block; still: value }\"".to_owned()
        )
    );
    assert!(
        rules[0].declarations[1]
            .1
            .contains("data:image/svg+xml;utf8,")
    );
    assert!(rules[0].declarations[2].1.contains("/* not a comment */"));
    assert_eq!(
        rules[0].declarations[3],
        ("width".to_owned(), "320px".to_owned())
    );

    assert_eq!(rules[1].selector, ".icon");
    assert_eq!(rules[1].declarations.len(), 2);
    assert!(
        rules[1].declarations[0]
            .1
            .contains("data:image/png;base64,iVBORw0KGgo=")
    );
    assert_eq!(
        rules[1].declarations[1],
        ("display".to_owned(), "inline-block".to_owned())
    );

    // `strip_css_comments` preserves comment-like sequences inside quoted strings.
    let stripped = css::strip_css_comments(
        r#"/* header */ .a { content: "/* keep me */"; /* drop me */ width: 10px; }"#,
    );
    assert!(stripped.contains("/* keep me */"));
    assert!(!stripped.contains("header"));
    assert!(!stripped.contains("drop me"));
}

#[test]
fn important_declarations_override_higher_specificity_and_normal_inline_styles() {
    let html = r#"<html><head><style>
        p { width: 111px !important; display: flex !important; }
        #target { width: 222px; display: block; padding: 12px !important; }
        .cls { padding: 4px !important; }
    </style></head><body>
        <p id="target" class="cls" style="width: 333px; display: inline; height: 50px !important;">Hello</p>
        <p id="inline-imp" style="width: 444px !important;">World</p>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    // `p { width: 111px !important }` beats both `#target { width: 222px }` and normal inline `width: 333px`.
    let target = find_by_id("target");
    assert_eq!(target.computed_style.width_px, Some(111.0));
    assert_eq!(target.computed_style.display, CssDisplay::Flex);
    // Between two `!important` stylesheet rules, higher specificity (`#target` > `.cls`) wins.
    assert_eq!(target.computed_style.padding_px, 12.0);
    assert_eq!(target.computed_style.height_px, Some(50.0));

    // Inline `!important` beats stylesheet `!important`.
    let inline_imp = find_by_id("inline-imp");
    assert_eq!(inline_imp.computed_style.width_px, Some(444.0));
}

#[test]
fn sibling_and_child_combinators_match_accurately() {
    let html = r#"<html><head><style>
        h1 + p { width: 150px; }
        h1 ~ span { padding: 10px; }
        section > .direct { margin: 8px; }
        .item + .item { display: flex; }
    </style></head><body>
        <section>
            <h1>Heading</h1>
            <!-- text/comment nodes between siblings must be ignored -->
            <p id="adj-p">Adjacent</p>
            <p id="second-p">Second</p>
            <span id="gen-span">General sibling</span>
            <div id="direct-box" class="direct">
                <div id="nested-box" class="direct">Not direct child of section</div>
            </div>
            <div id="first-item" class="item">1</div>
            <div id="second-item" class="item">2</div>
        </section>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    // Adjacent sibling (`+`) matches only the immediately following element sibling.
    assert_eq!(find_by_id("adj-p").computed_style.width_px, Some(150.0));
    assert_eq!(find_by_id("second-p").computed_style.width_px, None);

    // General sibling (`~`) matches any following element sibling sharing the same parent.
    assert_eq!(find_by_id("gen-span").computed_style.padding_px, 10.0);

    // Child combinator (`>`) matches only direct children, not deeper descendants.
    assert_eq!(find_by_id("direct-box").computed_style.margin_px, 8.0);
    assert_eq!(find_by_id("nested-box").computed_style.margin_px, 0.0);

    // `.item + .item` matches the second `.item` but not the first.
    assert_eq!(
        find_by_id("first-item").computed_style.display,
        CssDisplay::Block
    );
    assert_eq!(
        find_by_id("second-item").computed_style.display,
        CssDisplay::Flex
    );
}

#[test]
fn css_color_length_weight_and_opacity_parsers_handle_valid_and_malformed_inputs() {
    // Hex colors: #rgb, #rgba, #rrggbb, #rrggbbaa
    assert_eq!(parse_css_color("#f0a"), Some([255, 0, 170, 255]));
    assert_eq!(parse_css_color("#0f8c"), Some([0, 255, 136, 204]));
    assert_eq!(parse_css_color("#1e293b"), Some([30, 41, 59, 255]));
    assert_eq!(parse_css_color("#1e293b80"), Some([30, 41, 59, 128]));

    // rgb() / rgba() comma and CSS Color 4 space/slash syntaxes
    assert_eq!(
        parse_css_color("rgb(255, 128, 0)"),
        Some([255, 128, 0, 255])
    );
    assert_eq!(
        parse_css_color("rgba(10, 20, 30, 0.5)"),
        Some([10, 20, 30, 128])
    );
    assert_eq!(
        parse_css_color("rgb(100%, 0%, 50%)"),
        Some([255, 0, 128, 255])
    );
    assert_eq!(
        parse_css_color("rgb(64 128 192 / 50%)"),
        Some([64, 128, 192, 128])
    );

    // Common named colors (case-insensitive)
    assert_eq!(parse_css_color("black"), Some([0, 0, 0, 255]));
    assert_eq!(parse_css_color("WHITE"), Some([255, 255, 255, 255]));
    assert_eq!(parse_css_color("red"), Some([255, 0, 0, 255]));
    assert_eq!(parse_css_color("green"), Some([0, 128, 0, 255]));
    assert_eq!(parse_css_color("blue"), Some([0, 0, 255, 255]));
    assert_eq!(parse_css_color("gray"), Some([128, 128, 128, 255]));
    assert_eq!(parse_css_color("grey"), Some([128, 128, 128, 255]));
    assert_eq!(parse_css_color("yellow"), Some([255, 255, 0, 255]));
    assert_eq!(parse_css_color("orange"), Some([255, 165, 0, 255]));
    assert_eq!(parse_css_color("purple"), Some([128, 0, 128, 255]));
    assert_eq!(parse_css_color("navy"), Some([0, 0, 128, 255]));
    assert_eq!(parse_css_color("teal"), Some([0, 128, 128, 255]));
    assert_eq!(parse_css_color("transparent"), Some([0, 0, 0, 0]));

    // Malformed colors must return None without panicking
    for bad in [
        "",
        "#",
        "#12",
        "#12345",
        "#gggggg",
        "rgb()",
        "rgb(1, 2)",
        "rgb(1, 2, 3, 4, 5)",
        "rgb(NaN, 0, 0)",
        "rgba(255, 0, 0 / 0.5)",
        "rgb(1 2 3 / 0.5 / 0.5)",
        "not-a-color",
    ] {
        assert_eq!(parse_css_color(bad), None, "expected None for {bad:?}");
    }

    // Lengths: 0, px, em, rem + malformed
    assert_eq!(parse_css_length_px("0", 16.0, 16.0), Some(0.0));
    assert_eq!(parse_css_length_px("24px", 16.0, 16.0), Some(24.0));
    assert_eq!(parse_css_length_px("1.5em", 20.0, 16.0), Some(30.0));
    assert_eq!(parse_css_length_px("2rem", 20.0, 18.0), Some(36.0));
    for bad in ["", "-10px", "NaNpx", "infem", "auto", "10%"] {
        assert_eq!(
            parse_css_length_px(bad, 16.0, 16.0),
            None,
            "expected None for length {bad:?}"
        );
    }

    // Font weights
    assert_eq!(parse_font_weight("normal", 700), Some(400));
    assert_eq!(parse_font_weight("BOLD", 400), Some(700));
    assert_eq!(parse_font_weight("600", 400), Some(600));
    assert_eq!(parse_font_weight("bolder", 400), Some(700));
    assert_eq!(parse_font_weight("lighter", 700), Some(400));
    for bad in ["", "50", "950", "NaN", "heavy"] {
        assert_eq!(
            parse_font_weight(bad, 400),
            None,
            "expected None for font-weight {bad:?}"
        );
    }

    // Opacity
    assert_eq!(parse_opacity("0.5"), Some(0.5));
    assert_eq!(parse_opacity("50%"), Some(0.5));
    assert_eq!(parse_opacity("1.8"), Some(1.0));
    assert_eq!(parse_opacity("-0.2"), Some(0.0));
    for bad in ["", "NaN", "inf", "half"] {
        assert_eq!(
            parse_opacity(bad),
            None,
            "expected None for opacity {bad:?}"
        );
    }

    // Text-align
    assert_eq!(CssTextAlign::parse("left"), Some(CssTextAlign::Left));
    assert_eq!(CssTextAlign::parse("CENTER"), Some(CssTextAlign::Center));
    assert_eq!(CssTextAlign::parse("right"), Some(CssTextAlign::Right));
    assert_eq!(CssTextAlign::parse("justify"), None);
}

#[test]
fn visual_css_properties_cascade_and_inherit_cleanly() {
    let html = r#"<html style="font-size: 20px;">
        <head><style>
            .card {
                color: #112233;
                background-color: rgb(240, 244, 248);
                border: 2px solid navy;
                border-radius: 12px;
                font-size: 1.5rem;
                font-weight: 700;
                text-align: center;
                opacity: 0.75;
            }
            .child {
                font-size: 0.5em;
            }
            .malformed {
                color: #zzz;
                opacity: nope;
                font-weight: 9999;
                border-radius: -5px;
            }
        </style></head>
        <body>
            <section id="card" class="card">
                <p id="child" class="child">Inherited text</p>
                <p id="bad" class="malformed">Fallback stays intact</p>
            </section>
        </body>
    </html>"#;

    let doc = DomDocument::parse_html(html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    let card = &find_by_id("card").computed_style;
    assert_eq!(card.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(card.background_color, Some([240, 244, 248, 255]));
    assert_eq!(card.border_color, Some([0, 0, 128, 255]));
    assert_eq!(card.border_width, 2.0);
    assert_eq!(card.border_radius, 12.0);
    assert_eq!(card.font_size, Some(30.0)); // 1.5 * 20px root
    assert_eq!(card.font_weight, 700);
    assert_eq!(card.text_align, CssTextAlign::Center);
    assert!((card.opacity - 0.75).abs() < f32::EPSILON);

    // Inherited properties (`color`, `font_size`, `font_weight`, `text_align`) propagate down,
    // while box-paint properties (`background_color`, `border_*`, `opacity`) do NOT inherit.
    let child = &find_by_id("child").computed_style;
    assert_eq!(child.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(child.font_size, Some(15.0)); // 0.5 * 30px parent
    assert_eq!(child.font_weight, 700);
    assert_eq!(child.text_align, CssTextAlign::Center);
    assert_eq!(child.background_color, None);
    assert_eq!(child.border_color, None);
    assert_eq!(child.border_width, 0.0);
    assert_eq!(child.border_radius, 0.0);
    assert!((child.opacity - 1.0).abs() < f32::EPSILON);

    // Malformed declarations are safely ignored without clobbering inherited values.
    let bad = &find_by_id("bad").computed_style;
    assert_eq!(bad.color, Some([0x11, 0x22, 0x33, 255]));
    assert_eq!(bad.font_weight, 700);
    assert_eq!(bad.border_radius, 0.0);
    assert!((bad.opacity - 1.0).abs() < f32::EPSILON);
}

/// Iteratively dismantles a deeply nested `ComponentValue` tree so dropping it in debug builds
/// cannot overflow the test thread stack.
fn dismantle_component_value(root: muskitty_css_parser::ComponentValue) {
    let mut stack = vec![root];
    while let Some(cv) = stack.pop() {
        match cv {
            muskitty_css_parser::ComponentValue::Function(func) => {
                stack.extend(func.value);
            }
            muskitty_css_parser::ComponentValue::SimpleBlock(block) => {
                stack.extend(block.value);
            }
            muskitty_css_parser::ComponentValue::PreservedToken(_) => {}
        }
    }
}

#[test]
fn serialize_component_values_handles_10000_nested_functions_and_blocks_without_stack_overflow() {
    use muskitty_css_parser::{BlockKind, ComponentValue, Function, SimpleBlock, Token};

    // 10,000-level nested `calc(...)` Function tree.
    let mut func_tree = ComponentValue::PreservedToken(Token::Ident("1px".to_owned()));
    for _ in 0..10_000 {
        func_tree = ComponentValue::Function(Function {
            name: "calc".to_owned(),
            value: vec![func_tree],
        });
    }
    let serialized_func = css::serialize_component_values(std::slice::from_ref(&func_tree));
    assert!(serialized_func.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
    assert!(serialized_func.starts_with("calc("));
    assert!(serialized_func.ends_with(')'));
    assert_eq!(
        serialized_func.matches("calc(").count(),
        MAX_CSS_VALUE_NESTING_DEPTH + 1
    );
    assert_eq!(
        serialized_func.matches(')').count(),
        MAX_CSS_VALUE_NESTING_DEPTH + 1
    );
    dismantle_component_value(func_tree);

    // 10,000-level nested SimpleBlock tree alternating (), [], {}.
    let mut block_tree = ComponentValue::PreservedToken(Token::Ident("leaf".to_owned()));
    for i in 0..10_000 {
        let kind = match i % 3 {
            0 => BlockKind::Paren,
            1 => BlockKind::Square,
            _ => BlockKind::Curly,
        };
        block_tree = ComponentValue::SimpleBlock(SimpleBlock {
            kind,
            value: vec![block_tree],
        });
    }
    let serialized_block = css::serialize_component_values(std::slice::from_ref(&block_tree));
    assert!(serialized_block.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
    assert!(!serialized_block.is_empty());
    assert!(!serialized_block.contains("leaf"));
    dismantle_component_value(block_tree);
}

#[test]
fn serialize_component_values_truncates_multibyte_utf8_at_byte_cap_without_panicking() {
    use muskitty_css_parser::{ComponentValue, Token};

    for prefix_len in 0..4usize {
        let mut payload = "a".repeat(prefix_len);
        payload.push_str(&"🚀".repeat((MAX_CSS_SERIALIZED_VALUE_BYTES / 4) + 64));

        let ident_cv = ComponentValue::PreservedToken(Token::Ident(payload.clone()));
        let serialized_ident = css::serialize_component_values(&[ident_cv]);
        assert!(serialized_ident.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
        assert!(serialized_ident.len() >= MAX_CSS_SERIALIZED_VALUE_BYTES - 4);

        let string_cv = ComponentValue::PreservedToken(Token::String(payload));
        let serialized_string = css::serialize_component_values(&[string_cv]);
        assert!(serialized_string.len() <= MAX_CSS_SERIALIZED_VALUE_BYTES);
        assert!(serialized_string.starts_with('"'));
    }
}

#[test]
fn serialize_component_values_preserves_standard_calc_url_strings_and_important() {
    let decls = parse_css_declarations(
        r#"width: calc(100% - 24px); background-image: url("data:image/svg+xml,<svg></svg>"); content: "hello \"world\""; color: #123456 !important;"#,
    );
    assert_eq!(decls.len(), 4);
    assert_eq!(
        decls[0],
        ("width".to_owned(), "calc(100% - 24px)".to_owned())
    );
    assert_eq!(
        decls[1],
        (
            "background-image".to_owned(),
            "url(\"data:image/svg+xml,<svg></svg>\")".to_owned()
        )
    );
    assert_eq!(
        decls[2],
        ("content".to_owned(), "\"hello \\\"world\\\"\"".to_owned())
    );
    assert_eq!(
        decls[3],
        ("color".to_owned(), "#123456 !important".to_owned())
    );
}

#[test]
fn parse_css_declarations_and_rules_truncate_multibyte_utf8_at_limits_without_panicking() {
    // Inline style exceeding MAX_INLINE_STYLE_BYTES with 4-byte UTF-8 straddling the boundary.
    let prefix = "color: #112233; /* ";
    let mut big_inline = String::with_capacity(MAX_INLINE_STYLE_BYTES + 128);
    big_inline.push_str(prefix);
    while big_inline.len() < MAX_INLINE_STYLE_BYTES + 16 {
        big_inline.push('🚀');
    }
    big_inline.push_str(" */ border-radius: 33px;");

    let decls = parse_css_declarations(&big_inline);
    assert!(decls.iter().any(|(k, v)| k == "color" && v == "#112233"));
    assert!(
        !decls.iter().any(|(k, _)| k == "border-radius"),
        "declarations past MAX_INLINE_STYLE_BYTES must be truncated"
    );

    // Stylesheet exceeding MAX_MEDIA_CSS_BYTES with 3-byte UTF-8 straddling the boundary.
    let rule_prefix = ".before { color: #445566; } /* ";
    let mut big_css = String::with_capacity(MAX_MEDIA_CSS_BYTES + 128);
    big_css.push_str(rule_prefix);
    while big_css.len() < MAX_MEDIA_CSS_BYTES + 16 {
        big_css.push('漢');
    }
    big_css.push_str(" */ .after { color: #778899; }");

    let rules = parse_css_rules(&big_css);
    assert!(rules.iter().any(|r| r.selector == ".before"));
    assert!(
        !rules.iter().any(|r| r.selector == ".after"),
        "rules past MAX_MEDIA_CSS_BYTES must be truncated"
    );
}

#[test]
fn clamp_css_delimiter_nesting_bounds_deep_delimiters_and_preserves_strings_comments_and_utf8() {
    use std::borrow::Cow;

    // Normal CSS below the limit takes the zero-allocation Cow::Borrowed fast path.
    let normal = ".card { width: calc(100% - (12px + 4px)); content: \"((((hello))))\"; }";
    assert!(matches!(
        css::clamp_css_delimiter_nesting(normal),
        Cow::Borrowed(_)
    ));

    // Deep delimiters inside quoted strings and comments must not trigger clamping.
    let deep_in_string = format!(
        ".a {{ content: \"{}\"; /* {} */ color: #112233; }}",
        "(".repeat(300),
        "{".repeat(300)
    );
    assert!(matches!(
        css::clamp_css_delimiter_nesting(&deep_in_string),
        Cow::Borrowed(_)
    ));

    // Deeply nested real delimiters (512 levels) + multi-byte UTF-8 must clamp cleanly while
    // preserving following declarations and rules.
    let deep_nested = format!(
        "width: {}🚀1px{}; color: #336699;",
        "(".repeat(512),
        ")".repeat(512)
    );
    let clamped = css::clamp_css_delimiter_nesting(&deep_nested);
    assert!(matches!(clamped, Cow::Owned(_)));
    let decls = parse_css_declarations(&deep_nested);
    assert!(decls.iter().any(|(k, v)| k == "color" && v == "#336699"));

    // Mismatched interleaved delimiters (`(` x 64 + `}` x 64 repeated) must not bypass the cap.
    let mismatched = format!(
        ".bad {{ width: {}; opacity: 0.5; }}",
        format!("{}{}", "(".repeat(64), "}".repeat(64)).repeat(8)
    );
    let rules = parse_css_rules(&mismatched);
    assert!(rules.len() <= 1);

    // Backslash followed by multi-byte UTF-8 next to deep delimiters must remain UTF-8 safe.
    let escaped_utf8 = format!(
        "content: \\🚀; width: {}1px{}; color: #abcdef;",
        "[".repeat(256),
        "]".repeat(256)
    );
    let decls = parse_css_declarations(&escaped_utf8);
    assert!(decls.iter().any(|(k, v)| k == "color" && v == "#abcdef"));
}

#[test]
fn apply_dom_mutations_handles_all_five_variants_and_preserves_raw_whitespace() {
    use crate::backend::DomMutation;
    use crate::layout::LayoutBoundsMap;
    use crate::semantic::{
        AriaRole, NodeId, NodeIdRegistry, SemanticNode, extract_semantic_graph_with_dom_map,
    };

    let mut doc = DomDocument::parse_html(
        r#"<html><body><main id="root-main"><pre id="code">old</pre><section id="target"></section></main></body></html>"#,
    );
    let (graph, dom_map) =
        extract_semantic_graph_with_dom_map("https://example.org", &doc, &LayoutBoundsMap::new());
    let mut registry = NodeIdRegistry::from_graph_with_dom_map(&graph, &dom_map);

    let main_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("root-main"))
        .expect("main should exist")
        .id;
    let code_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("code"))
        .expect("code should exist")
        .id;
    let target_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("target"))
        .expect("target should exist")
        .id;

    let mut inserted = SemanticNode::new(NodeId(100), AriaRole::Button, "Launch");
    inserted
        .attributes
        .insert("id".to_owned(), "launch-btn".to_owned());

    let applied = apply_dom_mutations(
        &mut doc,
        &mut registry,
        &[
            DomMutation::SetText {
                node_id: code_id,
                text: "    fn main() {\n\tprintln!(\"hi\");\n    }".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: code_id,
                name: "ARIA-LABEL".to_owned(),
                value: Some("Snippet".to_owned()),
            },
            DomMutation::InsertNode {
                parent_id: Some(main_id),
                index: Some(0),
                node: inserted,
            },
            DomMutation::MoveNode {
                node_id: NodeId(100),
                new_parent_id: target_id,
                index: Some(0),
            },
        ],
    );
    assert_eq!(applied, 4);

    let code_dom_id = registry
        .lookup_semantic_node(code_id)
        .expect("code dom binding should exist");
    assert_eq!(
        doc.select_subtree_exact_text(code_dom_id).as_deref(),
        Some("    fn main() {\n\tprintln!(\"hi\");\n    }")
    );
    let Some(DomNodeData::Element(code_el)) = doc.node(code_dom_id).map(|n| &n.data) else {
        panic!("expected element node for code");
    };
    assert_eq!(code_el.attr("aria-label"), Some("Snippet"));

    let inserted_dom_id = registry
        .lookup_semantic_node(NodeId(100))
        .expect("inserted node should be bound");
    let target_dom_id = registry
        .lookup_semantic_node(target_id)
        .expect("target dom binding should exist");
    assert_eq!(
        doc.node(inserted_dom_id).and_then(|n| n.parent),
        Some(target_dom_id)
    );
    assert_eq!(
        doc.node(target_dom_id).and_then(|n| n.children.first()),
        Some(&inserted_dom_id)
    );

    // RemoveNode detaches the subtree and unbinds its NodeId.
    assert!(apply_dom_mutation(
        &mut doc,
        &mut registry,
        &DomMutation::RemoveNode {
            node_id: NodeId(100),
        },
    ));
    assert!(registry.lookup_semantic_node(NodeId(100)).is_none());
    assert!(registry.lookup_dom_node(inserted_dom_id).is_none());
    assert!(
        !doc.node(target_dom_id)
            .expect("target exists")
            .children
            .contains(&inserted_dom_id)
    );
}

#[test]
fn apply_dom_mutation_rejects_move_cycles_and_enforces_max_dom_depth() {
    use crate::backend::DomMutation;
    use crate::layout::LayoutBoundsMap;
    use crate::semantic::{
        AriaRole, NodeId, NodeIdRegistry, SemanticNode, extract_semantic_graph_with_dom_map,
    };

    let mut doc = DomDocument::parse_html(
        r#"<html><body><section id="outer"><section id="inner"><button id="leaf">Leaf</button></section></section></body></html>"#,
    );
    let (graph, dom_map) =
        extract_semantic_graph_with_dom_map("https://example.org", &doc, &LayoutBoundsMap::new());
    let mut registry = NodeIdRegistry::from_graph_with_dom_map(&graph, &dom_map);

    let outer_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("outer"))
        .expect("outer should exist")
        .id;
    let inner_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("inner"))
        .expect("inner should exist")
        .id;
    let leaf_id = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("leaf"))
        .expect("leaf should exist")
        .id;

    // Self-move and ancestor-into-descendant cycles must be rejected.
    assert!(!apply_dom_mutation(
        &mut doc,
        &mut registry,
        &DomMutation::MoveNode {
            node_id: outer_id,
            new_parent_id: outer_id,
            index: None,
        },
    ));
    assert!(!apply_dom_mutation(
        &mut doc,
        &mut registry,
        &DomMutation::MoveNode {
            node_id: outer_id,
            new_parent_id: inner_id,
            index: None,
        },
    ));
    assert!(!apply_dom_mutation(
        &mut doc,
        &mut registry,
        &DomMutation::MoveNode {
            node_id: outer_id,
            new_parent_id: leaf_id,
            index: None,
        },
    ));

    // Inserting past MAX_DOM_DEPTH must fail cleanly without panicking.
    let mut parent = leaf_id;
    let mut rejected_at_depth_limit = false;
    for offset in 0..=(MAX_DOM_DEPTH + 4) {
        let child_id = NodeId(1000 + offset as u64);
        let ok = apply_dom_mutation(
            &mut doc,
            &mut registry,
            &DomMutation::InsertNode {
                parent_id: Some(parent),
                index: None,
                node: SemanticNode::new(child_id, AriaRole::Region, ""),
            },
        );
        if !ok {
            rejected_at_depth_limit = true;
            break;
        }
        parent = child_id;
    }
    assert!(
        rejected_at_depth_limit,
        "InsertNode must reject insertions once MAX_DOM_DEPTH is reached"
    );
}

#[test]
fn exact_copy_emits_block_boundaries_inside_preformatted_ancestors_without_trailing_pre_newline() {
    let html = concat!(
        "<!DOCTYPE html><html><body>",
        "<div id=\"colab\" style=\"white-space: pre-wrap\">",
        "<div>def f():</div>",
        "<div>    <span>return</span> <span>42</span></div>",
        "</div>",
        "<table id=\"tbl\" style=\"white-space: pre\">",
        "<tr><td>  row1</td></tr>",
        "<tr><td>\trow2</td></tr>",
        "</table>",
        "<pre id=\"single-pre\">  fn a() {}\n    fn b() {}</pre>",
        "<code id=\"single-code\">  let x = 1;</code>",
        "</body></html>"
    );
    let doc = DomDocument::parse_html(html);

    let find_id = |attr_id: &str| {
        doc.nodes
            .iter()
            .find_map(|n| match &n.data {
                DomNodeData::Element(el) if el.attr("id") == Some(attr_id) => Some(n.id),
                _ => None,
            })
            .expect("node id should exist")
    };

    let colab_id = find_id("colab");
    let tbl_id = find_id("tbl");
    let pre_id = find_id("single-pre");
    let code_id = find_id("single-code");

    // Block-level descendants (`div`, `tr`) inside `white-space: pre-wrap` / `pre` emit line
    // boundaries while inline `<span>` children stay on the same line.
    assert_eq!(
        doc.select_subtree_exact_text(colab_id).as_deref(),
        Some("def f():\n    return 42\n")
    );
    assert_eq!(
        doc.select_subtree_exact_text(tbl_id).as_deref(),
        Some("  row1\n\trow2\n")
    );

    // Single-node `<pre>` and `<code>` subtree selections do not append a spurious trailing `\n`.
    assert_eq!(
        doc.select_subtree_exact_text(pre_id).as_deref(),
        Some("  fn a() {}\n    fn b() {}")
    );
    assert_eq!(
        doc.select_subtree_exact_text(code_id).as_deref(),
        Some("  let x = 1;")
    );

    // Full-page select-all preserves the same line boundaries across nested preformatted blocks.
    let all = doc.select_all_exact_text();
    assert!(all.contains("def f():\n    return 42\n"));
    assert!(all.contains("  row1\n\trow2\n"));
    assert!(all.contains("  fn a() {}\n    fn b() {}"));
}

#[test]
fn collect_visible_text_treats_br_elements_as_newlines() {
    let doc = DomDocument::parse_html(
        "<html><body><code id=\"c\">def f():<br>    return 1<br></code></body></html>",
    );
    let code_id = doc
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.attr("id") == Some("c") => Some(n.id),
            _ => None,
        })
        .expect("code node should exist");

    assert_eq!(
        doc.collect_visible_text(code_id),
        "def f():\n    return 1\n"
    );
}

#[test]
fn sibling_combinators_handle_interleaved_text_comments_and_chained_rules() {
    let html = r#"<html><head><style>
        a + b { width: 110px; }
        a ~ b { padding: 12px; }
        section > h1 + p ~ span { margin: 14px; }
        div > a + b + c { height: 77px; }
    </style></head><body>
        <section>
            <b id="before-a">Before</b>
            <a id="anchor">Anchor</a>
            loose text node
            <!-- comment between siblings -->
            more text
            <b id="adj-b">Adjacent B</b>
            <!-- another comment -->
            text
            <b id="later-b">Later B</b>
            <h1>Title</h1>
            <!-- comment -->
            <p>Intro</p>
            text between p and span
            <span id="chained-span">Matched by section &gt; h1 + p ~ span</span>
        </section>
        <div>
            <a>1</a><!-- c1 --><b>2</b> text <c id="triple-c">3</c>
        </div>
        <div>
            <a>1</a><p>break</p><b>2</b><c id="broken-c">3</c>
        </div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    // Element before <a> must match neither `a + b` nor `a ~ b`.
    assert_eq!(find_by_id("before-a").computed_style.width_px, None);
    assert_eq!(find_by_id("before-a").computed_style.padding_px, 0.0);

    // Immediately following element sibling (skipping text and comments) matches both `+` and `~`.
    assert_eq!(find_by_id("adj-b").computed_style.width_px, Some(110.0));
    assert_eq!(find_by_id("adj-b").computed_style.padding_px, 12.0);

    // Later element sibling matches `~` but not `+`.
    assert_eq!(find_by_id("later-b").computed_style.width_px, None);
    assert_eq!(find_by_id("later-b").computed_style.padding_px, 12.0);

    // Chained child + adjacent + general sibling combinators.
    assert_eq!(find_by_id("chained-span").computed_style.margin_px, 14.0);
    assert_eq!(find_by_id("triple-c").computed_style.height_px, Some(77.0));
    assert_eq!(find_by_id("broken-c").computed_style.height_px, None);
}

#[test]
fn general_sibling_combinator_handles_two_thousand_siblings_without_quadratic_scan() {
    let mut html = String::with_capacity(24 * 1024);
    html.push_str(
        "<html><head><style>\
         a ~ b { width: 42px; }\
         x ~ b { height: 99px; }\
         </style></head><body><div><a>first</a>",
    );
    for idx in 0..2000 {
        if idx % 100 == 0 {
            html.push_str("<!-- gap --> ");
        }
        html.push_str(&format!("<b id=\"b{idx}\"></b>"));
    }
    html.push_str("</div></body></html>");

    let doc = DomDocument::parse_html(&html);
    let find_by_id = |target: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing element #{target}"))
    };

    // Siblings within MAX_DOM_DEPTH of `<a>` match `a ~ b`, and none match `x ~ b`.
    assert_eq!(find_by_id("b0").computed_style.width_px, Some(42.0));
    assert_eq!(find_by_id("b0").computed_style.height_px, None);
    assert_eq!(find_by_id("b500").computed_style.width_px, Some(42.0));
    assert_eq!(find_by_id("b500").computed_style.height_px, None);
    assert_eq!(find_by_id("b1999").computed_style.height_px, None);
}

#[test]
fn html5_parse_errors_are_capped_on_malformed_payload_while_preserving_dom() {
    // 100,000 bytes of repeated `<>` tokens previously produced 50,001 owned String errors
    // totaling ~2.3 MB.
    let malformed_only = "<>".repeat(50_000);
    let raw_doc = DomDocument::parse_html(&malformed_only);
    assert!(!raw_doc.parse_errors.is_empty());
    assert!(raw_doc.parse_errors.len() <= parser::MAX_PARSE_ERRORS);
    let raw_error_bytes: usize = raw_doc.parse_errors.iter().map(String::len).sum();
    assert!(raw_error_bytes <= parser::MAX_PARSE_ERROR_BYTES);

    // Valid HTML around a malformed flood must still parse cleanly.
    let mixed = format!(
        "<!doctype html><html><head><title>Resilient Page</title></head><body>\
         <div id=\"before\">Before</div>{malformed_only}<p id=\"after\">After flood</p>\
         </body></html>"
    );
    let doc = DomDocument::parse_html(&mixed);
    assert!(!doc.parse_errors.is_empty());
    assert!(doc.parse_errors.len() <= parser::MAX_PARSE_ERRORS);
    let total_error_bytes: usize = doc.parse_errors.iter().map(String::len).sum();
    assert!(total_error_bytes <= parser::MAX_PARSE_ERROR_BYTES);

    assert_eq!(doc.title().as_deref(), Some("Resilient Page"));
    let before = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("before")))
        .expect("before div should be parsed");
    assert_eq!(doc.collect_text(before.id), "Before");
    let after = doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("after")))
        .expect("after paragraph should be parsed");
    assert_eq!(doc.collect_text(after.id), "After flood");
}

#[test]
fn arena_tree_sink_enforces_parse_error_count_and_byte_budget_caps() {
    use std::borrow::Cow;

    use html5ever::interface::TreeSink;

    // Count cap: many short errors stop at MAX_PARSE_ERRORS.
    let count_sink = parser::ArenaTreeSink::new();
    for _ in 0..(parser::MAX_PARSE_ERRORS + 64) {
        count_sink.parse_error(Cow::Borrowed("err"));
    }
    let count_doc = count_sink.finish();
    assert_eq!(count_doc.parse_errors.len(), parser::MAX_PARSE_ERRORS);
    let count_bytes: usize = count_doc.parse_errors.iter().map(String::len).sum();
    assert_eq!(count_bytes, parser::MAX_PARSE_ERRORS * 3);

    // Byte budget cap: large errors stop before exceeding MAX_PARSE_ERROR_BYTES even when
    // fewer than MAX_PARSE_ERRORS have been recorded.
    let byte_sink = parser::ArenaTreeSink::new();
    let chunk_len = 1_000;
    let expected_fit = parser::MAX_PARSE_ERROR_BYTES / chunk_len;
    assert!(expected_fit < parser::MAX_PARSE_ERRORS);
    for _ in 0..(expected_fit + 10) {
        byte_sink.parse_error(Cow::Owned("e".repeat(chunk_len)));
    }
    let byte_doc = byte_sink.finish();
    assert_eq!(byte_doc.parse_errors.len(), expected_fit);
    let byte_total: usize = byte_doc.parse_errors.iter().map(String::len).sum();
    assert_eq!(byte_total, expected_fit * chunk_len);
    assert!(byte_total <= parser::MAX_PARSE_ERROR_BYTES);

    // Oversized single error (> MAX_PARSE_ERROR_BYTES) is dropped without panicking, and
    // subsequent small diagnostics that fit within the budget are still retained.
    let oversize_sink = parser::ArenaTreeSink::new();
    oversize_sink.parse_error(Cow::Owned("x".repeat(parser::MAX_PARSE_ERROR_BYTES + 1)));
    oversize_sink.parse_error(Cow::Borrowed("small error"));
    let oversize_doc = oversize_sink.finish();
    assert_eq!(oversize_doc.parse_errors, vec!["small error".to_owned()]);
}

#[test]
fn css_color_4_functions_and_all_148_named_colors_parse_cleanly() {
    // hsl() / hsla()
    assert_eq!(parse_css_color("hsl(0, 100%, 50%)"), Some([255, 0, 0, 255]));
    assert_eq!(parse_css_color("hsl(120 100% 50%)"), Some([0, 255, 0, 255]));
    assert_eq!(
        parse_css_color("hsla(240, 100%, 50%, 0.5)"),
        Some([0, 0, 255, 128])
    );

    // hwb()
    assert_eq!(parse_css_color("hwb(0 0% 0%)"), Some([255, 0, 0, 255]));
    assert_eq!(
        parse_css_color("hwb(120 0% 0% / 50%)"),
        Some([0, 255, 0, 128])
    );

    // lab(), lch(), oklab(), oklch(), color()
    assert_eq!(parse_css_color("lab(100 0 0)"), Some([255, 255, 255, 255]));
    assert_eq!(parse_css_color("lab(0 0 0)"), Some([0, 0, 0, 255]));
    assert_eq!(parse_css_color("lch(100 0 0)"), Some([255, 255, 255, 255]));
    assert_eq!(parse_css_color("oklab(0 0 0)"), Some([0, 0, 0, 255]));
    assert_eq!(parse_css_color("oklab(1 0 0)"), Some([255, 255, 255, 255]));
    let oklch_sample =
        parse_css_color("oklch(0.62796 0.25768 29.23388 / 0.5)").expect("oklch() must parse");
    assert!(oklch_sample[0] >= 250 && oklch_sample[1] <= 5 && oklch_sample[2] <= 5);
    assert_eq!(oklch_sample[3], 128);
    assert_eq!(
        parse_css_color("color(srgb 1 0.5 0 / 0.5)"),
        Some([255, 128, 0, 128])
    );
    assert!(parse_css_color("color(display-p3 1 0 0)").is_some());

    // All 148 CSS Color 4 named colors + `transparent`
    const ALL_148_NAMED_COLORS: [&str; 148] = [
        "aliceblue",
        "antiquewhite",
        "aqua",
        "aquamarine",
        "azure",
        "beige",
        "bisque",
        "black",
        "blanchedalmond",
        "blue",
        "blueviolet",
        "brown",
        "burlywood",
        "cadetblue",
        "chartreuse",
        "chocolate",
        "coral",
        "cornflowerblue",
        "cornsilk",
        "crimson",
        "cyan",
        "darkblue",
        "darkcyan",
        "darkgoldenrod",
        "darkgray",
        "darkgreen",
        "darkgrey",
        "darkkhaki",
        "darkmagenta",
        "darkolivegreen",
        "darkorange",
        "darkorchid",
        "darkred",
        "darksalmon",
        "darkseagreen",
        "darkslateblue",
        "darkslategray",
        "darkslategrey",
        "darkturquoise",
        "darkviolet",
        "deeppink",
        "deepskyblue",
        "dimgray",
        "dimgrey",
        "dodgerblue",
        "firebrick",
        "floralwhite",
        "forestgreen",
        "fuchsia",
        "gainsboro",
        "ghostwhite",
        "gold",
        "goldenrod",
        "gray",
        "green",
        "greenyellow",
        "grey",
        "honeydew",
        "hotpink",
        "indianred",
        "indigo",
        "ivory",
        "khaki",
        "lavender",
        "lavenderblush",
        "lawngreen",
        "lemonchiffon",
        "lightblue",
        "lightcoral",
        "lightcyan",
        "lightgoldenrodyellow",
        "lightgray",
        "lightgreen",
        "lightgrey",
        "lightpink",
        "lightsalmon",
        "lightseagreen",
        "lightskyblue",
        "lightslategray",
        "lightslategrey",
        "lightsteelblue",
        "lightyellow",
        "lime",
        "limegreen",
        "linen",
        "magenta",
        "maroon",
        "mediumaquamarine",
        "mediumblue",
        "mediumorchid",
        "mediumpurple",
        "mediumseagreen",
        "mediumslateblue",
        "mediumspringgreen",
        "mediumturquoise",
        "mediumvioletred",
        "midnightblue",
        "mintcream",
        "mistyrose",
        "moccasin",
        "navajowhite",
        "navy",
        "oldlace",
        "olive",
        "olivedrab",
        "orange",
        "orangered",
        "orchid",
        "palegoldenrod",
        "palegreen",
        "paleturquoise",
        "palevioletred",
        "papayawhip",
        "peachpuff",
        "peru",
        "pink",
        "plum",
        "powderblue",
        "purple",
        "rebeccapurple",
        "red",
        "rosybrown",
        "royalblue",
        "saddlebrown",
        "salmon",
        "sandybrown",
        "seagreen",
        "seashell",
        "sienna",
        "silver",
        "skyblue",
        "slateblue",
        "slategray",
        "slategrey",
        "snow",
        "springgreen",
        "steelblue",
        "tan",
        "teal",
        "thistle",
        "tomato",
        "turquoise",
        "violet",
        "wheat",
        "white",
        "whitesmoke",
        "yellow",
        "yellowgreen",
    ];
    for name in ALL_148_NAMED_COLORS {
        assert!(
            parse_css_color(name).is_some(),
            "named color {name:?} must parse"
        );
    }
    assert_eq!(parse_css_color("DARKSLATEGREY"), Some([47, 79, 79, 255]));
    assert_eq!(parse_css_color("transparent"), Some([0, 0, 0, 0]));
    assert_eq!(parse_css_color("currentColor"), None);

    // Malformed / NaN inputs fail cleanly without panicking
    for bad in [
        "hsl(NaN, 100%, 50%)",
        "oklch(NaN 0.2 120)",
        "color(unknown-space 1 0 0)",
        "hwb(120 10%)",
        "lab(50)",
    ] {
        assert_eq!(parse_css_color(bad), None, "expected None for {bad:?}");
    }
}

#[test]
fn current_color_resolves_against_computed_and_inherited_foreground_color() {
    let html = r#"<!doctype html>
    <html><head><style>
        #parent { color: rebeccapurple; }
        #inherit-child {
            color: red;
            color: CURRENTCOLOR;
            border: 2px solid currentColor;
            background-color: CurrentColor;
        }
        #order-independent {
            background: currentColor;
            border-color: currentColor;
            color: hsl(120, 100%, 25%);
        }
        #overridden {
            color: #112233;
            background-color: currentColor;
            background-color: #445566;
        }
        #unstyled-current {
            border-color: currentColor;
        }
    </style></head><body>
        <div id="parent">
            <span id="inherit-child">Child</span>
        </div>
        <div id="order-independent">Order independent</div>
        <div id="overridden">Overridden</div>
        <div id="unstyled-current">Unstyled</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let style_by_id = |target: &str| {
        &doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing #{target}"))
            .computed_style
    };

    let rebeccapurple = [102, 51, 153, 255];
    let child = style_by_id("inherit-child");
    assert_eq!(child.color, Some(rebeccapurple));
    assert_eq!(child.border_color, Some(rebeccapurple));
    assert_eq!(child.background_color, Some(rebeccapurple));
    assert_eq!(child.border_width, 2.0);

    // `background` and `border-color` declared before `color` resolve to final computed `color`.
    let order = style_by_id("order-independent");
    assert_eq!(order.color, Some([0, 128, 0, 255]));
    assert_eq!(order.background_color, Some([0, 128, 0, 255]));
    assert_eq!(order.border_color, Some([0, 128, 0, 255]));

    // Later concrete color clears deferred `currentColor`.
    let overridden = style_by_id("overridden");
    assert_eq!(overridden.background_color, Some([0x44, 0x55, 0x66, 255]));

    // Unstyled element falls back to CSS initial black for `currentColor`.
    let unstyled = style_by_id("unstyled-current");
    assert_eq!(unstyled.border_color, Some([0, 0, 0, 255]));
}

#[test]
fn three_tuple_specificity_beats_ten_classes_and_where_has_zero_specificity() {
    let html = r#"<!doctype html>
    <html><head><style>
        #hero { color: #ff0000; }
        .c1.c2.c3.c4.c5.c6.c7.c8.c9.c10.c11 { color: #00ff00; }

        .single-class { width: 200px; }
        html body main section article div div div div div p { width: 100px; }

        :where(#where-target.w1.w2) { color: #111111; }
        div { color: #222222; }

        :is(#is-target, .low) { background-color: #aa0000; }
        .c1.c2.c3.c4.c5.c6.c7.c8.c9.c10 { background-color: #00aa00; }

        div:not(#other-id) { border-color: #0000aa; }
        .c1.c2.c3.c4.c5.c6.c7.c8.c9.c10 { border-color: #aa00aa; }
    </style></head><body>
        <div id="hero" class="c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11">Hero</div>
        <main><section><article><div><div><div><div><div>
            <p id="deep-p" class="single-class">Deep</p>
        </div></div></div></div></div></article></section></main>
        <div id="where-target" class="w1 w2">Where</div>
        <div id="is-target" class="c1 c2 c3 c4 c5 c6 c7 c8 c9 c10">Is</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let style_by_id = |target: &str| {
        &doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing #{target}"))
            .computed_style
    };

    // Single ID `(1, 0, 0)` beats 11 classes `(0, 11, 0)` even when declared earlier.
    assert_eq!(style_by_id("hero").color, Some([0xFF, 0x00, 0x00, 255]));
    // Single class `(0, 1, 0)` beats 11 type selectors `(0, 0, 11)`.
    assert_eq!(style_by_id("deep-p").width_px, Some(200.0));
    // `:where(#where-target.w1.w2)` has `(0, 0, 0)`, so `div` `(0, 0, 1)` wins.
    assert_eq!(
        style_by_id("where-target").color,
        Some([0x22, 0x22, 0x22, 255])
    );
    // `:is(#is-target, .low)` has max specificity `(1, 0, 0)`, beating 10 classes `(0, 10, 0)`.
    assert_eq!(
        style_by_id("is-target").background_color,
        Some([0xAA, 0x00, 0x00, 255])
    );
    // `div:not(#other-id)` has specificity `(1, 0, 1)`, beating 10 classes `(0, 10, 0)`.
    assert_eq!(
        style_by_id("is-target").border_color,
        Some([0x00, 0x00, 0xAA, 255])
    );
}

#[test]
fn structured_pseudo_classes_evaluate_accurately_and_unknown_fail_closed() {
    let html = r#"<!doctype html>
    <html id="doc-root"><head><style>
        :root { font-size: 20px; }
        div:empty { display: none; }
        ul > li:first-child { color: #ff0000; }
        ul > li:last-child { background-color: #00ff00; }
        ul > li:nth-child(2) { border-color: #0000ff; }
        ul > li:nth-child(odd) { font-weight: 700; }
        ul > li:nth-child(2n + 2) { padding: 8px; }
        ul > li:nth-child(-n + 2) { margin: 4px; }
        .solo:only-child { width: 123px; }
        .item:not(.hidden) { opacity: 0.8; }
        :is(.alpha, .beta) { height: 42px; }
        :where(section > .gamma) { border-radius: 6px; }
        /* Unsupported / unknown pseudo-classes must fail closed */
        #fail-closed:hover { display: none; }
        #fail-closed:focus { color: #ff0000; }
        #fail-closed:unknown-pseudo { background-color: #ff0000; }
        #fail-closed::before { width: 999px; }
        #fail-closed:nth-child(not-valid) { height: 999px; }
    </style></head><body>
        <div id="empty-el"><!-- comment only --></div>
        <div id="non-empty-text">hi</div>
        <div id="non-empty-child"><span></span></div>
        <ul>
            <!-- comment before first -->
            <li id="li1">One</li>
            text between
            <li id="li2">Two</li>
            <li id="li3">Three</li>
            <li id="li4">Four</li>
        </ul>
        <div><span id="only" class="solo">Only</span></div>
        <div><span id="not-only" class="solo">First</span><span>Second</span></div>
        <p id="shown" class="item">Shown</p>
        <p id="hidden" class="item hidden">Hidden</p>
        <div id="is-alpha" class="alpha">A</div>
        <div id="is-beta" class="beta">B</div>
        <section><div id="where-gamma" class="gamma">G</div></section>
        <div id="fail-closed">Safe</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let style_by_id = |target: &str| {
        &doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing #{target}"))
            .computed_style
    };

    // `:root`
    assert_eq!(style_by_id("doc-root").font_size, Some(20.0));
    // `:empty`
    assert_eq!(style_by_id("empty-el").display, CssDisplay::None);
    assert_eq!(style_by_id("non-empty-text").display, CssDisplay::Block);
    assert_eq!(style_by_id("non-empty-child").display, CssDisplay::Block);

    // `:first-child`, `:last-child`, `:nth-child(...)`
    let li1 = style_by_id("li1");
    assert_eq!(li1.color, Some([0xFF, 0x00, 0x00, 255]));
    assert_eq!(li1.background_color, None);
    assert_eq!(li1.font_weight, 700);
    assert_eq!(li1.padding_px, 0.0);
    assert_eq!(li1.margin_px, 4.0);

    let li2 = style_by_id("li2");
    assert_eq!(li2.color, None);
    assert_eq!(li2.border_color, Some([0x00, 0x00, 0xFF, 255]));
    assert_eq!(li2.font_weight, 400);
    assert_eq!(li2.padding_px, 8.0);
    assert_eq!(li2.margin_px, 4.0);

    let li3 = style_by_id("li3");
    assert_eq!(li3.font_weight, 700);
    assert_eq!(li3.margin_px, 0.0);

    let li4 = style_by_id("li4");
    assert_eq!(li4.background_color, Some([0x00, 0xFF, 0x00, 255]));
    assert_eq!(li4.padding_px, 8.0);
    assert_eq!(li4.margin_px, 0.0);

    // `:only-child`
    assert_eq!(style_by_id("only").width_px, Some(123.0));
    assert_eq!(style_by_id("not-only").width_px, None);

    // `:not(...)`, `:is(...)`, `:where(...)`
    assert!((style_by_id("shown").opacity - 0.8).abs() < f32::EPSILON);
    assert!((style_by_id("hidden").opacity - 1.0).abs() < f32::EPSILON);
    assert_eq!(style_by_id("is-alpha").height_px, Some(42.0));
    assert_eq!(style_by_id("is-beta").height_px, Some(42.0));
    assert_eq!(style_by_id("where-gamma").border_radius, 6.0);

    // Fail-closed unknown/unsupported pseudo-classes & pseudo-elements
    let fc = style_by_id("fail-closed");
    assert_eq!(fc.display, CssDisplay::Block);
    assert_eq!(fc.color, None);
    assert_eq!(fc.background_color, None);
    assert_eq!(fc.width_px, None);
    assert_eq!(fc.height_px, None);

    // Deeply nested adversarial `:is(...)` fails closed without stack overflow.
    let deep_sel = format!("{}.x{}", ":is(".repeat(40), ")".repeat(40));
    let adversarial = format!(
        "<html><head><style>{deep_sel} {{ display: none; }}</style></head><body><div id=\"adv\" class=\"x\">ok</div></body></html>"
    );
    let adv_doc = DomDocument::parse_html(&adversarial);
    let adv = adv_doc
        .nodes
        .iter()
        .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some("adv")))
        .expect("adv div must exist");
    assert_eq!(adv.computed_style.display, CssDisplay::Block);
}

#[test]
fn attribute_selectors_support_all_six_operators_and_case_flags() {
    let html = r#"<!doctype html>
    <html><head><style>
        [data-exact="Hello"] { width: 10px; }
        [data-exact="hello" i] { height: 20px; }
        [data-exact="hello" s] { padding: 99px; }
        [data-words~="beta"] { color: #111111; }
        [data-words~="GAMMA" I] { background-color: #222222; }
        [lang|="en"] { font-weight: 700; }
        [data-url^="https://"] { border-width: 3px; }
        [data-file$=".PDF" i] { border-radius: 9px; }
        [data-sub*="needle"] { margin: 12px; }
        [data-sub*=""] { display: none; }
        [data-words~="a b"] { display: none; }
    </style></head><body>
        <div id="exact" data-exact="Hello">Exact</div>
        <div id="words" data-words="alpha beta gamma">Words</div>
        <div id="lang-exact" lang="en">En</div>
        <div id="lang-sub" lang="en-US">En-US</div>
        <div id="lang-miss" lang="english">English</div>
        <div id="url" data-url="https://example.org/docs">URL</div>
        <div id="file" data-file="report.pdf">PDF</div>
        <div id="sub" data-sub="haystack-needle-end">Sub</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let style_by_id = |target: &str| {
        &doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(target)))
            .unwrap_or_else(|| panic!("missing #{target}"))
            .computed_style
    };

    let exact = style_by_id("exact");
    assert_eq!(exact.width_px, Some(10.0));
    assert_eq!(exact.height_px, Some(20.0));
    assert_eq!(exact.padding_px, 0.0);

    let words = style_by_id("words");
    assert_eq!(words.color, Some([0x11, 0x11, 0x11, 255]));
    assert_eq!(words.background_color, Some([0x22, 0x22, 0x22, 255]));
    assert_eq!(words.display, CssDisplay::Block);

    assert_eq!(style_by_id("lang-exact").font_weight, 700);
    assert_eq!(style_by_id("lang-sub").font_weight, 700);
    assert_eq!(style_by_id("lang-miss").font_weight, 400);

    assert_eq!(style_by_id("url").border_width, 3.0);
    assert_eq!(style_by_id("file").border_radius, 9.0);

    let sub = style_by_id("sub");
    assert_eq!(sub.margin_px, 12.0);
    assert_eq!(sub.display, CssDisplay::Block);
}
