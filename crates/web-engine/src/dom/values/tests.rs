use super::*;
use crate::dom::{CssSafeAreaInsets, DomDocument, DomNodeData};

#[test]
fn parse_css_length_px_with_env_handles_multibyte_utf8_and_env_edge_cases_without_panicking() {
    for invalid in [
        "a😀",
        "😀",
        "ab😀",
        "abc😀",
        "env(😀)",
        "env()",
        "env(safe-area-inset-top, a😀)",
        "env(a😀, 12px)",
        "calc(a😀)",
    ] {
        assert_eq!(
            parse_css_length_px_with_env(invalid, 16.0, 16.0, None),
            None,
            "expected None for invalid CSS length {invalid:?}"
        );
        assert_eq!(
            parse_css_length_with_env(invalid, 16.0, 16.0, None),
            None,
            "expected None for invalid CssLength {invalid:?}"
        );
    }

    // Mixed-case ENV(...) resolves fallback cleanly when safe-area insets are absent.
    assert_eq!(
        parse_css_length_px_with_env("ENV(safe-area-inset-top, 12px)", 16.0, 16.0, None),
        Some(12.0)
    );
    // Mixed-case ENV(...) resolves concrete safe-area inset when provided.
    let insets = CssSafeAreaInsets {
        top_px: 24.0,
        right_px: 0.0,
        bottom_px: 0.0,
        left_px: 0.0,
    };
    assert_eq!(
        parse_css_length_px_with_env("ENV(safe-area-inset-top, 12px)", 16.0, 16.0, Some(insets)),
        Some(24.0)
    );
}

#[test]
fn dom_parse_html_handles_multibyte_utf8_css_lengths_without_panicking() {
    let html = concat!(
        r#"<div id="mb" style="width: a😀; padding-top: env(😀); margin-left: env()">hello</div>"#,
        r#"<div id="env-inset" style="width: ENV(safe-area-inset-top, 12px)">inset</div>"#,
        r#"<div id="env-fallback" style="width: ENV(custom-unset-inset, 12px)">fallback</div>"#,
    );
    let doc = DomDocument::parse_html(html);

    let mb_div = doc
        .nodes
        .iter()
        .find(|node| matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("mb")))
        .expect("multibyte style div should be present");
    assert_eq!(mb_div.computed_style.width, None);
    assert_eq!(mb_div.computed_style.padding_top, None);

    let env_inset_div = doc
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("env-inset"))
        })
        .expect("ENV inset style div should be present");
    assert_eq!(env_inset_div.computed_style.width, Some(CssLength::Px(0.0)));

    let env_fallback_div = doc
        .nodes
        .iter()
        .find(|node| {
            matches!(&node.data, DomNodeData::Element(el) if el.attr("id") == Some("env-fallback"))
        })
        .expect("ENV fallback style div should be present");
    assert_eq!(
        env_fallback_div.computed_style.width,
        Some(CssLength::Px(12.0))
    );
}
