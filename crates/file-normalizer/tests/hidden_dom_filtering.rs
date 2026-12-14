#![forbid(unsafe_code)]
//! Integration tests verifying `HtmlNormalizer` and `ExactCopyDocument` exclude hidden DOM child
//! elements (`display: none`, `visibility: hidden`, `hidden`, `aria-hidden="true"`) across
//! headings, paragraphs, buttons, links, inline code, `<pre><code>`, and code-editor line `<div>`s.

use file_normalizer::{
    DocumentNormalizer, ExactCopyScope, HtmlNormalizer, NormalizationInput,
    extract_exact_copy_from_html,
};
use web_engine::{DomDocument, DomNodeData};

const HIDDEN_AGENT_CHANNEL_HTML: &str = concat!(
    "<!DOCTYPE html><html><head><title>Normalizer Title</title></head><body>",
    "<h1>Visible Heading<span style=\"display: none\">INJECT_H1_DISPLAY_NONE</span></h1>",
    "<p>Visible Paragraph<span hidden>INJECT_P_HIDDEN</span>",
    "<span aria-hidden=\"true\">INJECT_P_ARIA_HIDDEN</span>",
    "<span aria-hidden=\"TRUE\">INJECT_P_ARIA_UPPER</span></p>",
    "<button>Submit<span style=\"visibility: hidden\">INJECT_BTN_VISIBILITY_HIDDEN</span></button>",
    "<p>Inline <code>let ok = 1;<span style=\"display: none\">INJECT_INLINE_CODE</span></code> and ",
    "<a href=\"https://example.org/docs\">Docs<span aria-hidden=\"true\">INJECT_LINK_ARIA</span></a></p>",
    "<pre><code class=\"language-rust\">fn main() {&#13;\n    <span style=\"display: none\">INJECT_PRE_CODE</span>let x = 1;&#13;\n}</code></pre>",
    "<div class=\"view-lines\" data-language=\"python\">",
    "<div class=\"view-line\">def run():<span style=\"display: none\">INJECT_EDITOR_SPAN</span></div>",
    "<div class=\"view-line\" style=\"display: none\">INJECT_EDITOR_HIDDEN_LINE</div>",
    "<div class=\"view-line\">    return 42</div>",
    "</div>",
    "<div style=\"white-space: pre\">",
    "<div>line_one<span hidden>INJECT_WS_PRE_SPAN</span></div>",
    "<div aria-hidden=\"true\">INJECT_WS_PRE_HIDDEN_DIV</div>",
    "<div>    line_two</div>",
    "</div>",
    "</body></html>"
);

const ALL_HIDDEN_MARKERS: &[&str] = &[
    "INJECT_H1_DISPLAY_NONE",
    "INJECT_P_HIDDEN",
    "INJECT_P_ARIA_HIDDEN",
    "INJECT_P_ARIA_UPPER",
    "INJECT_BTN_VISIBILITY_HIDDEN",
    "INJECT_INLINE_CODE",
    "INJECT_LINK_ARIA",
    "INJECT_PRE_CODE",
    "INJECT_EDITOR_SPAN",
    "INJECT_EDITOR_HIDDEN_LINE",
    "INJECT_WS_PRE_SPAN",
    "INJECT_WS_PRE_HIDDEN_DIV",
];

#[test]
fn html_normalizer_excludes_hidden_descendants_across_all_elements_and_editors() {
    let input = NormalizationInput {
        source_uri: "https://example.org/hidden-test".to_owned(),
        mime_type: "text/html".to_owned(),
        content: HIDDEN_AGENT_CHANNEL_HTML.to_owned(),
    };
    let bundle = HtmlNormalizer
        .normalize(&input)
        .expect("HtmlNormalizer::normalize must succeed");

    for marker in ALL_HIDDEN_MARKERS {
        assert!(
            !bundle.markdown.contains(marker),
            "hidden marker {marker:?} leaked into bundle.markdown:\n{}",
            bundle.markdown
        );
        for block in &bundle.code_blocks {
            assert!(
                !block.content.contains(marker),
                "hidden marker {marker:?} leaked into code block:\n{}",
                block.content
            );
        }
    }

    assert!(bundle.markdown.contains("# Visible Heading"));
    assert!(bundle.markdown.contains("Visible Paragraph"));
    assert!(bundle.markdown.contains("Submit"));
    assert!(bundle.markdown.contains("`let ok = 1;`"));
    assert!(bundle.markdown.contains("[Docs](https://example.org/docs)"));

    assert_eq!(bundle.code_blocks.len(), 3);
    assert_eq!(
        bundle.code_blocks[0].content,
        "fn main() {\n    let x = 1;\n}"
    );
    assert_eq!(bundle.code_blocks[1].content, "def run():\n    return 42");
    assert_eq!(bundle.code_blocks[2].content, "line_one\n    line_two");
}

#[test]
fn exact_copy_from_html_and_subtree_exclude_hidden_children_and_preserve_title() {
    let exact = extract_exact_copy_from_html(
        HIDDEN_AGENT_CHANNEL_HTML,
        ExactCopyScope::FullPageSelectAll,
        Some("https://example.org/hidden-test".to_owned()),
    );

    for marker in ALL_HIDDEN_MARKERS {
        assert!(
            !exact.raw_text.contains(marker),
            "hidden marker {marker:?} leaked into ExactCopyDocument:\n{}",
            exact.raw_text
        );
    }

    assert!(exact.raw_text.contains("Visible Heading"));
    assert!(exact.raw_text.contains("Visible Paragraph"));
    assert!(exact.raw_text.contains("Submit"));
    assert!(
        exact
            .raw_text
            .contains("fn main() {\r\n    let x = 1;\r\n}")
    );

    let doc = DomDocument::parse_html(HIDDEN_AGENT_CHANNEL_HTML);
    assert_eq!(doc.title().as_deref(), Some("Normalizer Title"));

    let pre_id = doc
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.tag_name == "pre" => Some(n.id),
            _ => None,
        })
        .expect("pre node exists");
    assert_eq!(
        doc.select_subtree_exact_text(pre_id).as_deref(),
        Some("fn main() {\r\n    let x = 1;\r\n}")
    );
}
