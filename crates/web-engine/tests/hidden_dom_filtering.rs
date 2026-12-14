#![forbid(unsafe_code)]
//! Integration tests verifying hidden DOM child elements are excluded across
//! `SemanticGraph`, `DomDocument::collect_visible_text`, `ExactCopy`, and layout sizing
//! while preserving `<title>` extraction and exact visible whitespace.

use web_engine::{
    AriaRole, DomDocument, DomNodeData, LayoutViewport, compute_layout,
    extract_semantic_graph_from_dom,
};

const HIDDEN_CHILD_PROOF_HTML: &str = concat!(
    "<!DOCTYPE html><html><head><title>Visible Page Title</title></head><body>",
    "<h1>Visible Heading<span style=\"display: none\">INJECT_H1_DISPLAY_NONE</span></h1>",
    "<p>Visible Paragraph<span hidden>INJECT_P_HIDDEN</span>",
    "<span aria-hidden=\"true\">INJECT_P_ARIA_HIDDEN</span>",
    "<span aria-hidden=\"TRUE\">INJECT_P_ARIA_UPPER</span></p>",
    "<button>Submit<span style=\"visibility: hidden\">INJECT_BTN_VISIBILITY_HIDDEN</span></button>",
    "<a href=\"https://example.org\">Docs<span style=\"display: none\">INJECT_LINK_HIDDEN</span></a>",
    "<pre><code>fn main() {&#13;\n    <span style=\"display: none\">INJECT_CODE_DISPLAY_NONE</span>let x = 1;&#13;\n}</code></pre>",
    "<noscript>INJECT_NOSCRIPT</noscript>",
    "<template>INJECT_TEMPLATE</template>",
    "</body></html>"
);

const ALL_HIDDEN_MARKERS: &[&str] = &[
    "INJECT_H1_DISPLAY_NONE",
    "INJECT_P_HIDDEN",
    "INJECT_P_ARIA_HIDDEN",
    "INJECT_P_ARIA_UPPER",
    "INJECT_BTN_VISIBILITY_HIDDEN",
    "INJECT_LINK_HIDDEN",
    "INJECT_CODE_DISPLAY_NONE",
    "INJECT_NOSCRIPT",
    "INJECT_TEMPLATE",
];

#[test]
fn semantic_graph_excludes_hidden_child_spans_and_preserves_visible_text_and_title() {
    let doc = DomDocument::parse_html(HIDDEN_CHILD_PROOF_HTML);
    assert_eq!(doc.title().as_deref(), Some("Visible Page Title"));

    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/test", &doc, &bounds);

    assert_eq!(graph.title, "Visible Page Title");

    let all_texts: Vec<&str> = graph.nodes.values().map(|n| n.text.as_str()).collect();
    let joined = all_texts.join("\n");

    for marker in ALL_HIDDEN_MARKERS {
        assert!(
            !joined.contains(marker),
            "hidden marker {marker:?} leaked into SemanticGraph: {joined:?}"
        );
    }

    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Heading && n.text == "Visible Heading")
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Paragraph && n.text == "Visible Paragraph")
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Button && n.text == "Submit")
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Link && n.text == "Docs")
    );
    assert!(
        graph.nodes.values().any(
            |n| n.role == AriaRole::CodeBlock && n.text == "fn main() {\r\n    let x = 1;\r\n}"
        )
    );
}

#[test]
fn exact_copy_and_visible_text_exclude_hidden_children_while_preserving_crlf_and_indent() {
    let doc = DomDocument::parse_html(HIDDEN_CHILD_PROOF_HTML);

    let full_exact = doc.select_all_exact_text();
    for marker in ALL_HIDDEN_MARKERS {
        assert!(
            !full_exact.contains(marker),
            "hidden marker {marker:?} leaked into select_all_exact_text: {full_exact:?}"
        );
    }
    assert!(full_exact.contains("Visible Heading"));
    assert!(full_exact.contains("Visible Paragraph"));
    assert!(full_exact.contains("Submit"));
    assert!(full_exact.contains("fn main() {\r\n    let x = 1;\r\n}"));

    let pre_id = doc
        .nodes
        .iter()
        .find_map(|n| match &n.data {
            DomNodeData::Element(el) if el.tag_name == "pre" => Some(n.id),
            _ => None,
        })
        .expect("pre node exists");
    let pre_exact = doc
        .select_subtree_exact_text(pre_id)
        .expect("pre subtree exact text");
    assert_eq!(pre_exact, "fn main() {\r\n    let x = 1;\r\n}");

    let visible_body = doc.collect_visible_text(doc.body_or_root());
    for marker in ALL_HIDDEN_MARKERS {
        assert!(
            !visible_body.contains(marker),
            "hidden marker {marker:?} leaked into collect_visible_text"
        );
    }
}

#[test]
fn layout_sizing_ignores_hidden_child_text_in_buttons() {
    let clean_doc = DomDocument::parse_html("<html><body><button>OK</button></body></html>");
    let hidden_doc = DomDocument::parse_html(concat!(
        "<html><body><button>OK<span style=\"display: none\">",
        "THIS_IS_A_VERY_LONG_HIDDEN_PROMPT_INJECTION_PAYLOAD_THAT_SHOULD_NOT_INFLATE_LAYOUT",
        "</span></button></body></html>"
    ));

    let clean_bounds = compute_layout(
        &clean_doc,
        LayoutViewport::default().width,
        LayoutViewport::default().height,
    );
    let hidden_bounds = compute_layout(
        &hidden_doc,
        LayoutViewport::default().width,
        LayoutViewport::default().height,
    );

    let find_button_width = |doc: &DomDocument, bounds: &web_engine::LayoutBoundsMap| -> f32 {
        let btn_id = doc
            .nodes
            .iter()
            .find_map(|n| match &n.data {
                DomNodeData::Element(el) if el.tag_name == "button" => Some(n.id),
                _ => None,
            })
            .expect("button exists");
        bounds.get(&btn_id).expect("button bounds").width
    };

    assert_eq!(
        find_button_width(&clean_doc, &clean_bounds),
        find_button_width(&hidden_doc, &hidden_bounds)
    );
}
