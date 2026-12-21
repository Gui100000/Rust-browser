//! Integration tests for Wave 23A programmatic focus (`tabindex="-1"`) semantic extraction.

use web_engine::{DomDocument, LayoutBoundsMap, extract_semantic_graph_from_dom};

#[test]
fn presentational_role_conflict_resolution_retains_negative_tabindex() {
    let html = r#"<html><head><title>Presentational Conflict</title></head><body>
        <div id="keep-pres" role="presentation" tabindex="-1"><p>Skip Region</p></div>
        <div id="keep-none" role="none" tabindex="-1"><p>Focusable None</p></div>
        <div id="drop-plain" role="presentation"><p>Plain Presentational</p></div>
        <div id="drop-invalid" role="presentation" tabindex="not-a-number"><p>Invalid Tabindex</p></div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph = extract_semantic_graph_from_dom(
        "https://a11y.example/presentational",
        &doc,
        &LayoutBoundsMap::new(),
    );

    let has_dom_id = |expected_id: &str| {
        graph
            .nodes
            .values()
            .any(|node| node.attributes.get("id").map(String::as_str) == Some(expected_id))
    };

    assert!(
        has_dom_id("keep-pres"),
        "role=presentation with tabindex=-1 must be retained in semantic graph"
    );
    assert!(
        has_dom_id("keep-none"),
        "role=none with tabindex=-1 must be retained in semantic graph"
    );
    assert!(
        !has_dom_id("drop-plain"),
        "role=presentation without focusable tabindex or global ARIA must be dropped"
    );
    assert!(
        !has_dom_id("drop-invalid"),
        "role=presentation with non-integer tabindex must be dropped"
    );
}
