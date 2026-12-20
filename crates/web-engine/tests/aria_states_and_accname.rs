//! Comprehensive tests for W3C AccName 1.2 name-from-content, hidden/inert/dialog pruning,
//! presentational role hoisting, decorative images, and backward-compatible ARIA state fields.

use std::collections::BTreeMap;

use web_engine::{
    AriaRole, AriaStates, CssDisplay, DomDocument, DomNodeData, NodeId, SemanticGraph,
    SemanticNode, compute_layout, extract_semantic_graph_from_dom, is_element_hidden,
};

#[test]
fn accname_collects_descendant_img_alt_and_aria_label_without_altering_visible_text() {
    let html = r#"<!doctype html><html><head><title>AccName</title></head><body>
        <button id="icon-btn"><img src="/close.svg" alt="Close dialog" /></button>
        <a id="logo-link" href="https://example.org/"><img src="/logo.png" alt="Home" /></a>
        <button id="aria-btn"><span aria-label="Settings">⚙</span></button>
        <button id="mixed-btn"><img src="/save.svg" alt="Save" /><span>Draft</span></button>
        <button id="hidden-child-btn">
            <span aria-hidden="true">Ignored</span>
            <span aria-label="Visible Action"></span>
        </button>
        <label for="search-in"><img src="/mag.svg" alt="Search" />Query</label>
        <input id="search-in" type="text" />
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/accname", &doc, &bounds);

    let find_by_id = |id: &str| -> &SemanticNode {
        graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .unwrap_or_else(|| panic!("expected node with id={id}"))
    };

    assert_eq!(find_by_id("icon-btn").text, "Close dialog");
    assert_eq!(find_by_id("logo-link").text, "Home");
    assert_eq!(find_by_id("aria-btn").text, "Settings");
    assert_eq!(find_by_id("mixed-btn").text, "Save Draft");
    assert_eq!(find_by_id("hidden-child-btn").text, "Visible Action");
    assert_eq!(find_by_id("search-in").text, "Search Query");

    // Verify DomDocument::collect_visible_text semantics remain unchanged (does not inject img alt / aria-label).
    let icon_dom_id = doc
        .nodes
        .iter()
        .find(|n| {
            matches!(
                &n.data,
                DomNodeData::Element(el) if el.attr("id") == Some("icon-btn")
            )
        })
        .expect("icon-btn dom node")
        .id;
    assert_eq!(doc.collect_visible_text(icon_dom_id).trim(), "");

    let aria_dom_id = doc
        .nodes
        .iter()
        .find(|n| {
            matches!(
                &n.data,
                DomNodeData::Element(el) if el.attr("id") == Some("aria-btn")
            )
        })
        .expect("aria-btn dom node")
        .id;
    assert_eq!(doc.collect_visible_text(aria_dom_id).trim(), "⚙");
}

#[test]
fn input_value_fallback_restricted_to_button_submit_reset_and_decorative_img_pruned() {
    let html = r#"<!doctype html><html><body>
        <input id="txt" type="text" value="alice@example.com" />
        <input id="pwd" type="password" value="s3cr3t" />
        <input id="sub" type="submit" value="Sign In" />
        <input id="btn" type="button" value="Cancel" />
        <input id="rst" type="reset" value="Clear" />
        <img src="/spacer.gif" alt="" />
        <img id="labeled-empty-alt" src="/brand.png" alt="" aria-label="Brand Mark" />
        <img id="explicit-role-empty-alt" src="/chart.png" alt="" role="img" />
        <img id="meaningful" src="/photo.jpg" alt="Mountain view" />
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/forms", &doc, &bounds);

    let find_by_id = |id: &str| -> &SemanticNode {
        graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .unwrap_or_else(|| panic!("expected node with id={id}"))
    };

    // Text/password inputs must NOT promote `value` into accessible name.
    assert_eq!(find_by_id("txt").text, "");
    assert_eq!(
        find_by_id("txt").aria_states().value.as_deref(),
        Some("alice@example.com")
    );
    assert_eq!(find_by_id("pwd").text, "");

    // Button-type inputs DO use `value` as accessible name.
    assert_eq!(find_by_id("sub").text, "Sign In");
    assert_eq!(find_by_id("btn").text, "Cancel");
    assert_eq!(find_by_id("rst").text, "Clear");

    // Decorative <img alt=""> without explicit ARIA labels/roles maps to Generic and is pruned.
    assert!(
        !graph
            .nodes
            .values()
            .any(|n| n.attributes.get("src").map(String::as_str) == Some("/spacer.gif")),
        "decorative <img alt=\"\"> should not emit a standalone node"
    );

    // Explicit aria-label or role="img" preserves Image role.
    assert_eq!(find_by_id("labeled-empty-alt").role, AriaRole::Image);
    assert_eq!(find_by_id("labeled-empty-alt").text, "Brand Mark");
    assert_eq!(find_by_id("explicit-role-empty-alt").role, AriaRole::Image);
    assert_eq!(find_by_id("meaningful").role, AriaRole::Image);
    assert_eq!(find_by_id("meaningful").text, "Mountain view");
}

#[test]
fn hidden_inputs_closed_dialogs_and_inert_subtrees_pruned_while_inert_stays_rendered() {
    let html = r#"<!doctype html><html><body>
        <form>
            <input id="csrf" type="hidden" name="csrf" value="tok_123" />
            <input id="visible-in" type="text" aria-label="Name" />
        </form>
        <dialog id="closed-dlg"><button id="closed-btn">Hidden Action</button></dialog>
        <dialog open id="open-dlg"><button id="open-btn">Confirm</button></dialog>
        <section id="inert-sec" inert>
            <button id="inert-btn">Background Action</button>
        </section>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/hidden", &doc, &bounds);

    let dom_node_by_id = |id: &str| {
        doc.nodes
            .iter()
            .find(|n| matches!(&n.data, DomNodeData::Element(el) if el.attr("id") == Some(id)))
            .unwrap_or_else(|| panic!("expected dom node id={id}"))
    };

    // UA defaults: hidden input and closed dialog -> CssDisplay::None; open dialog & inert -> rendered.
    let csrf_dom = dom_node_by_id("csrf");
    assert_eq!(csrf_dom.computed_style.display, CssDisplay::None);
    if let DomNodeData::Element(el) = &csrf_dom.data {
        assert!(is_element_hidden(el));
    }
    assert!(
        bounds
            .get(&csrf_dom.id)
            .is_none_or(|b| b.width == 0.0 && b.height == 0.0),
        "hidden input must have zero/absent layout bounds"
    );

    let closed_dlg_dom = dom_node_by_id("closed-dlg");
    assert_eq!(closed_dlg_dom.computed_style.display, CssDisplay::None);
    if let DomNodeData::Element(el) = &closed_dlg_dom.data {
        assert!(is_element_hidden(el));
    }

    let open_dlg_dom = dom_node_by_id("open-dlg");
    assert_eq!(open_dlg_dom.computed_style.display, CssDisplay::Block);
    if let DomNodeData::Element(el) = &open_dlg_dom.data {
        assert!(!is_element_hidden(el));
    }

    // `inert` must remain visually rendered (NOT CssDisplay::None), yet hidden from agent/a11y tree.
    let inert_dom = dom_node_by_id("inert-sec");
    assert_ne!(inert_dom.computed_style.display, CssDisplay::None);
    if let DomNodeData::Element(el) = &inert_dom.data {
        assert!(is_element_hidden(el));
    }

    // SemanticGraph excludes hidden inputs, closed dialogs, and inert subtrees, but includes open dialogs.
    let has_sem_id = |id: &str| {
        graph
            .nodes
            .values()
            .any(|n| n.attributes.get("id").map(String::as_str) == Some(id))
    };
    assert!(!has_sem_id("csrf"));
    assert!(!has_sem_id("closed-dlg"));
    assert!(!has_sem_id("closed-btn"));
    assert!(!has_sem_id("inert-sec"));
    assert!(!has_sem_id("inert-btn"));
    assert!(has_sem_id("visible-in"));
    assert!(has_sem_id("open-dlg"));
    assert!(has_sem_id("open-btn"));
}

#[test]
fn presentational_and_none_roles_hoist_children_unless_global_aria_or_focusable() {
    let html = r#"<!doctype html><html><body>
        <div id="pres-wrapper" role="presentation">
            <button id="hoisted-btn-1">One</button>
        </div>
        <div id="none-wrapper" role="none">
            <button id="hoisted-btn-2">Two</button>
        </div>
        <div id="pres-aria" role="presentation" aria-label="Keep Me">
            <button id="kept-child-1">Three</button>
        </div>
        <div id="none-focusable" role="none" tabindex="0">
            <button id="kept-child-2">Four</button>
        </div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/pres", &doc, &bounds);

    let has_id = |id: &str| {
        graph
            .nodes
            .values()
            .any(|n| n.attributes.get("id").map(String::as_str) == Some(id))
    };

    // Pure presentation/none wrappers are hoisted without emitting Generic wrappers.
    assert!(!has_id("pres-wrapper"));
    assert!(!has_id("none-wrapper"));
    assert!(has_id("hoisted-btn-1"));
    assert!(has_id("hoisted-btn-2"));

    // Wrappers with global ARIA properties or focusable tabindex are preserved.
    assert!(has_id("pres-aria"));
    assert!(has_id("none-focusable"));
    assert!(has_id("kept-child-1"));
    assert!(has_id("kept-child-2"));
}

#[test]
fn aria_states_additive_fields_round_trip_backward_compat_and_merkle_hashing() {
    // 1. Parse aria-checked="mixed", aria-pressed, aria-current, aria-invalid.
    let mut attrs = BTreeMap::new();
    attrs.insert("aria-checked".to_owned(), "mixed".to_owned());
    attrs.insert("checked".to_owned(), "checked".to_owned());
    attrs.insert("aria-pressed".to_owned(), "true".to_owned());
    attrs.insert("aria-current".to_owned(), " Page ".to_owned());
    attrs.insert("aria-invalid".to_owned(), " Spelling ".to_owned());
    let states = AriaStates::from_attributes(&AriaRole::CheckBox, &attrs);
    assert_eq!(states.checked, None);
    assert!(states.checked_mixed);
    assert_eq!(states.pressed, Some(true));
    assert!(!states.pressed_mixed);
    assert_eq!(states.current.as_deref(), Some("page"));
    assert_eq!(states.invalid.as_deref(), Some("spelling"));
    assert!(!states.is_default());

    // 2. aria-pressed="mixed" sets pressed_mixed=true and pressed=None.
    let mut pressed_mixed_attrs = BTreeMap::new();
    pressed_mixed_attrs.insert("aria-pressed".to_owned(), "MIXED".to_owned());
    let pm = AriaStates::from_attributes(&AriaRole::Button, &pressed_mixed_attrs);
    assert_eq!(pm.pressed, None);
    assert!(pm.pressed_mixed);

    // 3. Backward-compatible JSON deserialization without additive fields.
    #[cfg(feature = "js")]
    {
        let legacy_json = r#"{"checked":true,"required":true}"#;
        let decoded: AriaStates =
            serde_json::from_str(legacy_json).expect("legacy AriaStates JSON must deserialize");
        assert_eq!(decoded.checked, Some(true));
        assert!(decoded.required);
        assert!(!decoded.checked_mixed);
        assert_eq!(decoded.pressed, None);
        assert!(!decoded.pressed_mixed);
        assert_eq!(decoded.current, None);
        assert_eq!(decoded.invalid, None);
    }

    // 4. SemanticNode::set_aria_states + Merkle diff invalidation.
    let mut base = SemanticGraph::new("https://example.org/states", "States");
    let node = SemanticNode::new(NodeId(1), AriaRole::CheckBox, "Select all").with_aria_states(
        &AriaStates {
            checked: Some(false),
            ..AriaStates::default()
        },
    );
    base.upsert_node(node.clone());

    let mut mixed_graph = base.clone();
    let mut mixed_node = node.clone();
    mixed_node.set_aria_states(&AriaStates {
        checked_mixed: true,
        current: Some("step".to_owned()),
        invalid: Some("grammar".to_owned()),
        ..AriaStates::default()
    });
    assert_eq!(
        mixed_node
            .attributes
            .get("aria-checked")
            .map(String::as_str),
        Some("mixed")
    );
    assert_eq!(
        mixed_node
            .attributes
            .get("aria-current")
            .map(String::as_str),
        Some("step")
    );
    assert_eq!(
        mixed_node
            .attributes
            .get("aria-invalid")
            .map(String::as_str),
        Some("grammar")
    );
    mixed_graph.upsert_node(mixed_node);

    assert_ne!(base.merkle_root_hash(), mixed_graph.merkle_root_hash());
    assert_ne!(
        base.stability_root_hash(),
        mixed_graph.stability_root_hash()
    );
    let diff = base.diff(&mixed_graph);
    assert_eq!(diff.modified.len(), 1);
    let round_tripped = diff.modified[0].aria_states();
    assert!(round_tripped.checked_mixed);
    assert_eq!(round_tripped.checked, None);
    assert_eq!(round_tripped.current.as_deref(), Some("step"));
    assert_eq!(round_tripped.invalid.as_deref(), Some("grammar"));
}

#[test]
fn html5_widget_roles_essential_attrs_and_table_headers_are_inferred() {
    let html = r#"<!doctype html><html><body>
        <input id="vol" type="range" min="0" max="100" value="42" aria-label="Volume" aria-valuetext="42 percent" />
        <input id="qty" type="number" min="1" max="10" value="3" readonly aria-label="Quantity" />
        <textarea id="bio" aria-label="Biography"></textarea>
        <progress id="upload" value="60" max="100" aria-label="Upload progress"></progress>
        <meter id="disk" min="0" max="500" value="250" aria-label="Disk usage"></meter>
        <select id="plan" aria-label="Plan">
            <option id="opt-free" value="free">Free</option>
            <option id="opt-pro" value="pro" selected>Pro</option>
        </select>
        <table>
            <tr><th id="th-item" scope="col">Item</th><th id="th-price">Price</th></tr>
            <tr><th id="th-row" scope="row">Widget</th><td id="td-val" headers="th-price th-row">$10</td></tr>
        </table>
        <div id="custom-slider" role="slider" aria-valuemin="5" aria-valuemax="25" aria-valuenow="15"></div>
        <div id="custom-colhdr" role="columnheader">Col</div>
        <div id="custom-rowhdr" role="rowheader">Row</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/widgets", &doc, &bounds);

    let find = |id: &str| -> &SemanticNode {
        graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
            .unwrap_or_else(|| panic!("expected node with id={id}"))
    };

    let vol = find("vol");
    assert_eq!(vol.role, AriaRole::Slider);
    assert_eq!(vol.attributes.get("min").map(String::as_str), Some("0"));
    assert_eq!(vol.attributes.get("max").map(String::as_str), Some("100"));
    let vol_states = vol.aria_states();
    assert_eq!(vol_states.value.as_deref(), Some("42"));
    assert_eq!(vol_states.value_min, Some(0.0));
    assert_eq!(vol_states.value_max, Some(100.0));
    assert_eq!(vol_states.value_text.as_deref(), Some("42 percent"));

    let qty = find("qty");
    assert_eq!(qty.role, AriaRole::SpinButton);
    assert!(qty.attributes.contains_key("readonly"));
    let qty_states = qty.aria_states();
    assert!(qty_states.read_only);
    assert_eq!(qty_states.value_min, Some(1.0));
    assert_eq!(qty_states.value_max, Some(10.0));

    let bio = find("bio");
    assert_eq!(bio.role, AriaRole::TextBox);
    assert!(bio.aria_states().multiline);

    let upload = find("upload");
    assert_eq!(upload.role, AriaRole::ProgressBar);
    assert_eq!(upload.aria_states().value_max, Some(100.0));
    assert_eq!(upload.aria_states().value.as_deref(), Some("60"));

    let disk = find("disk");
    assert_eq!(disk.role, AriaRole::Meter);
    assert_eq!(disk.aria_states().value_min, Some(0.0));
    assert_eq!(disk.aria_states().value_max, Some(500.0));

    let opt_pro = find("opt-pro");
    assert_eq!(opt_pro.role, AriaRole::Option);
    assert_eq!(opt_pro.text, "Pro");
    assert!(opt_pro.attributes.contains_key("selected"));
    assert_eq!(opt_pro.aria_states().selected, Some(true));

    assert_eq!(find("th-item").role, AriaRole::ColumnHeader);
    assert_eq!(
        find("th-item").attributes.get("scope").map(String::as_str),
        Some("col")
    );
    assert_eq!(find("th-price").role, AriaRole::ColumnHeader);
    assert_eq!(find("th-row").role, AriaRole::RowHeader);
    assert_eq!(
        find("td-val").attributes.get("headers").map(String::as_str),
        Some("th-price th-row")
    );
    assert_eq!(find("custom-slider").role, AriaRole::Slider);
    assert_eq!(find("custom-colhdr").role, AriaRole::ColumnHeader);
    assert_eq!(find("custom-rowhdr").role, AriaRole::RowHeader);
}

#[test]
fn svg_title_fallback_and_closed_details_descendant_hiding() {
    let html = r#"<!doctype html><html><head><title>Doc Title</title></head><body>
        <svg id="chart" role="img"><title>Quarterly Revenue Chart</title><rect width="10" height="10" /></svg>
        <svg id="labeled-svg" role="img" aria-label="Explicit Label"><title>Ignored Title</title></svg>
        <details id="closed-det">
            <summary id="closed-sum">More details</summary>
            <p id="hidden-body">Secret collapsed body</p>
        </details>
        <details id="open-det" open>
            <summary id="open-sum">Visible details</summary>
            <p id="visible-body">Expanded body text</p>
        </details>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://example.org/svg-details", &doc, &bounds);

    let find = |id: &str| -> Option<&SemanticNode> {
        graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some(id))
    };

    let chart = find("chart").expect("svg chart should be extracted");
    assert_eq!(chart.role, AriaRole::Image);
    assert_eq!(chart.text, "Quarterly Revenue Chart");

    let labeled_svg = find("labeled-svg").expect("labeled svg should be extracted");
    assert_eq!(labeled_svg.text, "Explicit Label");

    let closed_det = find("closed-det").expect("closed details should be extracted");
    assert_eq!(closed_det.role, AriaRole::Details);
    assert!(!closed_det.attributes.contains_key("open"));

    let closed_sum = find("closed-sum").expect("closed summary should remain visible");
    assert_eq!(closed_sum.role, AriaRole::DisclosureTriangle);
    assert_eq!(closed_sum.text, "More details");
    assert_eq!(closed_sum.aria_states().expanded, Some(false));
    assert!(
        find("hidden-body").is_none(),
        "non-<summary> descendants of closed <details> must be hidden"
    );

    let open_det = find("open-det").expect("open details should be extracted");
    assert!(open_det.attributes.contains_key("open"));
    let open_sum = find("open-sum").expect("open summary should be extracted");
    assert_eq!(open_sum.aria_states().expanded, Some(true));
    let visible_body = find("visible-body").expect("open details body must be visible");
    assert_eq!(visible_body.text, "Expanded body text");
}

#[test]
fn wai_aria_12_states_round_trip_and_merkle_diff() {
    let mut attrs = BTreeMap::new();
    attrs.insert("aria-multiline".to_owned(), "true".to_owned());
    attrs.insert("aria-readonly".to_owned(), "true".to_owned());
    attrs.insert("aria-modal".to_owned(), "true".to_owned());
    attrs.insert("aria-haspopup".to_owned(), "Listbox".to_owned());
    attrs.insert("aria-valuemin".to_owned(), "0".to_owned());
    attrs.insert("aria-valuemax".to_owned(), "10".to_owned());
    attrs.insert("aria-valuetext".to_owned(), "High".to_owned());
    attrs.insert("aria-posinset".to_owned(), "2".to_owned());
    attrs.insert("aria-setsize".to_owned(), "5".to_owned());
    attrs.insert("aria-atomic".to_owned(), "true".to_owned());
    attrs.insert("aria-activedescendant".to_owned(), "opt-2".to_owned());
    attrs.insert("aria-controls".to_owned(), "panel-a panel-b".to_owned());
    attrs.insert("aria-owns".to_owned(), "owned-1 owned-2".to_owned());

    let parsed = AriaStates::from_attributes(&AriaRole::ComboBox, &attrs);
    assert!(!parsed.is_default());
    assert!(parsed.multiline);
    assert!(parsed.read_only);
    assert!(parsed.modal);
    assert_eq!(parsed.has_popup.as_deref(), Some("listbox"));
    assert_eq!(parsed.value_min, Some(0.0));
    assert_eq!(parsed.value_max, Some(10.0));
    assert_eq!(parsed.value_text.as_deref(), Some("High"));
    assert_eq!(parsed.pos_in_set, Some(2));
    assert_eq!(parsed.set_size, Some(5));
    assert!(parsed.live_atomic);
    assert_eq!(parsed.active_descendant.as_deref(), Some("opt-2"));
    assert_eq!(parsed.controls, vec!["panel-a", "panel-b"]);
    assert_eq!(parsed.owns, vec!["owned-1", "owned-2"]);

    let mut base = SemanticGraph::new("https://example.org/aria12", "ARIA 1.2");
    let node = SemanticNode::new(NodeId(1), AriaRole::ComboBox, "Picker");
    base.root_id = Some(NodeId(1));
    base.upsert_node(node.clone());

    let mut updated = base.clone();
    let mut updated_node = node;
    updated_node.set_aria_states(&parsed);
    updated.upsert_node(updated_node);

    assert_ne!(base.merkle_root_hash(), updated.merkle_root_hash());
    let diff = base.diff(&updated);
    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.modified[0].aria_states(), parsed);
}
