use super::*;
use crate::dom::{DomDocument, MAX_DOM_DEPTH};
use crate::layout::{LayoutBoundsMap, compute_layout};

fn sample_node(id: u64, role: AriaRole, text: &str) -> SemanticNode {
    SemanticNode {
        id: NodeId(id),
        role,
        text: text.to_owned(),
        attributes: BTreeMap::new(),
        children: Vec::new(),
        bounds: Some(BoundingBox {
            x: 0.0,
            y: 0.0,
            width: 120.0,
            height: 32.0,
        }),
    }
}

#[test]
fn merkle_diff_detects_added_modified_and_removed_nodes() {
    let mut prev = SemanticGraph::new("https://example.org", "Example");
    prev.upsert_node(sample_node(1, AriaRole::Heading, "Hello"));
    prev.upsert_node(sample_node(2, AriaRole::Button, "Submit"));

    let mut next = prev.clone();
    next.upsert_node(sample_node(2, AriaRole::Button, "Submitted"));
    next.upsert_node(sample_node(3, AriaRole::Paragraph, "Done"));
    assert!(next.remove_node(NodeId(1)).is_some());

    let diff = prev.diff(&next);
    assert_ne!(diff.previous_root_hash, diff.current_root_hash);
    assert_eq!(diff.previous_root_hash, prev.merkle_root_hash());
    assert_eq!(diff.current_root_hash, next.merkle_root_hash());
    assert_eq!(diff.removed, vec![NodeId(1)]);
    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.modified[0].text, "Submitted");
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].id, NodeId(3));
}

#[test]
fn aria_role_as_hash_bytes_matches_debug_for_all_variants() {
    let all_roles = [
        AriaRole::Document,
        AriaRole::Heading,
        AriaRole::Paragraph,
        AriaRole::Link,
        AriaRole::Button,
        AriaRole::TextBox,
        AriaRole::CodeBlock,
        AriaRole::Image,
        AriaRole::Navigation,
        AriaRole::Region,
        AriaRole::Generic,
        AriaRole::List,
        AriaRole::ListItem,
        AriaRole::CheckBox,
        AriaRole::Radio,
        AriaRole::ComboBox,
        AriaRole::Table,
        AriaRole::Row,
        AriaRole::Cell,
        AriaRole::Form,
        AriaRole::Main,
        AriaRole::Banner,
        AriaRole::ContentInfo,
        AriaRole::Search,
        AriaRole::Article,
        AriaRole::Dialog,
        AriaRole::Alert,
        AriaRole::Status,
        AriaRole::Tab,
        AriaRole::TabList,
        AriaRole::TabPanel,
    ];

    for (idx, role) in all_roles.into_iter().enumerate() {
        let debug_name = format!("{role:?}");
        assert_eq!(role.as_str(), debug_name);
        assert_eq!(role.as_hash_bytes(), debug_name.as_bytes());

        let node = SemanticNode::new(NodeId(idx as u64 + 1), role.clone(), "Role parity");
        assert_ne!(SemanticGraph::node_hash(&node), 0);
    }
}

#[test]
fn diff_preserves_ordering_cache_invalidation_and_uncached_fallback() {
    let mut prev = SemanticGraph::new("https://example.org/app", "App");
    prev.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Document,
        text: "App".to_owned(),
        attributes: BTreeMap::new(),
        children: vec![NodeId(2), NodeId(3), NodeId(4)],
        bounds: None,
    });
    prev.upsert_node(sample_node(2, AriaRole::Heading, "Title"));
    prev.upsert_node(sample_node(3, AriaRole::Button, "Old Action"));
    prev.upsert_node(sample_node(4, AriaRole::Paragraph, "Keep"));

    let mut next = prev.clone();
    assert!(next.remove_node(NodeId(2)).is_some());
    assert!(!next.nodes[&NodeId(1)].children.contains(&NodeId(2)));
    assert_eq!(next.node_hashes.len(), next.nodes.len());
    assert!(!next.node_hashes.contains_key(&NodeId(2)));
    next.upsert_node(sample_node(3, AriaRole::Button, "New Action"));
    next.upsert_node(sample_node(5, AriaRole::Link, "Details"));
    next.upsert_node(sample_node(6, AriaRole::Tab, "Settings"));

    let cached_diff = prev.diff(&next);
    assert_eq!(cached_diff.previous_root_hash, prev.merkle_root_hash());
    assert_eq!(cached_diff.current_root_hash, next.merkle_root_hash());
    assert_eq!(cached_diff.removed, vec![NodeId(2)]);
    assert_eq!(
        cached_diff
            .modified
            .iter()
            .map(|n| n.id)
            .collect::<Vec<_>>(),
        vec![NodeId(1), NodeId(3)]
    );
    assert_eq!(
        cached_diff.added.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![NodeId(5), NodeId(6)]
    );

    // Simulate a deserialized graph whose `#[serde(skip)]` caches are empty.
    let uncached_prev = SemanticGraph {
        url: prev.url.clone(),
        title: prev.title.clone(),
        root_id: prev.root_id,
        focused_id: prev.focused_id,
        nodes: prev.nodes.clone(),
        visual_styles: BTreeMap::new(),
        direct_texts: BTreeMap::new(),
        node_hashes: HashMap::new(),
        subtree_hash_cache: HashMap::new(),
        parent_links: HashMap::new(),
        dirty_nodes: BTreeSet::new(),
        stability_root_hash_cache: OnceLock::new(),
    };
    let mut uncached_next = SemanticGraph {
        url: next.url.clone(),
        title: next.title.clone(),
        root_id: next.root_id,
        focused_id: next.focused_id,
        nodes: next.nodes.clone(),
        visual_styles: BTreeMap::new(),
        direct_texts: BTreeMap::new(),
        node_hashes: HashMap::new(),
        subtree_hash_cache: HashMap::new(),
        parent_links: HashMap::new(),
        dirty_nodes: BTreeSet::new(),
        stability_root_hash_cache: OnceLock::new(),
    };
    assert_eq!(prev, uncached_prev);
    assert_eq!(next, uncached_next);
    assert_eq!(prev.merkle_root_hash(), uncached_prev.merkle_root_hash());
    assert_eq!(next.merkle_root_hash(), uncached_next.merkle_root_hash());
    assert_eq!(uncached_prev.diff(&uncached_next), cached_diff);

    // Rebuild cache and confirm parity.
    uncached_next.rebuild_hash_cache();
    assert_eq!(uncached_next.node_hashes.len(), uncached_next.nodes.len());
    assert_eq!(prev.diff(&uncached_next), cached_diff);

    // Direct removal from `nodes` (bypassing `remove_node`) falls back safely.
    let mut direct_removed = prev.clone();
    direct_removed.nodes.remove(&NodeId(4));
    let direct_diff = prev.diff(&direct_removed);
    assert_eq!(direct_diff.removed, vec![NodeId(4)]);
    assert_eq!(
        direct_diff.current_root_hash,
        direct_removed.merkle_root_hash()
    );
}

#[cfg(feature = "js")]
#[test]
fn serde_round_trip_preserves_equality_hashes_and_diffs() {
    let mut prev = SemanticGraph::new("https://example.org/serde", "Serde");
    prev.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Document,
        text: "Serde".to_owned(),
        attributes: BTreeMap::new(),
        children: vec![NodeId(2), NodeId(3)],
        bounds: None,
    });
    prev.upsert_node(sample_node(2, AriaRole::Heading, "Section"));
    prev.upsert_node(sample_node(3, AriaRole::Button, "Run"));

    let mut next = prev.clone();
    next.upsert_node(sample_node(3, AriaRole::Button, "Running"));
    next.upsert_node(sample_node(4, AriaRole::Paragraph, "Status"));

    let prev_json = serde_json::to_string(&prev).expect("serialize prev graph");
    let next_json = serde_json::to_string(&next).expect("serialize next graph");
    let prev_de: SemanticGraph = serde_json::from_str(&prev_json).expect("deserialize prev graph");
    let next_de: SemanticGraph = serde_json::from_str(&next_json).expect("deserialize next graph");

    assert!(prev_de.node_hashes.is_empty());
    assert!(next_de.node_hashes.is_empty());
    assert_eq!(prev, prev_de);
    assert_eq!(next, next_de);
    assert_eq!(prev.merkle_root_hash(), prev_de.merkle_root_hash());
    assert_eq!(next.merkle_root_hash(), next_de.merkle_root_hash());
    assert_eq!(prev.subtree_hashes(), prev_de.subtree_hashes());
    assert_eq!(prev.diff(&next), prev_de.diff(&next_de));
}

#[test]
fn merkle_diff_achieves_high_token_reduction_on_large_page() {
    let mut prev = SemanticGraph::new("https://docs.example.org", "Docs");
    let mut children = Vec::new();
    for i in 2..=60 {
        children.push(NodeId(i));
        prev.upsert_node(sample_node(
            i,
            AriaRole::Paragraph,
            &format!("Documentation paragraph number {i} with detailed technical content."),
        ));
    }
    prev.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Document,
        text: "Docs".to_owned(),
        attributes: BTreeMap::new(),
        children,
        bounds: None,
    });

    let mut next = prev.clone();
    next.upsert_node(sample_node(
        42,
        AriaRole::Paragraph,
        "Updated paragraph 42 after user click.",
    ));

    let diff = prev.diff(&next);
    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.modified[0].id, NodeId(42));
    let reduction = diff.estimated_token_reduction_pct(&next);
    assert!(
        reduction >= 85.0,
        "expected >= 85% token reduction, got {reduction:.1}%"
    );
}

#[test]
fn extracts_aria_roles_links_attributes_and_respects_token_budget() {
    let html = r#"<html><head><title>Portal</title></head><body>
        <nav><a href="/home" rel="home">Home</a><a href="/docs">Docs</a></nav>
        <main>
            <h1>Welcome</h1>
            <input type="email" placeholder="you@example.com" aria-label="Email Address" />
            <button disabled="disabled">Save</button>
            <div style="display:none"><button>Hidden Button</button></div>
        </main>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://portal.test", &doc, &bounds);

    assert_eq!(graph.title, "Portal");
    let links = graph.navigation_links();
    assert_eq!(links.len(), 2);
    assert_eq!(links[0].href, "/home");

    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::TextBox && n.text == "Email Address")
    );
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Button && n.attributes.contains_key("disabled"))
    );
    assert!(
        !graph
            .nodes
            .values()
            .any(|n| n.text.contains("Hidden Button"))
    );

    let mut graph = graph;
    let home_link_id = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Link && n.text == "Home")
        .expect("Home link should exist")
        .id;
    graph.focused_id = Some(home_link_id);

    let interactive_only = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: Some(80),
        interactive_only: true,
        allowed_roles: None,
        include_attributes: true,
    });
    assert!(interactive_only.nodes.len() < graph.nodes.len());
    assert_eq!(interactive_only.root_id, graph.root_id);
    assert_eq!(interactive_only.focused_id, Some(home_link_id));
    assert!(
        !interactive_only
            .nodes
            .values()
            .any(|n| n.role == AriaRole::Heading),
        "non-ancestor headings should be excluded from interactive_only view"
    );
    let root_id = interactive_only.root_id.expect("root_id must be retained");
    assert!(
        !interactive_only.nodes[&root_id].children.is_empty(),
        "root must retain ancestor container children"
    );
    assert!(
        interactive_only.nodes.contains_key(&home_link_id),
        "focused interactive link should be retained"
    );
    let mut cursor = Some(home_link_id);
    let mut reached_root = false;
    let mut steps = 0;
    while let Some(curr) = cursor {
        if curr == root_id {
            reached_root = true;
            break;
        }
        steps += 1;
        assert!(steps <= MAX_DOM_DEPTH);
        cursor = interactive_only.parent_of(curr);
    }
    assert!(
        reached_root,
        "retained interactive control must connect back to root_id via ancestor containers"
    );
}

#[test]
fn deeply_nested_html_and_semantic_graph_do_not_overflow_stack() {
    let depth = 5000;
    let mut html = String::with_capacity(depth * 17 + 64);
    html.push_str("<html><body>");
    for _ in 0..depth {
        html.push_str("<section>");
    }
    html.push_str("<button>Deep</button>");
    for _ in 0..depth {
        html.push_str("</section>");
    }
    html.push_str("</body></html>");

    let doc = DomDocument::parse_html(&html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://deep.test", &doc, &bounds);
    assert!(!graph.nodes.is_empty());
    assert!(graph.nodes.len() <= MAX_DOM_DEPTH + 1);
    let _ = graph.merkle_root_hash();

    // Also test a 5000-node deep semantic graph directly for compute_subtree_hash.
    let mut deep_graph = SemanticGraph::new("https://deep-graph.test", "Deep");
    for i in 1..=depth as u64 {
        let children = if i < depth as u64 {
            vec![NodeId(i + 1)]
        } else {
            Vec::new()
        };
        deep_graph.upsert_node(SemanticNode {
            id: NodeId(i),
            role: AriaRole::Region,
            text: String::new(),
            attributes: BTreeMap::new(),
            children,
            bounds: None,
        });
    }
    let hashes = deep_graph.subtree_hashes();
    assert_eq!(hashes.len(), depth);
    assert_ne!(deep_graph.merkle_root_hash(), 0);
}

#[test]
fn quantized_bounds_and_aria_states_update_merkle_hash_and_ignore_subpixel_jitter() {
    let mut base = SemanticGraph::new("https://example.org/form", "Form");
    let node = SemanticNode::new(NodeId(1), AriaRole::CheckBox, "Accept Terms")
        .with_bounds(BoundingBox {
            x: 10.1,
            y: 20.2,
            width: 100.3,
            height: 24.4,
        })
        .with_aria_states(&AriaStates {
            checked: Some(false),
            required: true,
            ..AriaStates::default()
        });
    base.upsert_node(node.clone());

    // Sub-pixel jitter that rounds to the same whole logical pixels must NOT change hash.
    let mut jittered = base.clone();
    let mut jittered_node = node.clone();
    jittered_node.bounds = Some(BoundingBox {
        x: 10.4,
        y: 19.8,
        width: 99.6,
        height: 24.1,
    });
    jittered.upsert_node(jittered_node);
    assert_eq!(base.merkle_root_hash(), jittered.merkle_root_hash());
    assert!(base.diff(&jittered).is_empty());

    // A real >= 1px layout shift MUST change merkle_root_hash and populate SemanticDiff::modified.
    let mut shifted = base.clone();
    let mut shifted_node = node.clone();
    shifted_node.bounds = Some(BoundingBox {
        x: 12.0,
        y: 20.0,
        width: 100.0,
        height: 24.0,
    });
    shifted.upsert_node(shifted_node);
    assert_ne!(base.merkle_root_hash(), shifted.merkle_root_hash());
    let shift_diff = base.diff(&shifted);
    assert_eq!(shift_diff.modified.len(), 1);
    assert_eq!(shift_diff.modified[0].id, NodeId(1));

    // Mutating an ARIA state (checked: false -> true) MUST change merkle_root_hash and diff.
    let mut toggled = base.clone();
    let mut toggled_node = node;
    toggled_node.set_aria_states(&AriaStates {
        checked: Some(true),
        required: true,
        ..AriaStates::default()
    });
    toggled.upsert_node(toggled_node);
    assert_ne!(base.merkle_root_hash(), toggled.merkle_root_hash());
    let state_diff = base.diff(&toggled);
    assert_eq!(state_diff.modified.len(), 1);
    assert_eq!(state_diff.modified[0].aria_states().checked, Some(true));
}

#[test]
fn expanded_aria_roles_and_live_regions_extract_from_html() {
    let html = r#"<html><head><title>ARIA IR</title></head><body>
        <header>Top Banner</header>
        <search><input type="search" aria-label="Search Docs" /></search>
        <main>
            <h2>Section Heading</h2>
            <div role="tablist">
                <button role="tab" aria-selected="true">Overview</button>
                <button role="tab" aria-selected="false">Settings</button>
            </div>
            <div role="tabpanel">Panel Content</div>
            <table><tr><th>Name</th><td>Value</td></tr></table>
            <div role="alert">Invalid email address</div>
            <div role="status">Saved draft</div>
            <input type="checkbox" checked="checked" aria-label="Subscribe" />
        </main>
        <footer>Site Footer</footer>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://aria.example.org", &doc, &bounds);

    assert!(graph.root_id.is_some());
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::Banner));
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::Search));
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::TabList));
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::TabPanel));
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::Row));
    assert!(graph.nodes.values().any(|n| n.role == AriaRole::Cell));
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.role == AriaRole::ContentInfo)
    );

    let heading = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Heading)
        .expect("heading should exist");
    assert_eq!(heading.aria_states().level, Some(2));

    let alert = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Alert)
        .expect("alert node should exist");
    assert_eq!(alert.text, "Invalid email address");
    assert_eq!(alert.aria_states().live, AriaLive::Assertive);

    let status = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Status)
        .expect("status node should exist");
    assert_eq!(status.text, "Saved draft");
    assert_eq!(status.aria_states().live, AriaLive::Polite);

    let checkbox = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::CheckBox)
        .expect("checkbox node should exist");
    assert_eq!(checkbox.aria_states().checked, Some(true));
    assert!(checkbox.role.is_interactive());
}

#[test]
fn project_compact_prunes_low_priority_nodes_and_preserves_interactive_within_budget() {
    let mut graph = SemanticGraph::new("https://example.org/compact", "Compact");
    let mut children = Vec::new();
    graph.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Submit"));
    children.push(NodeId(2));
    graph.upsert_node(SemanticNode::new(
        NodeId(3),
        AriaRole::Alert,
        "Error: required",
    ));
    children.push(NodeId(3));

    for id in 4..=40 {
        children.push(NodeId(id));
        graph.upsert_node(SemanticNode::new(
            NodeId(id),
            AriaRole::Paragraph,
            format!("Low priority boilerplate paragraph number {id} with extra filler text."),
        ));
    }

    let mut hidden_btn = SemanticNode::new(NodeId(41), AriaRole::Button, "Hidden");
    hidden_btn.set_aria_states(&AriaStates {
        hidden: true,
        ..AriaStates::default()
    });
    children.push(NodeId(41));
    graph.upsert_node(hidden_btn);

    let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "Compact");
    root.children = children;
    graph.root_id = Some(NodeId(1));
    graph.upsert_node(root);

    let budget = 80;
    let compact = graph.project_compact(budget);
    assert!(
        compact.estimated_tokens() <= budget,
        "projected tokens {} exceeded budget {budget}",
        compact.estimated_tokens()
    );
    assert!(compact.nodes.len() < graph.nodes.len());
    assert!(compact.nodes.contains_key(&NodeId(1)));
    assert!(compact.nodes.contains_key(&NodeId(2)));
    assert!(compact.nodes.contains_key(&NodeId(3)));
    assert!(!compact.nodes.contains_key(&NodeId(41)));
}

#[test]
fn dirty_flag_recomputes_only_ancestor_chain_and_diff_prunes_unchanged_siblings() {
    // Build a 3-level tree:
    // root (1) -> [branch_a (2), branch_b (3), branch_c (4)]
    // Each branch has 10 leaves (branch_a: 10..20, branch_b: 20..30, branch_c: 30..40).
    let mut prev = SemanticGraph::new("https://example.org/tree", "Tree");
    let mut branch_a_children = Vec::new();
    let mut branch_b_children = Vec::new();
    let mut branch_c_children = Vec::new();

    for i in 10..20 {
        branch_a_children.push(NodeId(i));
        prev.upsert_node(sample_node(i, AriaRole::Paragraph, &format!("A-{i}")));
    }
    for i in 20..30 {
        branch_b_children.push(NodeId(i));
        prev.upsert_node(sample_node(i, AriaRole::Paragraph, &format!("B-{i}")));
    }
    for i in 30..40 {
        branch_c_children.push(NodeId(i));
        prev.upsert_node(sample_node(i, AriaRole::Paragraph, &format!("C-{i}")));
    }

    let mut branch_a = sample_node(2, AriaRole::Region, "Branch A");
    branch_a.children = branch_a_children;
    let mut branch_b = sample_node(3, AriaRole::Region, "Branch B");
    branch_b.children = branch_b_children;
    let mut branch_c = sample_node(4, AriaRole::Region, "Branch C");
    branch_c.children = branch_c_children;

    let mut root = sample_node(1, AriaRole::Document, "Tree");
    root.children = vec![NodeId(2), NodeId(3), NodeId(4)];

    prev.upsert_node(branch_a);
    prev.upsert_node(branch_b);
    prev.upsert_node(branch_c);
    prev.upsert_node(root);
    prev.root_id = Some(NodeId(1));
    prev.rebuild_hash_cache();
    assert_eq!(prev.dirty_len(), 0);

    // Mutate a single leaf under Branch B (NodeId(25)).
    let mut next = prev.clone();
    next.upsert_node(sample_node(25, AriaRole::Paragraph, "B-25 Updated"));

    // Only leaf (25) -> parent (3) -> root (1) should be marked dirty.
    assert!(next.is_dirty(NodeId(25)));
    assert!(next.is_dirty(NodeId(3)));
    assert!(next.is_dirty(NodeId(1)));
    assert!(!next.is_dirty(NodeId(2)));
    assert!(!next.is_dirty(NodeId(4)));
    assert_eq!(next.dirty_len(), 3);

    let recomputed = next.recompute_dirty_hashes();
    assert_eq!(
        recomputed, 3,
        "only the 3-node ancestor chain should re-hash"
    );
    assert_eq!(next.dirty_len(), 0);

    // Top-down diff must prune Branch A (2), Branch C (4), and the 9 unchanged leaves of Branch B.
    let (diff, stats) = prev.diff_with_stats(&next);
    assert_eq!(diff.modified.len(), 1);
    assert_eq!(diff.modified[0].id, NodeId(25));
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert_eq!(
        stats.visited_nodes, 3,
        "only root, branch_b, and leaf 25 should be visited"
    );
    assert_eq!(
        stats.pruned_subtrees, 11,
        "branch_a + branch_c + 9 unchanged leaves in branch_b should be pruned in O(1)"
    );
}

#[test]
fn volatility_filter_ignores_volatile_attributes_and_subtrees_in_stability_hash() {
    let mut base = SemanticGraph::new("https://example.org/clock", "Live Clock");
    let mut root = sample_node(1, AriaRole::Document, "Live Clock");
    root.children = vec![NodeId(2), NodeId(3), NodeId(4), NodeId(5)];

    let mut btn = sample_node(2, AriaRole::Button, "Checkout");
    btn.attributes
        .insert("style".to_owned(), "opacity: 1".to_owned());
    btn.attributes
        .insert("nonce".to_owned(), "abc123".to_owned());
    btn.attributes
        .insert("data-timestamp".to_owned(), "1700000001".to_owned());
    btn.attributes
        .insert("data-request-id".to_owned(), "req-1".to_owned());
    btn.attributes
        .insert("class".to_owned(), "btn primary animate-pulse".to_owned());

    let mut timer = sample_node(3, AriaRole::Generic, "12:00:01");
    timer
        .attributes
        .insert("role".to_owned(), "timer".to_owned());

    let mut polite = sample_node(4, AriaRole::Generic, "3 viewers online");
    polite
        .attributes
        .insert("aria-live".to_owned(), "polite".to_owned());

    let mut canvas = sample_node(5, AriaRole::Generic, "frame-1");
    canvas
        .attributes
        .insert("data-tag".to_owned(), "canvas".to_owned());

    base.upsert_node(btn);
    base.upsert_node(timer);
    base.upsert_node(polite);
    base.upsert_node(canvas);
    base.upsert_node(root);
    base.root_id = Some(NodeId(1));
    base.rebuild_hash_cache();

    // Mutate every volatile attribute and volatile subtree.
    let mut ticked = base.clone();
    let mut btn2 = ticked.nodes[&NodeId(2)].clone();
    btn2.attributes
        .insert("style".to_owned(), "opacity: 0.5".to_owned());
    btn2.attributes
        .insert("nonce".to_owned(), "xyz999".to_owned());
    btn2.attributes
        .insert("data-timestamp".to_owned(), "1700000099".to_owned());
    btn2.attributes
        .insert("data-request-id".to_owned(), "req-99".to_owned());
    btn2.attributes
        .insert("class".to_owned(), "btn primary animate-bounce".to_owned());
    ticked.upsert_node(btn2);

    let mut timer2 = ticked.nodes[&NodeId(3)].clone();
    timer2.text = "12:00:02".to_owned();
    ticked.upsert_node(timer2);

    let mut polite2 = ticked.nodes[&NodeId(4)].clone();
    polite2.text = "7 viewers online".to_owned();
    ticked.upsert_node(polite2);

    let mut canvas2 = ticked.nodes[&NodeId(5)].clone();
    canvas2.text = "frame-42".to_owned();
    ticked.upsert_node(canvas2);

    // Raw Merkle hash MUST detect the changes, while stability_root_hash MUST stay identical.
    assert_ne!(base.merkle_root_hash(), ticked.merkle_root_hash());
    assert_eq!(base.stability_root_hash(), ticked.stability_root_hash());

    // Real semantic change MUST change stability_root_hash.
    let mut semantic_change = ticked.clone();
    let mut btn3 = semantic_change.nodes[&NodeId(2)].clone();
    btn3.text = "Order Placed".to_owned();
    semantic_change.upsert_node(btn3);
    assert_ne!(
        base.stability_root_hash(),
        semantic_change.stability_root_hash()
    );

    // Custom VolatilityFilter with empty exclusions behaves like full hashing.
    let strict_filter = VolatilityFilter {
        excluded_attributes: BTreeSet::new(),
        excluded_roles: BTreeSet::new(),
        excluded_tags: BTreeSet::new(),
        exclude_polite_live_regions: false,
        exclude_animation_classes: false,
    };
    assert_ne!(
        base.stability_root_hash_with_filter(&strict_filter),
        ticked.stability_root_hash_with_filter(&strict_filter)
    );
}

#[test]
fn node_id_registry_preserves_stable_ids_across_attribute_updates_insertions_and_replacements() {
    let html_v1 = r#"<html><head><title>Tasks</title></head><body>
        <main>
            <ul>
                <li id="task-a">Alpha</li>
                <li data-testid="task-b">Beta</li>
                <li>Gamma</li>
            </ul>
            <button id="save-btn">Save</button>
        </main>
    </body></html>"#;

    let doc1 = DomDocument::parse_html(html_v1);
    let bounds1 = compute_layout(&doc1, 1280, 720);
    let g1 = extract_semantic_graph_from_dom("https://tasks.example", &doc1, &bounds1);
    let mut registry = NodeIdRegistry::from_graph(&g1);

    let id_a_v1 = g1
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("task-a"))
        .expect("task-a should exist")
        .id;
    let id_b_v1 = g1
        .nodes
        .values()
        .find(|n| n.attributes.get("data-testid").map(String::as_str) == Some("task-b"))
        .expect("task-b should exist")
        .id;
    let id_gamma_v1 = g1
        .nodes
        .values()
        .find(|n| n.text == "Gamma")
        .expect("Gamma should exist")
        .id;
    let id_btn_v1 = g1
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("save-btn"))
        .expect("save-btn should exist")
        .id;

    // Prepend a new list item, replace task-a's text, update task-b's attribute, and disable save-btn.
    let html_v2 = r#"<html><head><title>Tasks</title></head><body>
        <main>
            <ul>
                <li>Prepended</li>
                <li id="task-a">Alpha Edited</li>
                <li data-testid="task-b" aria-selected="true">Beta</li>
                <li>Gamma</li>
            </ul>
            <button id="save-btn" disabled="disabled">Save</button>
        </main>
    </body></html>"#;

    let doc2 = DomDocument::parse_html(html_v2);
    let bounds2 = compute_layout(&doc2, 1280, 720);
    let extracted2 = extract_semantic_graph_from_dom("https://tasks.example", &doc2, &bounds2);
    let g2 = registry.reconcile_graph(&extracted2);

    let id_a_v2 = g2
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("task-a"))
        .unwrap()
        .id;
    let id_b_v2 = g2
        .nodes
        .values()
        .find(|n| n.attributes.get("data-testid").map(String::as_str) == Some("task-b"))
        .unwrap()
        .id;
    let id_gamma_v2 = g2.nodes.values().find(|n| n.text == "Gamma").unwrap().id;
    let id_btn_v2 = g2
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("save-btn"))
        .unwrap()
        .id;
    let id_prepended = g2
        .nodes
        .values()
        .find(|n| n.text == "Prepended")
        .unwrap()
        .id;

    assert_eq!(id_a_v1, id_a_v2, "HTML id must preserve NodeId");
    assert_eq!(id_b_v1, id_b_v2, "data-testid must preserve NodeId");
    assert_eq!(
        id_gamma_v1, id_gamma_v2,
        "unchanged sibling item must preserve NodeId after prepend"
    );
    assert_eq!(
        id_btn_v1, id_btn_v2,
        "attribute update must preserve NodeId"
    );
    assert!(
        !g1.nodes.contains_key(&id_prepended),
        "newly prepended node must receive a fresh monotonic NodeId"
    );

    let diff = g1.diff(&g2);
    assert!(diff.added.iter().any(|n| n.id == id_prepended));
    assert!(diff.modified.iter().any(|n| n.id == id_a_v1));
    assert!(diff.modified.iter().any(|n| n.id == id_btn_v1));
    assert!(
        !diff.removed.contains(&id_gamma_v1),
        "Gamma should not appear as removed"
    );
}

fn uncached_clone(graph: &SemanticGraph) -> SemanticGraph {
    SemanticGraph {
        url: graph.url.clone(),
        title: graph.title.clone(),
        root_id: graph.root_id,
        focused_id: graph.focused_id,
        nodes: graph.nodes.clone(),
        ..SemanticGraph::default()
    }
}

fn node_ids(nodes: &[SemanticNode]) -> Vec<NodeId> {
    nodes.iter().map(|n| n.id).collect()
}

fn assert_root_parity(g: &SemanticGraph) {
    assert_eq!(g.merkle_root_hash(), uncached_clone(g).merkle_root_hash());
}

fn stats_pair(s: DiffStats) -> (usize, usize) {
    (s.visited_nodes, s.pruned_subtrees)
}

fn build_wide_tree(branches: u64, leaves_per_branch: u64) -> SemanticGraph {
    let mut graph = SemanticGraph::new("https://perf.example.org", "Perf Tree");
    let mut root_children = Vec::with_capacity(branches as usize);
    let mut next_leaf = 2 + branches;
    for b in 0..branches {
        let bid = 2 + b;
        root_children.push(NodeId(bid));
        let mut leaf_ids = Vec::with_capacity(leaves_per_branch as usize);
        for _ in 0..leaves_per_branch {
            let lid = next_leaf;
            next_leaf += 1;
            leaf_ids.push(NodeId(lid));
            let text = format!("Item {lid}");
            graph.upsert_node(sample_node(lid, AriaRole::Paragraph, &text));
        }
        let mut branch = sample_node(bid, AriaRole::Region, &format!("Branch {bid}"));
        branch.children = leaf_ids;
        graph.upsert_node(branch);
    }
    let mut root = sample_node(1, AriaRole::Document, "Perf Tree");
    root.children = root_children;
    graph.upsert_node(root);
    graph.root_id = Some(NodeId(1));
    graph.rebuild_hash_cache();
    graph
}

#[test]
fn merkle_root_hash_fast_path_matches_fallback_across_shapes() {
    let single = build_wide_tree(4, 5);
    assert_root_parity(&single);

    let mut mutated = single.clone();
    mutated.title = "Updated Title".to_owned();
    mutated.upsert_node(sample_node(10, AriaRole::Paragraph, "Edited"));
    mutated.recompute_dirty_hashes();
    assert_root_parity(&mutated);

    let mut forest = SemanticGraph::new("https://forest.example", "Forest");
    forest.upsert_node(sample_node(1, AriaRole::Region, "Root A"));
    forest.upsert_node(sample_node(2, AriaRole::Region, "Root B"));
    forest.root_id = Some(NodeId(1));
    assert_root_parity(&forest);

    let mut direct_edit = single.clone();
    let direct = sample_node(999, AriaRole::Button, "Direct");
    direct_edit.nodes.insert(NodeId(999), direct);
    assert_root_parity(&direct_edit);
}

#[test]
fn diff_with_stats_inline_pruning_preserves_stats_moves_and_removals() {
    let prev = build_wide_tree(3, 4);
    let (same_diff, same_stats) = prev.diff_with_stats(&prev.clone());
    assert!(same_diff.is_empty());
    assert_eq!(stats_pair(same_stats), (0, 1));

    // Title-only change still prunes at root in O(1).
    let mut title_only = prev.clone();
    title_only.title = "Renamed".to_owned();
    let (title_diff, title_stats) = prev.diff_with_stats(&title_only);
    assert!(title_diff.is_empty());
    assert_ne!(title_diff.previous_root_hash, title_diff.current_root_hash);
    assert_eq!(stats_pair(title_stats), (0, 1));

    // Move unmodified leaf (5) and modified leaf (6) from branch 2 to branch 3,
    // remove leaf (7) from branch 2, and add new leaf (99) under branch 3.
    let mut next = prev.clone();
    next.remove_node(NodeId(7));
    next.upsert_node(sample_node(6, AriaRole::Paragraph, "Moved & Modified"));
    next.upsert_node(sample_node(99, AriaRole::Button, "New Leaf"));
    let mut b2 = next.nodes[&NodeId(2)].clone();
    b2.children.retain(|id| !matches!(id.0, 5..=7));
    next.upsert_node(b2);
    let mut b3 = next.nodes[&NodeId(3)].clone();
    b3.children.extend([NodeId(5), NodeId(6), NodeId(99)]);
    next.upsert_node(b3);
    next.recompute_dirty_hashes();

    let (fast_diff, stats) = prev.diff_with_stats(&next);
    let fallback = uncached_clone(&prev).diff(&uncached_clone(&next));
    assert_eq!(fast_diff, fallback);
    assert_eq!(node_ids(&fast_diff.added), vec![NodeId(99)]);
    assert_eq!(fast_diff.removed, vec![NodeId(7)]);
    assert_eq!(
        node_ids(&fast_diff.modified),
        vec![NodeId(2), NodeId(3), NodeId(6)]
    );
    // Visited: root(1), b2, b3, modified moved leaf(6); Pruned: b4(1) + b2(1) + b3(4+1).
    assert_eq!(stats_pair(stats), (4, 7));
}

#[test]
fn diff_with_stats_detects_mutations_inside_single_and_nested_wrappers() {
    // Tree: root(1) -> [branch(2) -> [4, 5, 6], branch(3) -> [7, 8, 9]].
    let prev = build_wide_tree(2, 3);

    // 1. Single wrapper around branch(2) with an edit, an addition, a removal, and an unchanged leaf.
    let mut single_wrapped = prev.clone();
    single_wrapped.remove_node(NodeId(6));
    single_wrapped.upsert_node(sample_node(5, AriaRole::Paragraph, "Edited Inside Wrapper"));
    single_wrapped.upsert_node(sample_node(101, AriaRole::Button, "Added Inside Wrapper"));
    let mut b2 = single_wrapped.nodes[&NodeId(2)].clone();
    b2.children = vec![NodeId(4), NodeId(5), NodeId(101)];
    single_wrapped.upsert_node(b2);
    let mut wrapper = sample_node(100, AriaRole::Region, "Single Wrapper");
    wrapper.children = vec![NodeId(2)];
    single_wrapped.upsert_node(wrapper);
    let mut root = single_wrapped.nodes[&NodeId(1)].clone();
    root.children = vec![NodeId(100), NodeId(3)];
    single_wrapped.upsert_node(root);
    single_wrapped.recompute_dirty_hashes();

    let (fast_diff, stats) = prev.diff_with_stats(&single_wrapped);
    let fallback = uncached_clone(&prev).diff(&uncached_clone(&single_wrapped));
    assert_eq!(fast_diff, fallback);
    assert_eq!(node_ids(&fast_diff.added), vec![NodeId(100), NodeId(101)]);
    assert_eq!(fast_diff.removed, vec![NodeId(6)]);
    assert_eq!(
        node_ids(&fast_diff.modified),
        vec![NodeId(1), NodeId(2), NodeId(5)]
    );
    // Visited: root(1), branch(2), leaf(5); Pruned: branch(3), leaf(4).
    assert_eq!(stats_pair(stats), (3, 2));

    // 2. Nested wrappers: root(1) -> outer(200) -> inner(201) -> branch(2).
    let mut nested_wrapped = prev.clone();
    nested_wrapped.remove_node(NodeId(6));
    nested_wrapped.upsert_node(sample_node(5, AriaRole::Paragraph, "Edited Deeply"));
    nested_wrapped.upsert_node(sample_node(102, AriaRole::Button, "Added Deeply"));
    let mut b2_nested = nested_wrapped.nodes[&NodeId(2)].clone();
    b2_nested.children = vec![NodeId(4), NodeId(5), NodeId(102)];
    nested_wrapped.upsert_node(b2_nested);
    let mut inner_wrapper = sample_node(201, AriaRole::Article, "Inner Wrapper");
    inner_wrapper.children = vec![NodeId(2)];
    nested_wrapped.upsert_node(inner_wrapper);
    let mut outer_wrapper = sample_node(200, AriaRole::Region, "Outer Wrapper");
    outer_wrapper.children = vec![NodeId(201)];
    nested_wrapped.upsert_node(outer_wrapper);
    let mut root_nested = nested_wrapped.nodes[&NodeId(1)].clone();
    root_nested.children = vec![NodeId(200), NodeId(3)];
    nested_wrapped.upsert_node(root_nested);
    nested_wrapped.recompute_dirty_hashes();

    let (nested_diff, nested_stats) = prev.diff_with_stats(&nested_wrapped);
    let nested_fallback = uncached_clone(&prev).diff(&uncached_clone(&nested_wrapped));
    assert_eq!(nested_diff, nested_fallback);
    assert_eq!(
        node_ids(&nested_diff.added),
        vec![NodeId(102), NodeId(200), NodeId(201)]
    );
    assert_eq!(nested_diff.removed, vec![NodeId(6)]);
    assert_eq!(
        node_ids(&nested_diff.modified),
        vec![NodeId(1), NodeId(2), NodeId(5)]
    );
    assert_eq!(stats_pair(nested_stats), (3, 2));
}

#[test]
fn diff_with_stats_prunes_unchanged_wrapped_subtree_in_o1() {
    let prev = build_wide_tree(3, 5);
    let mut next = prev.clone();
    let mut wrapper = sample_node(100, AriaRole::Region, "Pure Wrapper");
    wrapper.children = vec![NodeId(2)];
    next.upsert_node(wrapper);
    let mut root = next.nodes[&NodeId(1)].clone();
    root.children = vec![NodeId(100), NodeId(3), NodeId(4)];
    next.upsert_node(root);
    next.recompute_dirty_hashes();

    let (fast_diff, stats) = prev.diff_with_stats(&next);
    let fallback = uncached_clone(&prev).diff(&uncached_clone(&next));
    assert_eq!(fast_diff, fallback);
    assert_eq!(node_ids(&fast_diff.added), vec![NodeId(100)]);
    assert!(fast_diff.removed.is_empty());
    assert_eq!(node_ids(&fast_diff.modified), vec![NodeId(1)]);
    // Visited: root(1) only; Pruned: branch(3), branch(4), and wrapped branch(2) in O(1).
    assert_eq!(stats_pair(stats), (1, 3));
}

#[test]
fn diff_with_stats_handles_unwrapping_into_new_wrapper() {
    let mut prev = SemanticGraph::new("https://unwrap.example", "Unwrap");
    prev.upsert_node(sample_node(4, AriaRole::Paragraph, "Unchanged Leaf"));
    prev.upsert_node(sample_node(5, AriaRole::Paragraph, "Leaf Before"));
    prev.upsert_node(sample_node(6, AriaRole::Paragraph, "Other Branch Leaf"));
    let mut b2 = sample_node(2, AriaRole::Region, "Branch 2");
    b2.children = vec![NodeId(4), NodeId(5)];
    prev.upsert_node(b2);
    let mut b3 = sample_node(3, AriaRole::Region, "Branch 3");
    b3.children = vec![NodeId(6)];
    prev.upsert_node(b3);
    let mut old_wrapper = sample_node(200, AriaRole::Article, "Old Wrapper");
    old_wrapper.children = vec![NodeId(2)];
    prev.upsert_node(old_wrapper);
    let mut root = sample_node(1, AriaRole::Document, "Unwrap");
    root.children = vec![NodeId(200), NodeId(3)];
    prev.upsert_node(root);
    prev.root_id = Some(NodeId(1));
    prev.rebuild_hash_cache();

    let mut next = prev.clone();
    next.remove_node(NodeId(200));
    next.upsert_node(sample_node(5, AriaRole::Paragraph, "Leaf After"));
    next.upsert_node(sample_node(202, AriaRole::Button, "New Child"));
    let mut b2_next = next.nodes[&NodeId(2)].clone();
    b2_next.children = vec![NodeId(4), NodeId(5), NodeId(202)];
    next.upsert_node(b2_next);
    let mut new_wrapper = sample_node(201, AriaRole::Region, "New Wrapper");
    new_wrapper.children = vec![NodeId(2)];
    next.upsert_node(new_wrapper);
    let mut root_next = next.nodes[&NodeId(1)].clone();
    root_next.children = vec![NodeId(201), NodeId(3)];
    next.upsert_node(root_next);
    next.recompute_dirty_hashes();

    let (fast_diff, stats) = prev.diff_with_stats(&next);
    let fallback = uncached_clone(&prev).diff(&uncached_clone(&next));
    assert_eq!(fast_diff, fallback);
    assert_eq!(node_ids(&fast_diff.added), vec![NodeId(201), NodeId(202)]);
    assert_eq!(fast_diff.removed, vec![NodeId(200)]);
    assert_eq!(
        node_ids(&fast_diff.modified),
        vec![NodeId(1), NodeId(2), NodeId(5)]
    );
    // Visited: root(1), branch(2), leaf(5); Pruned: branch(3), leaf(4).
    assert_eq!(stats_pair(stats), (3, 2));
}

#[test]
fn diff_reconciled_wrapped_subtree_matches_uncached_fallback() {
    let html_v1 = r#"<html><head><title>Dashboard</title></head><body>
        <main id="main-area">
            <section id="card" data-testid="user-card">
                <h2 id="card-title">Profile</h2>
                <p data-testid="card-status">Active</p>
                <button id="delete-btn">Delete</button>
            </section>
            <aside id="sidebar"><p>Unchanged sidebar</p></aside>
        </main>
    </body></html>"#;

    let html_v2 = r#"<html><head><title>Dashboard</title></head><body>
        <main id="main-area">
            <article aria-label="Highlighted Wrapper">
                <section id="card" data-testid="user-card">
                    <h2 id="card-title">Profile</h2>
                    <p data-testid="card-status">Suspended</p>
                    <a id="restore-link" href="/restore">Restore</a>
                </section>
            </article>
            <aside id="sidebar"><p>Unchanged sidebar</p></aside>
        </main>
    </body></html>"#;

    let mut registry = NodeIdRegistry::new();

    let doc1 = DomDocument::parse_html(html_v1);
    let extracted1 =
        extract_semantic_graph_from_dom("https://dash.example", &doc1, &LayoutBoundsMap::new());
    let g1 = registry.reconcile_graph(&extracted1);

    let doc2 = DomDocument::parse_html(html_v2);
    let extracted2 =
        extract_semantic_graph_from_dom("https://dash.example", &doc2, &LayoutBoundsMap::new());
    let g2 = registry.reconcile_graph(&extracted2);

    let find_by_attr = |g: &SemanticGraph, key: &str, val: &str| {
        g.nodes
            .values()
            .find(|n| n.attributes.get(key).map(String::as_str) == Some(val))
            .map(|n| n.id)
    };

    let card_v1 = find_by_attr(&g1, "id", "card").expect("card in v1");
    let card_v2 = find_by_attr(&g2, "id", "card").expect("card in v2");
    let status_v1 = find_by_attr(&g1, "data-testid", "card-status").expect("status in v1");
    let status_v2 = find_by_attr(&g2, "data-testid", "card-status").expect("status in v2");
    let delete_v1 = find_by_attr(&g1, "id", "delete-btn").expect("delete-btn in v1");
    let restore_v2 = find_by_attr(&g2, "id", "restore-link").expect("restore-link in v2");

    assert_eq!(card_v1, card_v2, "wrapped card must preserve NodeId");
    assert_eq!(status_v1, status_v2, "wrapped status must preserve NodeId");

    let (fast_diff, stats) = g1.diff_with_stats(&g2);
    let fallback = uncached_clone(&g1).diff(&uncached_clone(&g2));
    assert_eq!(fast_diff, fallback);
    assert!(
        fast_diff.modified.iter().any(|n| n.id == status_v1),
        "modified status inside wrapped subtree must be reported"
    );
    assert!(
        fast_diff.removed.contains(&delete_v1),
        "removed button inside wrapped subtree must be reported"
    );
    assert!(
        fast_diff.added.iter().any(|n| n.id == restore_v2),
        "added link inside wrapped subtree must be reported"
    );
    assert!(
        stats.pruned_subtrees >= 2,
        "unchanged sidebar and card title should be pruned in O(1)"
    );
}

#[test]
fn diff_with_stats_handles_cycles_and_max_dom_depth_safely() {
    // Cyclic graph satisfying single-rooted parent_links count: 1 -> 2 -> 3 -> 2.
    let mut prev_cycle = SemanticGraph::new("https://cycle.example", "Cycle");
    for (id, role, text, child) in [
        (1, AriaRole::Document, "Root", 2),
        (2, AriaRole::Region, "A", 3),
        (3, AriaRole::Region, "B", 2),
    ] {
        let mut node = sample_node(id, role, text);
        node.children = vec![NodeId(child)];
        prev_cycle.upsert_node(node);
    }
    prev_cycle.root_id = Some(NodeId(1));
    prev_cycle.rebuild_hash_cache();

    let mut next_cycle = prev_cycle.clone();
    let mut n3_mod = next_cycle.nodes[&NodeId(3)].clone();
    n3_mod.text = "B-updated".to_owned();
    next_cycle.upsert_node(n3_mod);
    next_cycle.rebuild_hash_cache();

    let (cycle_diff, cycle_stats) = prev_cycle.diff_with_stats(&next_cycle);
    let cycle_fallback = uncached_clone(&prev_cycle).diff(&uncached_clone(&next_cycle));
    assert_eq!(cycle_diff, cycle_fallback);
    assert_eq!(cycle_stats.visited_nodes, 3);

    // Chain deeper than MAX_DOM_DEPTH: child at depth MAX_DOM_DEPTH + 1 must not be counted.
    let chain_len = (MAX_DOM_DEPTH + 3) as u64;
    let mut prev_deep = SemanticGraph::new("https://deep.example", "Deep");
    for i in 1..=chain_len {
        let mut node = sample_node(i, AriaRole::Region, &format!("D{i}"));
        if i < chain_len {
            node.children = vec![NodeId(i + 1)];
        }
        prev_deep.upsert_node(node);
    }
    prev_deep.root_id = Some(NodeId(1));
    prev_deep.rebuild_hash_cache();

    let mut next_deep = prev_deep.clone();
    let target = (MAX_DOM_DEPTH + 1) as u64;
    let mut deep_mod = next_deep.nodes[&NodeId(target)].clone();
    deep_mod.text = "Mutated at MAX_DOM_DEPTH".to_owned();
    next_deep.upsert_node(deep_mod);
    next_deep.recompute_dirty_hashes();

    let (deep_diff, deep_stats) = prev_deep.diff_with_stats(&next_deep);
    assert_eq!(node_ids(&deep_diff.modified), vec![NodeId(target)]);
    assert_eq!(stats_pair(deep_stats), (MAX_DOM_DEPTH + 1, 0));
}

#[test]
fn warm_cache_2000_node_diff_prunes_unchanged_subtrees_with_fallback_parity() {
    let prev = build_wide_tree(20, 99);
    assert_eq!(prev.nodes.len(), 2001);

    let (zero_diff, zero_stats) = prev.diff_with_stats(&prev.clone());
    assert!(zero_diff.is_empty());
    assert_eq!(stats_pair(zero_stats), (0, 1));

    // ~5% dirty diff: mutate 100 leaves across the first 5 branches (20 leaves per branch).
    let mut next = prev.clone();
    let mut mutated_ids = Vec::with_capacity(100);
    for b in 0..5u64 {
        let first_leaf = 22 + b * 99;
        for offset in 0..20u64 {
            let lid = first_leaf + offset;
            mutated_ids.push(NodeId(lid));
            let text = format!("Updated {lid}");
            next.upsert_node(sample_node(lid, AriaRole::Paragraph, &text));
        }
    }
    next.recompute_dirty_hashes();

    let (diff, stats) = prev.diff_with_stats(&next);
    assert_eq!(diff, uncached_clone(&prev).diff(&uncached_clone(&next)));
    assert_eq!(node_ids(&diff.modified), mutated_ids);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    // Visited: 1 root + 5 dirty branches + 100 dirty leaves = 106.
    // Pruned: 15 untouched branches + 5 * 79 untouched leaves = 410.
    assert_eq!(stats_pair(stats), (106, 410));
}

#[test]
fn preserves_html_and_inline_lang_attributes_with_whitespace_fallback() {
    // 1. `<html lang>` applies to root SemanticNode when `<body>` has no `lang`,
    //    and inline `<span lang>` wrappers are preserved instead of hoisted away.
    let html = r#"<html lang="  en-US  "><head><title>Lang Test</title></head><body>
        <p>Hello <span lang=" fr "><em>Bonjour</em></span> world</p>
        <span lang="   "><span>Whitespace Wrapper</span></span>
    </body></html>"#;
    let doc = DomDocument::parse_html(html);
    let bounds = compute_layout(&doc, 1280, 720);
    let graph = extract_semantic_graph_from_dom("https://lang.example", &doc, &bounds);

    let root_id = graph.root_id.expect("root_id should exist");
    let root = &graph.nodes[&root_id];
    assert_eq!(
        root.attributes.get("lang").map(String::as_str),
        Some("en-US")
    );

    let fr_span = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("lang").map(String::as_str) == Some("fr"))
        .expect("inline <span lang=\"fr\"> wrapper must be preserved");
    assert!(!fr_span.children.is_empty());

    assert!(
        !graph.nodes.values().any(|n| n
            .attributes
            .get("lang")
            .is_some_and(|v| v.trim().is_empty())),
        "whitespace-only lang attributes must not be retained"
    );
    // Ensure `select_all_exact_text` behavior via `body_or_root()` is untouched.
    assert!(doc.select_all_exact_text().contains("Bonjour"));

    // 2. Non-empty `<body lang>` takes precedence over `<html lang>`.
    let body_override_html = r#"<html lang="en"><body lang="de"><p>Hallo</p></body></html>"#;
    let doc_override = DomDocument::parse_html(body_override_html);
    let graph_override = extract_semantic_graph_from_dom(
        "https://lang.example/de",
        &doc_override,
        &LayoutBoundsMap::new(),
    );
    let root_override = &graph_override.nodes[&graph_override.root_id.expect("root_id")];
    assert_eq!(
        root_override.attributes.get("lang").map(String::as_str),
        Some("de")
    );

    // 3. Whitespace-only `<body lang="   ">` falls back to `<html lang="es">`.
    let ws_body_html = r#"<html lang="es"><body lang="   "><p>Hola</p></body></html>"#;
    let doc_ws_body = DomDocument::parse_html(ws_body_html);
    let graph_ws_body = extract_semantic_graph_from_dom(
        "https://lang.example/es",
        &doc_ws_body,
        &LayoutBoundsMap::new(),
    );
    let root_ws_body = &graph_ws_body.nodes[&graph_ws_body.root_id.expect("root_id")];
    assert_eq!(
        root_ws_body.attributes.get("lang").map(String::as_str),
        Some("es")
    );

    // 4. Whitespace-only `<html lang="   ">` leaves root without `lang`.
    let ws_html = r#"<html lang="   "><body><p>Neutral</p></body></html>"#;
    let doc_ws = DomDocument::parse_html(ws_html);
    let graph_ws = extract_semantic_graph_from_dom(
        "https://lang.example/none",
        &doc_ws,
        &LayoutBoundsMap::new(),
    );
    let root_ws = &graph_ws.nodes[&graph_ws.root_id.expect("root_id")];
    assert!(!root_ws.attributes.contains_key("lang"));
}

#[test]
fn resolves_aria_labelledby_and_describedby_with_cycle_guards() {
    let html = r#"<html><body>
        <span id="lbl-first">Billing</span>
        <span id="lbl-second" hidden>Address</span>
        <input id="addr" type="text" aria-labelledby="lbl-first missing lbl-second"
               aria-label="Fallback Label" placeholder="Ignored"
               aria-describedby="desc-1 desc-2" />
        <p id="desc-1">Enter street and number.</p>
        <p id="desc-2" hidden>PO boxes are not supported.</p>

        <button id="self-ref" aria-labelledby="self-ref" aria-describedby="self-ref">Self Button</button>
        <div id="cyc-a" role="button" aria-labelledby="cyc-b" aria-describedby="cyc-b">Alpha</div>
        <div id="cyc-b" role="button" aria-labelledby="cyc-a" aria-describedby="cyc-a">Beta</div>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://accname.example", &doc, &LayoutBoundsMap::new());

    let addr = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("addr"))
        .expect("addr input should exist");
    assert_eq!(addr.text, "Billing Address");
    assert_eq!(
        addr.attributes.get("aria-description").map(String::as_str),
        Some("Enter street and number. PO boxes are not supported.")
    );

    let self_ref = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("self-ref"))
        .expect("self-ref button should exist");
    assert_eq!(self_ref.text, "Self Button");
    assert!(!self_ref.attributes.contains_key("aria-description"));

    let cyc_a = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("cyc-a"))
        .expect("cyc-a should exist");
    let cyc_b = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("cyc-b"))
        .expect("cyc-b should exist");
    assert_eq!(cyc_a.text, "Beta");
    assert_eq!(
        cyc_a.attributes.get("aria-description").map(String::as_str),
        Some("Beta")
    );
    assert_eq!(cyc_b.text, "Alpha");
    assert_eq!(
        cyc_b.attributes.get("aria-description").map(String::as_str),
        Some("Alpha")
    );
}

#[test]
fn resolves_label_for_wrapping_label_fieldset_legend_table_caption_and_title_fallback() {
    let html = r#"<html><body>
        <label for="email-input">Work Email</label>
        <input id="email-input" type="email" placeholder="you@corp.example" title="Email tooltip" />

        <label>Account Bio <textarea id="bio-input">Current user bio text</textarea> (public)</label>
        <label>Region <select id="region-select"><option>US</option><option>EU</option></select></label>
        <label for="other-id">Wrong Label <input id="unmatched-input" type="text" title="Fallback Title" /></label>

        <fieldset>
            <legend>Shipping Preferences</legend>
            <input id="gift-opt" type="checkbox" title="Gift wrap" />
        </fieldset>

        <table>
            <caption>Quarterly Revenue</caption>
            <tr><th>Q1</th><td>100</td></tr>
        </table>

        <input id="title-only" type="text" placeholder="   " value="   " title="Search query" />
        <button id="icon-btn" title="Close dialog"></button>
    </body></html>"#;

    let doc = DomDocument::parse_html(html);
    let graph =
        extract_semantic_graph_from_dom("https://forms.example", &doc, &LayoutBoundsMap::new());

    let email = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("email-input"))
        .expect("email input should exist");
    assert_eq!(email.text, "Work Email");

    let bio = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("bio-input"))
        .expect("bio textarea should exist");
    assert_eq!(bio.text, "Account Bio (public)");

    let region = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("region-select"))
        .expect("region select should exist");
    assert_eq!(region.text, "Region");

    let unmatched = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("unmatched-input"))
        .expect("unmatched input should exist");
    assert_eq!(unmatched.text, "Fallback Title");

    let fieldset = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Group && n.text == "Shipping Preferences")
        .expect("fieldset should be preserved as AriaRole::Group with legend accessible name");
    assert_eq!(fieldset.role, AriaRole::Group);
    assert_eq!(fieldset.text, "Shipping Preferences");
    assert_eq!(AriaRole::Group.as_str(), "Group");
    assert_eq!(AriaRole::from_aria_attr("group"), Some(AriaRole::Group));

    let explicit_group_doc = DomDocument::parse_html(
        r#"<html><body><div role="group" aria-label="Filters"><button>Reset</button></div></body></html>"#,
    );
    let explicit_group_graph = extract_semantic_graph_from_dom(
        "https://forms.example/group",
        &explicit_group_doc,
        &LayoutBoundsMap::new(),
    );
    let explicit_group = explicit_group_graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Group && n.text == "Filters")
        .expect("role=\"group\" should map to AriaRole::Group");
    assert_eq!(explicit_group.role, AriaRole::Group);

    let table = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Table)
        .expect("table should exist");
    assert_eq!(table.text, "Quarterly Revenue");

    let title_only = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("title-only"))
        .expect("title-only input should exist");
    assert_eq!(title_only.text, "Search query");

    let icon_btn = graph
        .nodes
        .values()
        .find(|n| n.attributes.get("id").map(String::as_str) == Some("icon-btn"))
        .expect("icon-btn should exist");
    assert_eq!(icon_btn.text, "Close dialog");
}

#[test]
fn is_hidden_matches_aria_states_across_aria_and_html_cases() {
    let aria_values = [
        None,
        Some(""),
        Some("true"),
        Some("TRUE"),
        Some("  TrUe \t"),
        Some("1"),
        Some("mixed"),
        Some("MiXeD"),
        Some("false"),
        Some("FALSE"),
        Some(" 0 "),
        Some("invalid"),
    ];
    let html_values = [
        None,
        Some(""),
        Some("hidden"),
        Some("true"),
        Some("false"),
        Some("FALSE"),
        Some("  False "),
    ];

    let mut id = 1u64;
    for aria in aria_values {
        for html in html_values {
            let mut node = SemanticNode::new(NodeId(id), AriaRole::Generic, "item");
            id += 1;
            node.attributes
                .insert("aria-label".to_owned(), "Extra".to_owned());
            node.attributes.insert("value".to_owned(), "42".to_owned());
            if let Some(a) = aria {
                node.attributes
                    .insert("aria-hidden".to_owned(), a.to_owned());
            }
            if let Some(h) = html {
                node.attributes.insert("hidden".to_owned(), h.to_owned());
            }
            assert_eq!(
                node.is_hidden(),
                node.aria_states().hidden,
                "is_hidden mismatch for aria-hidden={aria:?}, hidden={html:?}"
            );
        }
    }

    // Spot-check key precedence cases explicitly.
    let mut overridden = SemanticNode::new(NodeId(900), AriaRole::Button, "Shown");
    overridden
        .attributes
        .insert("aria-hidden".to_owned(), "FALSE".to_owned());
    overridden
        .attributes
        .insert("hidden".to_owned(), String::new());
    assert!(!overridden.is_hidden());

    let mut fallback = SemanticNode::new(NodeId(901), AriaRole::Button, "Hidden");
    fallback
        .attributes
        .insert("aria-hidden".to_owned(), "bogus".to_owned());
    fallback
        .attributes
        .insert("hidden".to_owned(), "hidden".to_owned());
    assert!(fallback.is_hidden());
}

#[test]
fn unflushed_dirty_graph_diff_and_stats_match_flushed_graph() {
    let mut base = SemanticGraph::new("https://example.org/dashboard", "Dashboard");
    base.root_id = Some(NodeId(1));

    let mut root = sample_node(1, AriaRole::Document, "Dashboard");
    root.children = vec![NodeId(2), NodeId(3), NodeId(4)];
    base.upsert_node(root);

    let mut nav = sample_node(2, AriaRole::Navigation, "Nav");
    nav.children = vec![NodeId(5), NodeId(6)];
    base.upsert_node(nav);
    base.upsert_node(sample_node(5, AriaRole::Link, "Home"));
    base.upsert_node(sample_node(6, AriaRole::Link, "Settings"));

    let mut main = sample_node(3, AriaRole::Main, "Main");
    main.children = vec![NodeId(7), NodeId(8), NodeId(9)];
    base.upsert_node(main);
    base.upsert_node(sample_node(7, AriaRole::Heading, "Overview"));
    base.upsert_node(sample_node(8, AriaRole::Paragraph, "Stable body"));
    base.upsert_node(sample_node(9, AriaRole::Button, "Refresh"));

    let mut footer = sample_node(4, AriaRole::ContentInfo, "Footer");
    footer.children = vec![NodeId(10)];
    base.upsert_node(footer);
    base.upsert_node(sample_node(10, AriaRole::Paragraph, "Copyright"));

    base.rebuild_hash_cache();
    assert_eq!(base.dirty_len(), 0);

    // Mutate via upsert_node and remove_node WITHOUT calling recompute_dirty_hashes.
    let mut dirty = base.clone();
    dirty.upsert_node(sample_node(9, AriaRole::Button, "Refreshing..."));
    let mut updated_main = dirty
        .nodes
        .get(&NodeId(3))
        .expect("main node should exist")
        .clone();
    updated_main.children = vec![NodeId(7), NodeId(9), NodeId(11)];
    dirty.upsert_node(updated_main);
    dirty.upsert_node(sample_node(11, AriaRole::Status, "Live update"));
    assert!(dirty.remove_node(NodeId(8)).is_some());
    assert!(dirty.dirty_len() > 0);
    assert!(matches!(
        dirty.resolved_subtree_hashes(),
        SubtreeHashView::Overlay { .. }
    ));

    let mut flushed = dirty.clone();
    assert!(flushed.recompute_dirty_hashes() > 0);
    assert_eq!(flushed.dirty_len(), 0);
    assert!(matches!(
        flushed.resolved_subtree_hashes(),
        SubtreeHashView::Borrowed(_)
    ));

    assert_eq!(dirty.merkle_root_hash(), flushed.merkle_root_hash());

    let (dirty_diff, dirty_stats) = base.diff_with_stats(&dirty);
    let (flushed_diff, flushed_stats) = base.diff_with_stats(&flushed);
    assert_eq!(dirty_diff, flushed_diff);
    assert_eq!(dirty_stats, flushed_stats);
    assert_eq!(dirty_diff.added.len(), 1);
    assert_eq!(dirty_diff.added[0].id, NodeId(11));
    assert_eq!(dirty_diff.removed, vec![NodeId(8)]);
    assert_eq!(
        dirty_diff.modified.iter().map(|n| n.id).collect::<Vec<_>>(),
        vec![NodeId(3), NodeId(9)]
    );

    // Also verify when `self` (previous) is unflushed dirty and `next` is flushed.
    let (rev_dirty_diff, rev_dirty_stats) = dirty.diff_with_stats(&base);
    let (rev_flushed_diff, rev_flushed_stats) = flushed.diff_with_stats(&base);
    assert_eq!(rev_dirty_diff, rev_flushed_diff);
    assert_eq!(rev_dirty_stats, rev_flushed_stats);
}

#[test]
fn reconcile_graph_owned_matches_reconcile_graph_across_all_five_passes() {
    let html_v1 = r#"<html><head><title>App</title></head><body>
        <main>
            <button id="save-btn">Save</button>
            <button data-testid="cancel-btn">Cancel</button>
            <p>Exact match paragraph</p>
            <ul>
                <li>Alpha item</li>
                <li>Beta item</li>
            </ul>
            <span>Initial status</span>
        </main>
    </body></html>"#;

    // v2 exercises all five matching passes plus fresh allocation:
    // - Pass 1 (HTML `id`): `#save-btn` text changes and moves position.
    // - Pass 2 (`data-testid`): `[data-testid="cancel-btn"]` text changes.
    // - Pass 3 (exact signature): `<p>Exact match paragraph</p>` unchanged in place.
    // - Pass 4 (named signature): `<li>Inserted</li>` shifts `Alpha item` and `Beta item`.
    // - Pass 5 (positional signature): `<span>Updated status</span>` updates text in place.
    let html_v2 = r#"<html><head><title>App</title></head><body>
        <main>
            <button data-testid="cancel-btn">Dismiss</button>
            <button id="save-btn">Saving...</button>
            <p>Exact match paragraph</p>
            <ul>
                <li>Inserted</li>
                <li>Alpha item</li>
                <li>Beta item</li>
            </ul>
            <span>Updated status</span>
        </main>
    </body></html>"#;

    let doc1 = DomDocument::parse_html(html_v1);
    let doc2 = DomDocument::parse_html(html_v2);
    let bounds = LayoutBoundsMap::new();

    let g1 = extract_semantic_graph_from_dom("https://app.example", &doc1, &bounds);
    let g2_hashed = extract_semantic_graph_from_dom("https://app.example", &doc2, &bounds);
    let (g2_unhashed, _) =
        extract_semantic_graph_with_dom_map_unhashed("https://app.example", &doc2, &bounds);

    let mut reg_borrowed = NodeIdRegistry::from_graph(&g1);
    let mut reg_owned = NodeIdRegistry::from_graph(&g1);

    let reconciled_borrowed = reg_borrowed.reconcile_graph(&g2_hashed);
    let reconciled_owned = reg_owned.reconcile_graph_owned(g2_unhashed);

    assert_eq!(reconciled_owned, reconciled_borrowed);
    assert_eq!(
        reconciled_owned.merkle_root_hash(),
        reconciled_borrowed.merkle_root_hash()
    );
    assert_eq!(
        reconciled_owned.nodes.keys().copied().collect::<Vec<_>>(),
        reconciled_borrowed
            .nodes
            .keys()
            .copied()
            .collect::<Vec<_>>()
    );

    // Run a second consecutive reconciliation to verify single-pass index updates match identically.
    let html_v3 = r#"<html><head><title>App</title></head><body>
        <main>
            <button data-testid="cancel-btn">Close</button>
            <button id="save-btn">Saved</button>
            <p>Exact match paragraph</p>
            <ul>
                <li>Another</li>
                <li>Inserted</li>
                <li>Alpha item</li>
                <li>Beta item</li>
            </ul>
            <span>Final status</span>
        </main>
    </body></html>"#;
    let doc3 = DomDocument::parse_html(html_v3);
    let g3_hashed = extract_semantic_graph_from_dom("https://app.example", &doc3, &bounds);
    let (g3_unhashed, _) =
        extract_semantic_graph_with_dom_map_unhashed("https://app.example", &doc3, &bounds);

    let reconciled_borrowed_3 = reg_borrowed.reconcile_graph(&g3_hashed);
    let reconciled_owned_3 = reg_owned.reconcile_graph_owned(g3_unhashed);
    assert_eq!(reconciled_owned_3, reconciled_borrowed_3);
    assert_eq!(
        reconciled_owned_3.merkle_root_hash(),
        reconciled_borrowed_3.merkle_root_hash()
    );
}

#[test]
fn same_url_refresh_and_recompute_rebuild_hash_cache_only_once() {
    use crate::backend::PureRustWebEngine;

    let mut engine = PureRustWebEngine::new();
    let url = "https://refresh.example/page";
    let html_v1 = r#"<html><head><title>Refresh</title></head><body>
        <main>
            <h1 id="title">Dashboard</h1>
            <button id="action">Run</button>
            <p>Status: idle</p>
        </main>
    </body></html>"#;
    let html_v2 = r#"<html><head><title>Refresh</title></head><body>
        <main>
            <h1 id="title">Dashboard</h1>
            <button id="action">Running</button>
            <p>Status: active</p>
        </main>
    </body></html>"#;

    // Initial load on a new URL builds hash cache once.
    reset_rebuild_hash_cache_count();
    engine.load_html(url, html_v1);
    assert_eq!(
        rebuild_hash_cache_count(),
        1,
        "initial load_html should rebuild hash cache exactly once"
    );

    // Same-URL reload reconciles via owned path and builds hash cache only once.
    reset_rebuild_hash_cache_count();
    engine.load_html(url, html_v2);
    assert_eq!(
        rebuild_hash_cache_count(),
        1,
        "same-URL load_html should rebuild hash cache exactly once"
    );

    // Layout/media recompute via set_viewport reconciles via owned path and builds hash cache once.
    reset_rebuild_hash_cache_count();
    engine.set_viewport(800, 600);
    assert_eq!(
        rebuild_hash_cache_count(),
        1,
        "recompute_styles_layout_and_graph should rebuild hash cache exactly once"
    );
}

#[test]
#[ignore = "release performance benchmark; run with --release -- --ignored --nocapture"]
fn bench_2000_node_diff_and_reconciliation() {
    use std::time::Instant;

    fn build_2000_node_tree() -> SemanticGraph {
        let mut graph = SemanticGraph::new("https://bench.example/app", "Bench 2000");
        graph.root_id = Some(NodeId(1));

        // 1 root + 40 sections * (1 section + 49 items) = 1 + 40*50 = 2001 nodes (trim to 2000).
        let mut root_children = Vec::with_capacity(40);
        let mut next_id = 2u64;
        for s in 0..40 {
            let sec_id = NodeId(next_id);
            next_id += 1;
            root_children.push(sec_id);

            let leaf_count = if s == 39 { 48 } else { 49 };
            let mut sec_children = Vec::with_capacity(leaf_count);
            for i in 0..leaf_count {
                let leaf_id = NodeId(next_id);
                next_id += 1;
                sec_children.push(leaf_id);
                let mut leaf = sample_node(
                    leaf_id.0,
                    if i % 3 == 0 {
                        AriaRole::Button
                    } else if i % 3 == 1 {
                        AriaRole::Link
                    } else {
                        AriaRole::Paragraph
                    },
                    &format!("Section {s} item {i} content"),
                );
                if i % 10 == 0 {
                    leaf.attributes
                        .insert("id".to_owned(), format!("item-{s}-{i}"));
                } else if i % 10 == 5 {
                    leaf.attributes
                        .insert("data-testid".to_owned(), format!("tid-{s}-{i}"));
                }
                graph.nodes.insert(leaf_id, leaf);
            }
            let mut sec = sample_node(sec_id.0, AriaRole::Region, &format!("Section {s}"));
            sec.children = sec_children;
            graph.nodes.insert(sec_id, sec);
        }
        let mut root = sample_node(1, AriaRole::Document, "Bench 2000");
        root.children = root_children;
        graph.nodes.insert(NodeId(1), root);
        graph.rebuild_hash_cache();
        assert_eq!(graph.nodes.len(), 2000);
        graph
    }

    fn median_ms(mut samples: Vec<f64>) -> f64 {
        samples.sort_by(f64::total_cmp);
        samples[samples.len() / 2]
    }

    let base = build_2000_node_tree();

    // 1-node dirty mutation (unflushed vs flushed).
    let mut dirty_1 = base.clone();
    dirty_1.upsert_node(sample_node(100, AriaRole::Button, "Mutated single leaf"));
    let mut warm_1 = dirty_1.clone();
    warm_1.recompute_dirty_hashes();

    // 5% (100-node) dirty mutation (unflushed vs flushed).
    let mut dirty_5pct = base.clone();
    for step in 0..100u64 {
        let id = 3 + step * 19;
        if let Some(existing) = dirty_5pct.nodes.get(&NodeId(id)).cloned() {
            let mut updated = existing;
            updated.text = format!("Mutated 5pct {step}");
            dirty_5pct.upsert_node(updated);
        }
    }
    let mut warm_5pct = dirty_5pct.clone();
    warm_5pct.recompute_dirty_hashes();

    // Verify exact parity before timing.
    assert_eq!(
        base.diff_with_stats(&dirty_1),
        base.diff_with_stats(&warm_1)
    );
    assert_eq!(
        base.diff_with_stats(&dirty_5pct),
        base.diff_with_stats(&warm_5pct)
    );

    let iters = 51;
    let mut warm_5pct_ms = Vec::with_capacity(iters);
    let mut dirty_5pct_ms = Vec::with_capacity(iters);
    let mut warm_1_ms = Vec::with_capacity(iters);
    let mut dirty_1_ms = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let d = base.diff(&warm_5pct);
        std::hint::black_box(&d);
        warm_5pct_ms.push(t0.elapsed().as_secs_f64() * 1000.0);

        let t1 = Instant::now();
        let d = base.diff(&dirty_5pct);
        std::hint::black_box(&d);
        dirty_5pct_ms.push(t1.elapsed().as_secs_f64() * 1000.0);

        let t2 = Instant::now();
        let d = base.diff(&warm_1);
        std::hint::black_box(&d);
        warm_1_ms.push(t2.elapsed().as_secs_f64() * 1000.0);

        let t3 = Instant::now();
        let d = base.diff(&dirty_1);
        std::hint::black_box(&d);
        dirty_1_ms.push(t3.elapsed().as_secs_f64() * 1000.0);
    }

    let mut reg_owned = NodeIdRegistry::from_graph(&base);
    let mut reconcile_owned_ms = Vec::with_capacity(21);
    for _ in 0..21 {
        let extracted = warm_5pct.clone();
        let t0 = Instant::now();
        let rec = reg_owned.reconcile_graph_owned(extracted);
        std::hint::black_box(&rec);
        reconcile_owned_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let med_warm_5pct = median_ms(warm_5pct_ms);
    let med_dirty_5pct = median_ms(dirty_5pct_ms);
    let med_warm_1 = median_ms(warm_1_ms);
    let med_dirty_1 = median_ms(dirty_1_ms);
    let med_reconcile = median_ms(reconcile_owned_ms);

    println!("2000-node warm 5%-diff median:  {med_warm_5pct:.4} ms");
    println!("2000-node dirty 5%-diff median: {med_dirty_5pct:.4} ms");
    println!("2000-node warm 1-diff median:   {med_warm_1:.4} ms");
    println!("2000-node dirty 1-diff median:  {med_dirty_1:.4} ms");
    println!("2000-node reconcile_owned med:  {med_reconcile:.4} ms");
}

#[test]
fn stability_root_hash_cache_hits_and_invalidates_on_mutations() {
    fn assert_send_sync_clone_eq<T: Send + Sync + Clone + PartialEq>() {}
    assert_send_sync_clone_eq::<SemanticGraph>();

    let mut graph = SemanticGraph::new("https://cache.example.org", "Cache Test");
    let mut root = sample_node(1, AriaRole::Document, "Root");
    root.children = vec![NodeId(2), NodeId(3), NodeId(4)];
    let mut btn = sample_node(2, AriaRole::Button, "Submit");
    btn.attributes
        .insert("  StYlE ".to_owned(), "color: red".to_owned());
    btn.attributes.insert(
        "class".to_owned(),
        "  btn   ANIMATE-pulse  primary  Transition-All  spin ".to_owned(),
    );
    let mut timer = sample_node(3, AriaRole::Region, "12:00:01");
    timer
        .attributes
        .insert("role".to_owned(), "  TiMeR ".to_owned());
    let mut canvas = sample_node(4, AriaRole::Generic, "Chart");
    canvas
        .attributes
        .insert("tag".to_owned(), " CANVAS ".to_owned());

    graph.upsert_node(btn);
    graph.upsert_node(timer);
    graph.upsert_node(canvas);
    graph.upsert_node(root);
    graph.root_id = Some(NodeId(1));
    graph.rebuild_hash_cache();

    let default_filter = VolatilityFilter::default();
    let expected = graph.stability_root_hash_with_filter(&default_filter);

    // First call populates OnceLock cache; subsequent calls and clones hit cache in O(1).
    reset_stability_hash_compute_count();
    assert_eq!(graph.stability_root_hash(), expected);
    assert_eq!(stability_hash_compute_count(), 1);

    assert_eq!(graph.stability_root_hash(), expected);
    assert_eq!(stability_hash_compute_count(), 1);

    let cloned = graph.clone();
    assert_eq!(cloned.stability_root_hash(), expected);
    assert_eq!(stability_hash_compute_count(), 1);

    // Serde round-trip skips the cache field and still computes the exact hash.
    #[cfg(feature = "js")]
    {
        let json = serde_json::to_string(&graph).expect("serialize graph");
        let deserialized: SemanticGraph = serde_json::from_str(&json).expect("deserialize graph");
        assert_eq!(deserialized, graph);
        assert_eq!(deserialized.stability_root_hash(), expected);
    }

    // 1. upsert_node invalidates cache.
    graph.upsert_node(sample_node(2, AriaRole::Button, "Submit Updated"));
    reset_stability_hash_compute_count();
    let after_upsert = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_ne!(after_upsert, expected);
    assert_eq!(
        after_upsert,
        graph.stability_root_hash_with_filter(&default_filter)
    );

    // 2. mark_dirty invalidates cache.
    graph.mark_dirty(NodeId(2));
    reset_stability_hash_compute_count();
    let after_mark_dirty = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_eq!(after_mark_dirty, after_upsert);

    // 3. recompute_dirty_hashes invalidates cache.
    let _ = graph.recompute_dirty_hashes();
    reset_stability_hash_compute_count();
    let after_recompute = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_eq!(after_recompute, after_upsert);

    // 4. rebuild_hash_cache invalidates cache.
    graph.rebuild_hash_cache();
    reset_stability_hash_compute_count();
    let after_rebuild = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_eq!(after_rebuild, after_upsert);

    // 5. remove_node invalidates cache.
    let _ = graph.remove_node(NodeId(2));
    reset_stability_hash_compute_count();
    let after_remove = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_ne!(after_remove, after_upsert);
    assert_eq!(
        after_remove,
        graph.stability_root_hash_with_filter(&default_filter)
    );

    // 6. Direct mutation to `nodes` bypasses cache when `node_hashes.len() != nodes.len()`.
    graph
        .nodes
        .insert(NodeId(99), sample_node(99, AriaRole::Link, "Direct"));
    reset_stability_hash_compute_count();
    let after_direct = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 1);
    assert_ne!(after_direct, after_remove);
    assert_eq!(
        after_direct,
        graph.stability_root_hash_with_filter(&default_filter)
    );
    // Repeated call while unsynced still bypasses cache.
    let _ = graph.stability_root_hash();
    assert_eq!(stability_hash_compute_count(), 3);
}

#[test]
fn stability_root_hash_streaming_class_and_mixed_case_equivalence() {
    let mut filter = VolatilityFilter::default();
    let long_attr_lower = format!("data-{}", "x".repeat(140));
    let long_attr_mixed = format!("  DaTa-{}  ", "X".repeat(140));
    filter.excluded_attributes.insert(long_attr_lower);

    assert!(filter.is_volatile_attribute("  STYLE  "));
    assert!(filter.is_volatile_attribute("Data-Timestamp"));
    assert!(filter.is_volatile_attribute(&long_attr_mixed));
    assert!(!filter.is_volatile_attribute("data-testid"));

    // Animation-only class vs no class must produce identical stability hash.
    let mut g_anim_only = SemanticGraph::new("https://anim.example", "Anim");
    let mut n1 = sample_node(1, AriaRole::Button, "Go");
    n1.attributes.insert(
        "class".to_owned(),
        "  ANIMATE  animate-spin  Transition-Opacity  FADE-in  Pulse  BOUNCE  ".to_owned(),
    );
    n1.attributes
        .insert("  NoNcE ".to_owned(), "abc123".to_owned());
    n1.attributes
        .insert(long_attr_mixed.clone(), "ephemeral".to_owned());
    g_anim_only.upsert_node(n1);

    let mut g_no_class = SemanticGraph::new("https://anim.example", "Anim");
    g_no_class.upsert_node(sample_node(1, AriaRole::Button, "Go"));

    assert_eq!(
        g_anim_only.stability_root_hash_with_filter(&filter),
        g_no_class.stability_root_hash_with_filter(&filter)
    );

    // Mixed stable + animation classes must hash identically to pre-filtered joined class string.
    let mut g_mixed = SemanticGraph::new("https://anim.example", "Anim");
    let mut n_mixed = sample_node(1, AriaRole::Button, "Go");
    n_mixed.attributes.insert(
        "CLASS".to_owned(),
        "  card\tANIMATE-bounce  btn-primary   spin  active  ".to_owned(),
    );
    g_mixed.upsert_node(n_mixed);

    let mut g_clean = SemanticGraph::new("https://anim.example", "Anim");
    let mut n_clean = sample_node(1, AriaRole::Button, "Go");
    n_clean
        .attributes
        .insert("CLASS".to_owned(), "card btn-primary active".to_owned());
    g_clean.upsert_node(n_clean);

    assert_eq!(
        filter.filter_class_value("  card\tANIMATE-bounce  btn-primary   spin  active  "),
        "card btn-primary active"
    );
    assert_eq!(g_mixed.stability_root_hash(), g_clean.stability_root_hash());
    assert_eq!(
        g_mixed.stability_root_hash(),
        g_mixed.stability_root_hash_with_filter(&VolatilityFilter::default())
    );
}

#[test]
fn stability_root_hash_2000_node_cached_lookup_is_o1() {
    let mut graph = build_wide_tree(20, 99);
    assert_eq!(graph.nodes.len(), 2001);
    for (idx, node) in graph.nodes.values_mut().enumerate() {
        node.attributes
            .insert("style".to_owned(), format!("opacity: 0.{}", idx % 10));
        node.attributes.insert(
            "class".to_owned(),
            format!("item-{idx} animate-pulse transition-colors"),
        );
    }
    graph.rebuild_hash_cache();

    let expected = graph.stability_root_hash_with_filter(&VolatilityFilter::default());

    reset_stability_hash_compute_count();
    let first = graph.stability_root_hash();
    assert_eq!(first, expected);
    assert_eq!(stability_hash_compute_count(), 1);

    for _ in 0..100 {
        assert_eq!(graph.stability_root_hash(), expected);
    }
    assert_eq!(
        stability_hash_compute_count(),
        1,
        "repeated stability_root_hash calls on a 2001-node graph must return from OnceLock in O(1)"
    );
}

#[test]
fn reconcile_graph_with_dom_map_readonly_owned_preserves_bindings_without_mutating_registry() {
    let html_v1 = r#"<html><body>
        <main>
            <button id="btn-a">Alpha</button>
            <button id="btn-b">Beta</button>
        </main>
    </body></html>"#;
    let doc1 = DomDocument::parse_html(html_v1);
    let bounds = LayoutBoundsMap::new();
    let (g1, dom_map1) = extract_semantic_graph_with_dom_map("https://ro.example", &doc1, &bounds);
    let registry = NodeIdRegistry::from_graph_with_dom_map(&g1, &dom_map1);

    let alpha_id = g1
        .nodes
        .values()
        .find(|n| n.text == "Alpha")
        .expect("Alpha button")
        .id;
    let alpha_dom = registry
        .lookup_semantic_node(alpha_id)
        .expect("Alpha DOM binding");
    let beta_id = g1
        .nodes
        .values()
        .find(|n| n.text == "Beta")
        .expect("Beta button")
        .id;
    let beta_dom = registry
        .lookup_semantic_node(beta_id)
        .expect("Beta DOM binding");

    // Simulate an alternate-viewport extraction with shifted sequential NodeIds and an unseen node.
    let mut extracted = SemanticGraph::new("https://ro.example", "");
    extracted.root_id = Some(NodeId(100));
    let mut root = sample_node(100, AriaRole::Document, "");
    root.children = vec![NodeId(101), NodeId(102), NodeId(103)];
    extracted.upsert_node(root);
    extracted.upsert_node(sample_node(101, AriaRole::Button, "Gamma Unseen"));
    extracted.upsert_node(sample_node(102, AriaRole::Button, "Beta"));
    extracted.upsert_node(sample_node(103, AriaRole::Button, "Alpha"));

    let mut extracted_to_dom = BTreeMap::new();
    extracted_to_dom.insert(NodeId(102), beta_dom);
    extracted_to_dom.insert(NodeId(103), alpha_dom);

    let first =
        registry.reconcile_graph_with_dom_map_readonly_owned(extracted.clone(), &extracted_to_dom);
    let second = registry.reconcile_graph_with_dom_map_readonly_owned(extracted, &extracted_to_dom);

    assert_eq!(first, second, "read-only reconciliation must be idempotent");
    assert_eq!(
        first.nodes.get(&alpha_id).map(|n| n.text.as_str()),
        Some("Alpha")
    );
    assert_eq!(
        first.nodes.get(&beta_id).map(|n| n.text.as_str()),
        Some("Beta")
    );
    let gamma_id = first
        .nodes
        .values()
        .find(|n| n.text == "Gamma Unseen")
        .expect("unseen node must be retained")
        .id;
    assert_ne!(gamma_id, alpha_id);
    assert_ne!(gamma_id, beta_id);
    assert!(
        registry.lookup_semantic_node(gamma_id).is_none(),
        "read-only reconciliation must not bind provisional nodes into the registry"
    );
}

fn reachable_from_root(graph: &SemanticGraph) -> HashSet<NodeId> {
    let mut visited = HashSet::new();
    let Some(root) = graph.root_id else {
        return visited;
    };
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !visited.insert(id) {
            continue;
        }
        if let Some(node) = graph.nodes.get(&id) {
            for &cid in &node.children {
                stack.push(cid);
            }
        }
    }
    visited
}

#[test]
fn filtered_view_retains_ancestor_paths_root_focus_and_respects_max_tokens() {
    let mut graph = SemanticGraph::new("https://app.example/dashboard", "Dashboard");
    let mut root = sample_node(1, AriaRole::Document, "Dashboard");
    root.children = vec![NodeId(2), NodeId(4)];
    let mut nav = sample_node(2, AriaRole::Navigation, "Nav");
    nav.children = vec![NodeId(3)];
    let link = sample_node(3, AriaRole::Link, "Home");
    let mut main = sample_node(4, AriaRole::Main, "Main");
    main.children = vec![NodeId(5), NodeId(6), NodeId(8)];
    let heading = sample_node(5, AriaRole::Heading, "Overview");
    let mut region_a = sample_node(6, AriaRole::Region, "Toolbar");
    region_a.children = vec![NodeId(7)];
    let btn_a = sample_node(7, AriaRole::Button, "Save");
    let mut region_b = sample_node(8, AriaRole::Region, "Danger Zone");
    region_b.children = vec![NodeId(9)];
    let btn_b = sample_node(
        9,
        AriaRole::Button,
        "Delete entire workspace permanently with confirmation",
    );

    for node in [
        link, heading, btn_a, btn_b, nav, region_a, region_b, main, root,
    ] {
        graph.upsert_node(node);
    }
    graph.root_id = Some(NodeId(1));
    graph.focused_id = Some(NodeId(7));
    graph.rebuild_hash_cache();

    // Unbounded interactive_only retains all interactive controls and their container ancestors.
    let full_interactive = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: None,
        interactive_only: true,
        allowed_roles: None,
        include_attributes: true,
    });
    assert_eq!(full_interactive.root_id, Some(NodeId(1)));
    assert_eq!(full_interactive.focused_id, Some(NodeId(7)));
    assert!(!full_interactive.nodes.contains_key(&NodeId(5)));
    for expected in [1, 2, 3, 4, 6, 7, 8, 9] {
        assert!(
            full_interactive.nodes.contains_key(&NodeId(expected)),
            "expected NodeId({expected}) to be retained"
        );
    }
    let reachable = reachable_from_root(&full_interactive);
    assert_eq!(
        reachable.len(),
        full_interactive.nodes.len(),
        "every retained node must be reachable from root_id"
    );
    assert_eq!(full_interactive.parent_of(NodeId(7)), Some(NodeId(6)));
    assert_eq!(full_interactive.parent_of(NodeId(6)), Some(NodeId(4)));
    assert_eq!(full_interactive.parent_of(NodeId(4)), Some(NodeId(1)));

    // Tight max_tokens keeps only whole connected chains within budget and drops excluded focus.
    let tight_budget = 45;
    let budgeted = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: Some(tight_budget),
        interactive_only: true,
        allowed_roles: None,
        include_attributes: true,
    });
    assert!(
        budgeted.estimated_tokens() <= tight_budget,
        "budgeted tokens {} exceeded {tight_budget}",
        budgeted.estimated_tokens()
    );
    assert_eq!(budgeted.root_id, Some(NodeId(1)));
    assert!(budgeted.nodes.contains_key(&NodeId(3)));
    assert!(!budgeted.nodes.contains_key(&NodeId(9)));
    assert_eq!(
        budgeted.focused_id,
        budgeted.nodes.contains_key(&NodeId(7)).then_some(NodeId(7))
    );
    let budgeted_reachable = reachable_from_root(&budgeted);
    assert_eq!(
        budgeted_reachable.len(),
        budgeted.nodes.len(),
        "token-budgeted filtered_view must never break root-to-control chains"
    );

    // allowed_roles retains matched roles plus their ancestor containers.
    let buttons_only = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: None,
        interactive_only: false,
        allowed_roles: Some(vec![AriaRole::Button]),
        include_attributes: true,
    });
    assert_eq!(buttons_only.root_id, Some(NodeId(1)));
    assert_eq!(buttons_only.focused_id, Some(NodeId(7)));
    assert!(!buttons_only.nodes.contains_key(&NodeId(2)));
    assert!(!buttons_only.nodes.contains_key(&NodeId(3)));
    assert!(!buttons_only.nodes.contains_key(&NodeId(5)));
    assert!(buttons_only.nodes.contains_key(&NodeId(4)));
    assert!(buttons_only.nodes.contains_key(&NodeId(6)));
    assert!(buttons_only.nodes.contains_key(&NodeId(7)));
    assert!(buttons_only.nodes.contains_key(&NodeId(8)));
    assert!(buttons_only.nodes.contains_key(&NodeId(9)));
    assert_eq!(
        reachable_from_root(&buttons_only).len(),
        buttons_only.nodes.len()
    );

    // root_id == None falls back cleanly while preserving ancestor chains.
    let mut no_root = graph.clone();
    no_root.root_id = None;
    let no_root_view = no_root.filtered_view(&TokenBudgetFilter {
        max_tokens: None,
        interactive_only: true,
        allowed_roles: None,
        include_attributes: true,
    });
    assert_eq!(no_root_view.root_id, None);
    assert_eq!(no_root_view.focused_id, Some(NodeId(7)));
    assert!(no_root_view.nodes.contains_key(&NodeId(1)));
    assert!(no_root_view.nodes.contains_key(&NodeId(6)));
    assert!(no_root_view.nodes.contains_key(&NodeId(7)));
}

#[test]
fn filtered_view_handles_cyclic_and_malformed_parent_links_safely() {
    let mut graph = SemanticGraph::new("https://cycle.example", "Cycle");
    let mut container = sample_node(2, AriaRole::Region, "Container");
    container.children = vec![NodeId(3)];
    let btn_cyclic = sample_node(3, AriaRole::Button, "Cyclic Button");
    let btn_dangling = sample_node(4, AriaRole::Button, "Dangling Parent Button");

    graph.upsert_node(container);
    graph.upsert_node(btn_cyclic);
    graph.upsert_node(btn_dangling);
    graph.root_id = Some(NodeId(1)); // Missing root node.
    // Inject a cycle (2 <-> 3) and a dangling parent pointer (4 -> 999).
    graph.parent_links.insert(NodeId(3), NodeId(2));
    graph.parent_links.insert(NodeId(2), NodeId(3));
    graph.parent_links.insert(NodeId(4), NodeId(999));

    let view = graph.filtered_view(&TokenBudgetFilter {
        max_tokens: None,
        interactive_only: true,
        allowed_roles: None,
        include_attributes: true,
    });
    assert_eq!(view.root_id, None);
    assert!(view.nodes.contains_key(&NodeId(2)));
    assert!(view.nodes.contains_key(&NodeId(3)));
    assert!(view.nodes.contains_key(&NodeId(4)));
    assert!(!view.nodes.contains_key(&NodeId(999)));
    assert_eq!(view.parent_of(NodeId(3)), Some(NodeId(2)));
}

#[test]
fn remove_node_cleans_parent_children_merkle_hashes_and_graph_pointers() {
    let mut graph = SemanticGraph::new("https://remove.example", "Remove");
    let mut root = sample_node(1, AriaRole::Document, "Remove");
    root.children = vec![NodeId(2)];
    let mut region = sample_node(2, AriaRole::Region, "Panel");
    region.children = vec![NodeId(3), NodeId(4)];
    let btn_a = sample_node(3, AriaRole::Button, "Alpha");
    let btn_b = sample_node(4, AriaRole::Button, "Beta");

    graph.upsert_node(btn_a);
    graph.upsert_node(btn_b);
    graph.upsert_node(region);
    graph.upsert_node(root);
    graph.root_id = Some(NodeId(1));
    graph.focused_id = Some(NodeId(3));
    graph.rebuild_hash_cache();

    let prev_root_hash = graph.merkle_root_hash();
    let prev_region_hash = graph.subtree_hash(NodeId(2)).expect("region hash");

    // Removing the focused child must prune it from parent.children, clear focused_id,
    // invalidate/update parent hashes, and match a fresh uncached Merkle computation.
    let removed = graph.remove_node(NodeId(3));
    assert!(removed.is_some());
    assert_eq!(graph.nodes[&NodeId(2)].children, vec![NodeId(4)]);
    assert_eq!(graph.focused_id, None);
    assert_eq!(graph.root_id, Some(NodeId(1)));
    assert!(graph.is_dirty(NodeId(2)));
    assert!(graph.is_dirty(NodeId(1)));
    assert_ne!(graph.merkle_root_hash(), prev_root_hash);
    assert_ne!(
        graph.subtree_hash(NodeId(2)).expect("updated region hash"),
        prev_region_hash
    );
    assert_eq!(
        graph.merkle_root_hash(),
        uncached_clone(&graph).merkle_root_hash(),
        "dirty merkle_root_hash after remove_node must match uncached fallback"
    );

    let recomputed = graph.recompute_dirty_hashes();
    assert_eq!(recomputed, 2, "only parent and root should recompute");
    assert_eq!(
        graph.merkle_root_hash(),
        uncached_clone(&graph).merkle_root_hash()
    );

    // Removing the root node must clear root_id and detach its children's parent links.
    assert!(graph.remove_node(NodeId(1)).is_some());
    assert_eq!(graph.root_id, None);
    assert_eq!(graph.parent_of(NodeId(2)), None);
}

#[cfg(feature = "js")]
#[test]
fn serde_round_trip_rebuilds_parent_links_for_nested_and_empty_graphs() {
    let mut graph = SemanticGraph::new("https://example.org/nested", "Nested");
    let mut root = sample_node(1, AriaRole::Document, "Nested");
    root.children = vec![NodeId(2), NodeId(5)];
    let mut region = sample_node(2, AriaRole::Region, "Section");
    region.children = vec![NodeId(3)];
    let mut paragraph = sample_node(3, AriaRole::Paragraph, "Intro");
    paragraph.children = vec![NodeId(4)];
    let link = sample_node(4, AriaRole::Link, "Read more");
    let button = sample_node(5, AriaRole::Button, "Submit");

    graph.upsert_node(root);
    graph.upsert_node(region);
    graph.upsert_node(paragraph);
    graph.upsert_node(link);
    graph.upsert_node(button);
    graph.root_id = Some(NodeId(1));
    graph.focused_id = Some(NodeId(5));

    let json = serde_json::to_string(&graph).expect("serialize nested graph");
    let de: SemanticGraph = serde_json::from_str(&json).expect("deserialize nested graph");

    assert_eq!(de, graph);
    assert_eq!(de.root_id, Some(NodeId(1)));
    assert_eq!(de.focused_id, Some(NodeId(5)));
    assert_eq!(de.parent_of(NodeId(1)), None);
    assert_eq!(de.parent_of(NodeId(2)), Some(NodeId(1)));
    assert_eq!(de.parent_of(NodeId(3)), Some(NodeId(2)));
    assert_eq!(de.parent_of(NodeId(4)), Some(NodeId(3)));
    assert_eq!(de.parent_of(NodeId(5)), Some(NodeId(1)));
    assert!(de.node_hashes.is_empty());
    assert!(de.subtree_hash_cache.is_empty());

    // Empty graph deserializes with an empty parent_links map and zero allocations.
    let empty = SemanticGraph::new("https://example.org/empty", "Empty");
    let empty_json = serde_json::to_string(&empty).expect("serialize empty graph");
    let empty_de: SemanticGraph =
        serde_json::from_str(&empty_json).expect("deserialize empty graph");
    assert_eq!(empty_de, empty);
    assert!(empty_de.parent_links.is_empty());
    assert_eq!(empty_de.parent_links.capacity(), 0);
    assert_eq!(empty_de.parent_of(NodeId(1)), None);

    // Optional `root_id` and `focused_id` remain `#[serde(default)]` compatible.
    let minimal_de: SemanticGraph =
        serde_json::from_str(r#"{"url":"https://example.org/min","title":"Min","nodes":{}}"#)
            .expect("deserialize graph omitting optional fields");
    assert_eq!(minimal_de.root_id, None);
    assert_eq!(minimal_de.focused_id, None);
    assert!(minimal_de.parent_links.is_empty());
    assert_eq!(minimal_de.parent_links.capacity(), 0);
}

#[cfg(feature = "js")]
#[test]
fn serde_deserialize_parent_links_guards_self_edges_missing_children_and_duplicates() {
    let mut graph = SemanticGraph::new("https://untrusted.example", "Untrusted");
    let mut n1 = sample_node(1, AriaRole::Document, "Root");
    // Self-edge (1 -> 1), valid child (2), and dangling missing child (999).
    n1.children = vec![NodeId(1), NodeId(2), NodeId(999)];
    let mut n2 = sample_node(2, AriaRole::Region, "Branch");
    n2.children = vec![NodeId(3)];
    let mut n3 = sample_node(3, AriaRole::Region, "CycleAndDup");
    // Cyclic/duplicate reference back to NodeId(2) plus valid child NodeId(4).
    n3.children = vec![NodeId(2), NodeId(4)];
    let n4 = sample_node(4, AriaRole::Paragraph, "Leaf");

    graph.nodes.insert(NodeId(1), n1);
    graph.nodes.insert(NodeId(2), n2);
    graph.nodes.insert(NodeId(3), n3);
    graph.nodes.insert(NodeId(4), n4);

    let json = serde_json::to_string(&graph).expect("serialize untrusted graph");
    let de: SemanticGraph = serde_json::from_str(&json).expect("deserialize untrusted graph");

    assert_eq!(de.parent_of(NodeId(1)), None, "self-edge must be skipped");
    assert_eq!(
        de.parent_of(NodeId(999)),
        None,
        "missing child must not be inserted into parent_links"
    );
    assert_eq!(
        de.parent_of(NodeId(2)),
        Some(NodeId(1)),
        "first parent in BTreeMap NodeId order must win over duplicate reference from NodeId(3)"
    );
    assert_eq!(de.parent_of(NodeId(3)), Some(NodeId(2)));
    assert_eq!(de.parent_of(NodeId(4)), Some(NodeId(3)));
    assert_eq!(de.parent_links.len(), 3);
}
