use super::super::{
    AriaRole, AriaStates, BoundingBox, NodeId, SemanticGraph, SemanticNode, VolatilityFilter,
};
use super::SemanticDiff;

fn build_rooted_tree() -> SemanticGraph {
    let mut graph = SemanticGraph::new("https://example.org", "Demo");
    graph.root_id = Some(NodeId(1));

    let mut root = SemanticNode::new(NodeId(1), AriaRole::Main, "Main");
    root.children = vec![NodeId(2), NodeId(3)];
    graph.upsert_node(root);

    let mut branch_a = SemanticNode::new(NodeId(2), AriaRole::Region, "Section A");
    branch_a.children = vec![NodeId(4)];
    graph.upsert_node(branch_a);

    graph.upsert_node(SemanticNode::new(NodeId(4), AriaRole::Button, "Save"));

    let mut branch_b = SemanticNode::new(NodeId(3), AriaRole::Region, "Section B");
    branch_b.children = vec![NodeId(5)];
    graph.upsert_node(branch_b);

    graph.upsert_node(SemanticNode::new(
        NodeId(5),
        AriaRole::Paragraph,
        "Static copy",
    ));
    graph
}

#[test]
fn semantic_diff_empty_and_token_reduction_metrics() {
    let graph = build_rooted_tree();
    let empty_diff = graph.diff(&graph);
    assert!(empty_diff.is_empty());
    assert_eq!(empty_diff.previous_root_hash, empty_diff.current_root_hash);
    assert!(empty_diff.estimated_token_reduction_pct(&graph) > 0.0);

    let empty_graph = SemanticGraph::new("", "");
    assert_eq!(empty_diff.estimated_token_reduction_pct(&empty_graph), 0.0);

    let synthetic = SemanticDiff {
        previous_root_hash: 1,
        current_root_hash: 2,
        added: vec![SemanticNode::new(NodeId(9), AriaRole::Button, "Submit")],
        removed: vec![NodeId(4)],
        modified: Vec::new(),
    };
    assert!(!synthetic.is_empty());
    assert!(synthetic.estimated_tokens() > 8);
}

#[test]
fn node_hash_quantizes_subpixel_jitter_and_tracks_aria_states() {
    let base = SemanticNode::new(NodeId(1), AriaRole::Button, "Toggle").with_bounds(BoundingBox {
        x: 10.0,
        y: 20.0,
        width: 100.0,
        height: 40.0,
    });
    let jittered = base.clone().with_bounds(BoundingBox {
        x: 10.2,
        y: 20.1,
        width: 100.3,
        height: 39.9,
    });
    let shifted = base.clone().with_bounds(BoundingBox {
        x: 14.0,
        y: 20.0,
        width: 100.0,
        height: 40.0,
    });

    assert_eq!(
        SemanticGraph::node_hash(&base),
        SemanticGraph::node_hash(&jittered)
    );
    assert_ne!(
        SemanticGraph::node_hash(&base),
        SemanticGraph::node_hash(&shifted)
    );

    let states = AriaStates {
        pressed: Some(true),
        ..AriaStates::default()
    };
    let pressed = base.clone().with_aria_states(&states);
    assert_ne!(
        SemanticGraph::node_hash(&base),
        SemanticGraph::node_hash(&pressed)
    );
}

#[test]
fn subtree_hash_handles_missing_and_cyclic_graphs_deterministically() {
    let mut graph = SemanticGraph::new("https://example.org", "Cycle");
    assert_eq!(graph.subtree_hash(NodeId(99)), None);

    let mut a = SemanticNode::new(NodeId(1), AriaRole::Group, "A");
    a.children = vec![NodeId(2)];
    let mut b = SemanticNode::new(NodeId(2), AriaRole::Group, "B");
    b.children = vec![NodeId(1)];
    graph.upsert_node(a);
    graph.upsert_node(b);

    let hashes = graph.subtree_hashes();
    assert_eq!(hashes.len(), 2);
    assert_eq!(
        graph.subtree_hash(NodeId(1)),
        hashes.get(&NodeId(1)).copied()
    );
    assert_eq!(graph.merkle_root_hash(), graph.merkle_root_hash());
}

#[test]
fn stability_root_hash_ignores_volatile_attrs_classes_and_subtrees() {
    let mut g1 = build_rooted_tree();
    let mut timer = SemanticNode::new(NodeId(6), AriaRole::Status, "00:01");
    timer
        .attributes
        .insert("role".to_owned(), "timer".to_owned());
    g1.upsert_node(timer);

    if let Some(mut root) = g1.nodes.get(&NodeId(1)).cloned() {
        root.children.push(NodeId(6));
        root.attributes
            .insert("style".to_owned(), "opacity: 0.5".to_owned());
        root.attributes
            .insert("class".to_owned(), "card animate-pulse".to_owned());
        g1.upsert_node(root);
    }

    let mut g2 = g1.clone();
    let mut timer2 = SemanticNode::new(NodeId(6), AriaRole::Status, "00:02");
    timer2
        .attributes
        .insert("role".to_owned(), "timer".to_owned());
    g2.upsert_node(timer2);
    if let Some(mut root) = g2.nodes.get(&NodeId(1)).cloned() {
        root.attributes
            .insert("style".to_owned(), "opacity: 0.9".to_owned());
        root.attributes
            .insert("class".to_owned(), "card animate-spin".to_owned());
        g2.upsert_node(root);
    }

    assert_ne!(g1.merkle_root_hash(), g2.merkle_root_hash());
    assert_eq!(g1.stability_root_hash(), g2.stability_root_hash());

    let custom_filter = VolatilityFilter {
        exclude_animation_classes: false,
        ..VolatilityFilter::default()
    };
    assert_ne!(
        g1.stability_root_hash_with_filter(&custom_filter),
        g2.stability_root_hash_with_filter(&custom_filter)
    );
}

#[test]
fn diff_with_stats_prunes_unchanged_subtrees_and_tracks_add_remove_modify() {
    let prev = build_rooted_tree();
    let mut next = prev.clone();

    // Modify leaf under branch A while leaving branch B untouched.
    next.upsert_node(SemanticNode::new(NodeId(4), AriaRole::Button, "Saved"));
    // Add a new leaf under branch A.
    next.upsert_node(SemanticNode::new(NodeId(6), AriaRole::Paragraph, "Done"));
    if let Some(mut branch_a) = next.nodes.get(&NodeId(2)).cloned() {
        branch_a.children.push(NodeId(6));
        next.upsert_node(branch_a);
    }

    let (diff, stats) = prev.diff_with_stats(&next);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].id, NodeId(6));
    assert!(diff.removed.is_empty());
    assert!(diff.modified.iter().any(|n| n.id == NodeId(4)));
    assert!(stats.pruned_subtrees >= 1);

    // Removing the newly added node reports it in `removed`.
    let (reverse_diff, _) = next.diff_with_stats(&prev);
    assert_eq!(reverse_diff.removed, vec![NodeId(6)]);
}

#[test]
fn diff_handles_unrooted_forest_fallback() {
    let mut prev = SemanticGraph::new("https://example.org", "Forest");
    prev.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Paragraph, "Keep"));
    prev.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Paragraph, "Drop"));

    let mut next = SemanticGraph::new("https://example.org", "Forest");
    next.upsert_node(SemanticNode::new(NodeId(1), AriaRole::Paragraph, "Keep"));
    next.upsert_node(SemanticNode::new(NodeId(3), AriaRole::Paragraph, "Add"));

    let (diff, stats) = prev.diff_with_stats(&next);
    assert_eq!(diff.removed, vec![NodeId(2)]);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].id, NodeId(3));
    assert!(diff.modified.is_empty());
    assert!(stats.pruned_subtrees >= 1);
}
