use super::*;

fn snapshot(url: &str, hash: u64) -> ActionSnapshot {
    ActionSnapshot::minimal(url, url, hash, hash)
}

#[test]
fn one_step_and_n_step_rollback_restore_pre_action_state() {
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(1);

    let cp1 = journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "navigate step 1",
        "https://example.com/step1",
        101,
        snapshot("about:blank", 100),
    );
    let cp2 = journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "navigate step 2",
        "https://example.com/step2",
        102,
        snapshot("https://example.com/step1", 101),
    );
    let cp3 = journal.record_checkpoint(
        tab,
        ActionActor::NonAgenticLlm,
        "ground step 3",
        "https://example.com/step3",
        103,
        snapshot("https://example.com/step2", 102),
    );
    assert_eq!(journal.checkpoint_count(tab), 3);

    // 1-step rollback undoes cp3 and restores step 2 state.
    let r1 = journal
        .rollback_steps(tab, 1, "Wrong checkout button clicked")
        .expect("1-step rollback should succeed");
    assert_eq!(r1.rolled_back_steps, 1);
    assert_eq!(r1.rolled_back_ids, vec![cp3]);
    assert_eq!(r1.target_url, "https://example.com/step2");
    assert_eq!(r1.target_semantic_root_hash, 102);
    assert_eq!(r1.restored_checkpoint.as_ref().map(|c| c.id), Some(cp2));
    assert_eq!(r1.human_reason.as_str(), "Wrong checkout button clicked");
    assert_eq!(journal.checkpoint_count(tab), 2);

    // 2-step rollback undoes cp2 and cp1, returning to initial baseline.
    let r2 = journal
        .rollback_steps(tab, 2, "Start over from blank page")
        .expect("2-step rollback should succeed");
    assert_eq!(r2.rolled_back_steps, 2);
    assert_eq!(r2.rolled_back_ids, vec![cp2, cp1]);
    assert_eq!(r2.target_url, "about:blank");
    assert_eq!(r2.target_semantic_root_hash, 100);
    assert!(r2.restored_checkpoint.is_none());
    assert_eq!(journal.checkpoint_count(tab), 0);
}

#[test]
fn restore_to_checkpoint_undoes_subsequent_steps() {
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(7);

    let cp1 = journal.record_checkpoint(
        tab,
        ActionActor::Human,
        "open search",
        "https://example.com/search",
        10,
        snapshot("about:blank", 0),
    );
    let cp2 = journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "click result A",
        "https://example.com/a",
        20,
        snapshot("https://example.com/search", 10),
    );
    let cp3 = journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "click result B",
        "https://example.com/b",
        30,
        snapshot("https://example.com/a", 20),
    );

    let receipt = journal
        .restore_to_checkpoint(tab, cp1, "Return to search results page")
        .expect("restore_to_checkpoint should succeed");
    assert_eq!(receipt.rolled_back_steps, 2);
    assert_eq!(receipt.rolled_back_ids, vec![cp3, cp2]);
    assert_eq!(receipt.target_url, "https://example.com/search");
    assert_eq!(
        receipt.restored_checkpoint.as_ref().map(|c| c.id),
        Some(cp1)
    );
    assert_eq!(journal.peek_history(tab).len(), 1);

    // Restoring to the already-latest checkpoint returns AlreadyAtCheckpoint.
    let err = journal
        .restore_to_checkpoint(tab, cp1, "No-op restore")
        .expect_err("already at checkpoint should error");
    assert_eq!(
        err,
        RollbackError::AlreadyAtCheckpoint {
            tab_id: tab,
            checkpoint_id: cp1,
        }
    );
}

#[test]
fn validation_and_bounds_errors_are_typed() {
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(1);

    assert_eq!(
        journal.rollback_steps(tab, 0, "reason"),
        Err(RollbackError::ZeroSteps)
    );
    assert_eq!(
        journal.rollback_steps(tab, 1, "   "),
        Err(RollbackError::EmptyReason)
    );
    assert_eq!(
        journal.rollback_steps(tab, 1, "valid reason"),
        Err(RollbackError::NoCheckpoints { tab_id: tab })
    );

    journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "step 1",
        "https://example.com/1",
        1,
        snapshot("about:blank", 0),
    );
    assert_eq!(
        journal.rollback_steps(tab, 2, "too far"),
        Err(RollbackError::StepsOutOfBounds {
            tab_id: tab,
            requested: 2,
            available: 1,
        })
    );
    assert_eq!(
        journal.restore_to_checkpoint(tab, ActionCheckpointId(999), "missing"),
        Err(RollbackError::CheckpointNotFound {
            tab_id: tab,
            checkpoint_id: ActionCheckpointId(999),
        })
    );
}

#[test]
fn ring_capacity_evicts_oldest_checkpoints_deterministically() {
    let mut journal = ActionRollbackJournal::with_capacity(3);
    let tab = TabId(2);

    for i in 1..=5u64 {
        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            format!("step {i}"),
            format!("https://example.com/{i}"),
            i,
            snapshot(&format!("https://example.com/{}", i - 1), i - 1),
        );
    }

    let history = journal.peek_history(tab);
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].step_index, 3);
    assert_eq!(history[1].step_index, 4);
    assert_eq!(history[2].step_index, 5);
}

#[test]
fn debug_implementations_redact_sensitive_payloads() {
    let reason = RollbackReason::new(
        "Do not send api_key=sk-secret-12345 to https://alice:hunter2@example.com/hook",
    )
    .expect("reason should validate");
    let reason_dbg = format!("{reason:?}");
    assert!(!reason_dbg.contains("sk-secret-12345"));
    assert!(!reason_dbg.contains("hunter2"));

    let snap = ActionSnapshot::minimal(
        "https://bob:topsecret@example.com/login?token=abc999",
        "https://example.com",
        42,
        42,
    )
    .with_metadata("auth_header", "Bearer super-secret-jwt");
    let snap_dbg = format!("{snap:?}");
    assert!(!snap_dbg.contains("topsecret"));
    assert!(!snap_dbg.contains("abc999"));
    assert!(!snap_dbg.contains("super-secret-jwt"));
    assert!(snap_dbg.contains("auth_header"));
}

#[test]
fn arc_snapshot_preserves_ptr_identity_and_serde_roundtrip() {
    let mut graph = SemanticGraph::new("https://example.com/page", "Page");
    graph.upsert_node(web_engine::SemanticNode::new(
        web_engine::NodeId(1),
        web_engine::AriaRole::Main,
        "Hello",
    ));
    let merkle = graph.merkle_root_hash();
    let stability = graph.stability_root_hash();
    let arc_graph = Arc::new(graph);
    let original_ptr = Arc::as_ptr(&arc_graph);

    let snap = ActionSnapshot::from_arc_graph_with_hashes(
        "https://example.com/page",
        "https://example.com",
        merkle,
        stability,
        Some(Arc::clone(&arc_graph)),
    );

    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(9);
    let id = journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "navigate",
        "https://example.com/next",
        merkle.wrapping_add(1),
        snap,
    );
    assert_eq!(id, ActionCheckpointId(1));

    // Verify stored Arc points to the exact same allocation (no deep clone on insert).
    let stored_ptr = journal
        .latest_checkpoint(tab)
        .and_then(|cp| cp.pre_action_snapshot.semantic_graph.as_ref())
        .map(Arc::as_ptr);
    assert_eq!(stored_ptr, Some(original_ptr));

    // Rollback returns the exact same Arc allocation.
    let receipt = journal
        .rollback_steps(tab, 1, "verify arc pointer")
        .expect("rollback should succeed");
    let restored_ptr = receipt
        .restored_snapshot
        .semantic_graph
        .as_ref()
        .map(Arc::as_ptr);
    assert_eq!(restored_ptr, Some(original_ptr));

    // Serde roundtrip preserves Option<Arc<SemanticGraph>> transparently.
    let json_str = serde_json::to_string(&receipt.restored_snapshot).expect("serialize");
    let decoded: ActionSnapshot = serde_json::from_str(&json_str).expect("deserialize");
    assert_eq!(decoded, receipt.restored_snapshot);

    // RollbackReceiptSummary omits semantic_graph while preserving metadata.
    let summary = RollbackReceiptSummary::from_receipt(&receipt);
    let summary_json = serde_json::to_string(&summary).expect("serialize summary");
    assert!(!summary_json.contains("semantic_graph"));
    assert_eq!(summary.rolled_back_steps, 1);
    assert_eq!(summary.rolled_back_ids, vec![id]);
    assert_eq!(summary.target_url, "https://example.com/page");
    assert_eq!(summary.target_semantic_root_hash, merkle);
    assert_eq!(summary.human_reason.as_str(), "verify arc pointer");
}

#[test]
fn peek_history_summaries_paginates_redacts_and_omits_semantic_graph() {
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(3);

    for i in 1..=5_u64 {
        let graph = SemanticGraph::new(
            format!("https://alice:pw{i}@example.com/pre/{i}?token=sec{i}"),
            format!("Title {i}"),
        );
        let snap = ActionSnapshot::from_graph(
            format!("https://alice:pw{i}@example.com/pre/{i}?token=sec{i}"),
            "https://example.com",
            graph,
        );
        journal.record_checkpoint(
            tab,
            ActionActor::AiAgent,
            format!("step {i} api_key=sk-secret-{i}"),
            format!("https://alice:pw{i}@example.com/post/{i}?token=sec{i}"),
            i * 100,
            snap,
        );
    }

    let all = journal.peek_history_summaries(tab, None, None);
    assert_eq!(all.len(), 5);
    assert!(all.iter().all(|s| s.has_baseline_graph));
    let all_json = serde_json::to_string(&all).expect("serialize summaries");
    assert!(!all_json.contains("semantic_graph"));
    assert!(!all_json.contains("pw1"));
    assert!(!all_json.contains("sec1"));
    assert!(!all_json.contains("sk-secret-1"));

    let page = journal.peek_history_summaries(tab, Some(2), Some(1));
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].step_index, 2);
    assert_eq!(page[1].step_index, 3);

    assert!(
        journal
            .peek_history_summaries(tab, Some(0), None)
            .is_empty()
    );
    assert!(
        journal
            .peek_history_summaries(tab, Some(5), Some(10))
            .is_empty()
    );
}
