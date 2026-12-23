use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use browser_core::TabId;
use web_engine::SemanticGraph;

use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::{SubscriptionEventNotifier, TabGovernanceState};

#[test]
fn commit_navigation_moves_arc_and_apply_rollback_restores_exact_arc_in_o1() {
    let mut state = TabGovernanceState::new_blank(3);
    let mut journal = ActionRollbackJournal::new();
    let tab = TabId(1);

    let mut g1 = SemanticGraph::new("https://example.com/1", "Page 1");
    g1.upsert_node(web_engine::SemanticNode::new(
        web_engine::NodeId(1),
        web_engine::AriaRole::Main,
        "One",
    ));
    let h1_merkle = g1.merkle_root_hash();
    let h1_stab = g1.stability_root_hash();

    let pre1 = state.commit_navigation_with_hashes(
        "https://example.com/1".to_owned(),
        "https://example.com".to_owned(),
        g1,
        h1_merkle,
        h1_stab,
        None,
    );
    let g1_ptr = state
        .last_graph
        .as_ref()
        .map(Arc::as_ptr)
        .expect("g1 arc must exist");
    journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "nav 1",
        "https://example.com/1",
        h1_merkle,
        pre1,
    );

    let mut g2 = SemanticGraph::new("https://example.com/2", "Page 2");
    g2.upsert_node(web_engine::SemanticNode::new(
        web_engine::NodeId(2),
        web_engine::AriaRole::Main,
        "Two",
    ));
    let h2_merkle = g2.merkle_root_hash();
    let h2_stab = g2.stability_root_hash();

    let pre2 = state.commit_navigation_with_hashes(
        "https://example.com/2".to_owned(),
        "https://example.com".to_owned(),
        g2,
        h2_merkle,
        h2_stab,
        None,
    );
    // Moving last_graph via Option::take preserves the exact Arc allocation.
    assert_eq!(pre2.semantic_graph.as_ref().map(Arc::as_ptr), Some(g1_ptr));
    assert_eq!(pre2.semantic_root_hash, h1_merkle);
    assert_eq!(pre2.stability_root_hash, h1_stab);
    journal.record_checkpoint(
        tab,
        ActionActor::AiAgent,
        "nav 2",
        "https://example.com/2",
        h2_merkle,
        pre2,
    );

    let receipt = journal
        .rollback_steps(tab, 1, "restore g1")
        .expect("rollback should succeed");
    state.apply_rollback_receipt(&receipt);

    // apply_rollback_receipt clones the Arc handle in O(1), preserving pointer identity.
    assert_eq!(state.last_graph.as_ref().map(Arc::as_ptr), Some(g1_ptr));
    assert_eq!(state.last_merkle_root_hash, Some(h1_merkle));
    assert_eq!(state.last_stability_root_hash, Some(h1_stab));
}

#[test]
fn subscription_event_wait_future_drop_removes_waker_across_repeated_cycles() {
    let notifier = SubscriptionEventNotifier::new();
    let gen0 = notifier.current_generation();
    let mut cx = Context::from_waker(Waker::noop());

    for _ in 0..64 {
        let mut fut = notifier.wait_async(gen0);
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert_eq!(notifier.active_waiter_count(), 1);
        // Re-polling updates the same waiter slot without growing the map.
        assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
        assert_eq!(notifier.active_waiter_count(), 1);
        drop(fut);
        assert_eq!(notifier.active_waiter_count(), 0);
    }

    let mut fut = notifier.wait_async(gen0);
    assert_eq!(Pin::new(&mut fut).poll(&mut cx), Poll::Pending);
    assert_eq!(notifier.active_waiter_count(), 1);
    notifier.notify_all();
    assert_eq!(notifier.active_waiter_count(), 0);
    assert_eq!(
        Pin::new(&mut fut).poll(&mut cx),
        Poll::Ready(gen0.wrapping_add(1))
    );
    assert_eq!(notifier.active_waiter_count(), 0);
}
