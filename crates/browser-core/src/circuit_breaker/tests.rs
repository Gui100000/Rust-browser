use super::*;

#[test]
fn trips_after_three_consecutive_identical_hashes_and_resets_on_mutation() {
    let mut breaker = MerkleCircuitBreaker::default();

    // Initial baseline hash observation
    assert_eq!(
        breaker.record_action_hash(0xAA),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    // 1st repeat without mutation
    assert_eq!(
        breaker.record_action_hash(0xAA),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    // State mutates -> resets counter
    assert_eq!(
        breaker.record_action_hash(0xBB),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    // 3 consecutive repeats without mutation -> trips
    assert_eq!(
        breaker.record_action_hash(0xBB),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    assert_eq!(
        breaker.record_action_hash(0xBB),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 2
        }
    );
    assert_eq!(
        breaker.record_action_hash(0xBB),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());

    breaker.reset();
    assert!(!breaker.is_tripped());
}

#[test]
fn trips_on_two_state_oscillation_and_ignores_single_backtrack() {
    let mut breaker = MerkleCircuitBreaker::default();

    // Single backtrack A -> B -> A -> C must stay closed
    assert_eq!(
        breaker.record_action_hash(0x11),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x22),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x11),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x33),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert!(!breaker.is_tripped());

    // Repeating 2-state oscillation after prefix: 0x33 -> 0x44 -> 0x33 -> 0x44 trips
    assert_eq!(
        breaker.record_action_hash(0x44),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x33),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x44),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());

    // Reset clears history window so subsequent navigation starts clean
    breaker.reset();
    assert!(!breaker.is_tripped());
    assert_eq!(
        breaker.record_action_hash(0x33),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_action_hash(0x44),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert!(!breaker.is_tripped());
}

#[test]
fn trips_on_immediate_two_state_oscillation_a_b_a_b() {
    let mut breaker = MerkleCircuitBreaker::default();

    assert!(matches!(
        breaker.record_action_hash(0xA1),
        CircuitBreakerStatus::Closed { .. }
    ));
    assert!(matches!(
        breaker.record_action_hash(0xB2),
        CircuitBreakerStatus::Closed { .. }
    ));
    assert!(matches!(
        breaker.record_action_hash(0xA1),
        CircuitBreakerStatus::Closed { .. }
    ));
    assert_eq!(
        breaker.record_action_hash(0xB2),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());
}

#[test]
fn five_varied_read_only_calls_never_trip_breaker() {
    let mut breaker = MerkleCircuitBreaker::default();
    let unchanged_progress = CompositeProgressFingerprint {
        filtered_dom_hash: 0xDEAD_BEEF,
        url_hash: 0x1234_5678,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: None,
    };

    let calls = [
        ActionSignature::from_parts("tantivy_search", None, "q=rust"),
        ActionSignature::from_parts("tantivy_search", None, "q=wasi"),
        ActionSignature::from_parts("set_of_mark_screenshot", Some("viewport"), "scale=1"),
        ActionSignature::from_parts("semantic_graph_read", Some("#main"), "depth=3"),
        ActionSignature::from_parts("tantivy_search", Some("#docs"), "q=circuit_breaker"),
    ];

    for sig in &calls {
        assert_eq!(
            breaker.record_classified_action(ActionClass::ReadOnly, sig, &unchanged_progress),
            CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0
            }
        );
        assert!(!breaker.is_tripped());
    }
}

#[test]
fn three_identical_read_only_calls_trip_and_reset_recovers_cleanly() {
    let mut breaker = MerkleCircuitBreaker::default();
    let progress = CompositeProgressFingerprint {
        filtered_dom_hash: 0xABCD,
        url_hash: 0x1111,
        scroll_offset_px: (0, 120),
        canvas_perceptual_hash: None,
    };
    let repeated_sig = ActionSignature::from_parts("tantivy_search", None, "q=same");

    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &repeated_sig, &progress),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &repeated_sig, &progress),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &repeated_sig, &progress),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());

    // Subsequent calls remain tripped until reset.
    let varied_sig = ActionSignature::from_parts("tantivy_search", None, "q=different");
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &varied_sig, &progress),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );

    breaker.reset();
    assert!(!breaker.is_tripped());
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &repeated_sig, &progress),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert!(!breaker.is_tripped());
}

#[test]
fn canvas_visual_mutating_actions_track_perceptual_hash_progress_and_stalls() {
    let mut breaker = MerkleCircuitBreaker::default();
    let canvas_sig = ActionSignature::from_parts("canvas_pan", Some("canvas#chart"), "dx=40");

    // 3 consecutive visual actions with changing canvas_perceptual_hash stay healthy
    // even when filtered_dom_hash, url_hash, and scroll_offset_px are unchanged.
    let mut latest = CompositeProgressFingerprint {
        filtered_dom_hash: 0x5555,
        url_hash: 0x6666,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: Some(0x100),
    };
    for perceptual_hash in [0x100u64, 0x200, 0x300] {
        latest.canvas_perceptual_hash = Some(perceptual_hash);
        assert_eq!(
            breaker.record_classified_action(ActionClass::VisualMutating, &canvas_sig, &latest),
            CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0
            }
        );
        assert!(!breaker.is_tripped());
    }

    // 3 consecutive unchanged canvas hashes trip the breaker.
    assert_eq!(
        breaker.record_classified_action(ActionClass::VisualMutating, &canvas_sig, &latest),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::VisualMutating, &canvas_sig, &latest),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 2
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::VisualMutating, &canvas_sig, &latest),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());
}

#[test]
fn human_origin_updates_baseline_without_resetting_stall_count_and_page_timer_is_ignored() {
    let mut breaker = MerkleCircuitBreaker::default();
    let click_sig = ActionSignature::from_parts("click", Some("#disabled-btn"), "");

    let baseline = CompositeProgressFingerprint {
        filtered_dom_hash: 0xAAAA,
        url_hash: 0xBBBB,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: None,
    };

    // Establish baseline + 2 consecutive no-op agent actions.
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &baseline),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &baseline),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &baseline),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 2
        }
    );

    // PageTimer mutation is completely ignored (neither updates baseline nor resets count).
    let timer_tick = CompositeProgressFingerprint {
        filtered_dom_hash: 0x9999_1111,
        ..baseline
    };
    breaker.record_origin_mutation(MutationOrigin::PageTimer, &timer_tick);

    // Human edit in [Collaborative] mode updates baseline without resetting stall count.
    let human_edit = CompositeProgressFingerprint {
        filtered_dom_hash: 0xCCCC,
        ..baseline
    };
    breaker.record_origin_mutation(MutationOrigin::Human, &human_edit);
    assert!(!breaker.is_tripped());

    // Agent's next action fails to mutate the human-edited baseline -> trips on 3rd stall.
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &human_edit),
        CircuitBreakerStatus::Tripped {
            consecutive_no_op_actions: 3
        }
    );
    assert!(breaker.is_tripped());
}

#[test]
fn human_origin_does_not_falsely_trip_healthy_agent_and_agent_origin_delegates() {
    let mut breaker = MerkleCircuitBreaker::default();
    let nav_sig = ActionSignature::from_parts("navigate", None, "step");

    let state_a = CompositeProgressFingerprint {
        filtered_dom_hash: 0x01,
        url_hash: 0x10,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: None,
    };
    let state_b = CompositeProgressFingerprint {
        filtered_dom_hash: 0x02,
        url_hash: 0x20,
        scroll_offset_px: (0, 250),
        canvas_perceptual_hash: None,
    };

    // Single backtrack A -> B -> A is healthy; human then edits to B.
    // Without clearing oscillation history, this would look like A -> B -> A -> B.
    breaker.record_classified_action(ActionClass::Navigation, &nav_sig, &state_a);
    breaker.record_classified_action(ActionClass::Navigation, &nav_sig, &state_b);
    breaker.record_classified_action(ActionClass::Navigation, &nav_sig, &state_a);
    breaker.record_origin_mutation(MutationOrigin::Human, &state_b);
    assert!(!breaker.is_tripped());

    // Agent mutates forward from human-edited state_b to state_c -> remains healthy.
    let state_c = CompositeProgressFingerprint {
        filtered_dom_hash: 0x03,
        url_hash: 0x30,
        scroll_offset_px: (0, 500),
        canvas_perceptual_hash: None,
    };
    assert_eq!(
        breaker.record_classified_action(ActionClass::Navigation, &nav_sig, &state_c),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );

    // MutationOrigin::Agent delegates to normal progress recording and trips after 3 stalls.
    breaker.record_origin_mutation(MutationOrigin::Agent, &state_c);
    assert!(!breaker.is_tripped());
    breaker.record_origin_mutation(MutationOrigin::Agent, &state_c);
    assert!(!breaker.is_tripped());
    breaker.record_origin_mutation(MutationOrigin::Agent, &state_c);
    assert!(breaker.is_tripped());
}

#[test]
fn fingerprints_are_deterministic_and_distinguish_all_fields() {
    let sig_a = ActionSignature::from_parts("ab", Some("c"), "args");
    let sig_b = ActionSignature::from_parts("a", Some("bc"), "args");
    let sig_none = ActionSignature::from_parts("ab", None, "args");
    assert_eq!(sig_a.fingerprint(), sig_a.fingerprint());
    assert_ne!(sig_a.fingerprint(), sig_b.fingerprint());
    assert_ne!(sig_a.fingerprint(), sig_none.fingerprint());

    let base = CompositeProgressFingerprint {
        filtered_dom_hash: 1,
        url_hash: 2,
        scroll_offset_px: (10, -20),
        canvas_perceptual_hash: None,
    };
    let with_zero_canvas = CompositeProgressFingerprint {
        canvas_perceptual_hash: Some(0),
        ..base
    };
    let scrolled = CompositeProgressFingerprint {
        scroll_offset_px: (10, -19),
        ..base
    };
    let navigated = CompositeProgressFingerprint {
        url_hash: 3,
        ..base
    };
    assert_eq!(base.combined_hash(), base.combined_hash());
    assert_ne!(base.combined_hash(), with_zero_canvas.combined_hash());
    assert_ne!(base.combined_hash(), scrolled.combined_hash());
    assert_ne!(base.combined_hash(), navigated.combined_hash());
}

#[test]
fn read_only_calls_do_not_reset_dom_stall_counter_and_mutating_resets_read_only_counter() {
    let mut breaker = MerkleCircuitBreaker::default();
    let dom_sig = ActionSignature::from_parts("click", Some("#btn"), "");
    let ro_sig = ActionSignature::from_parts("screenshot", None, "full");
    let state = CompositeProgressFingerprint {
        filtered_dom_hash: 0x42,
        url_hash: 0x99,
        scroll_offset_px: (0, 0),
        canvas_perceptual_hash: None,
    };

    // Baseline + 2 DOM stalls
    breaker.record_classified_action(ActionClass::DomMutating, &dom_sig, &state);
    breaker.record_classified_action(ActionClass::DomMutating, &dom_sig, &state);
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &dom_sig, &state),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 2
        }
    );

    // Two identical ReadOnly calls stay below threshold and do NOT reset the DOM stall count.
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &ro_sig, &state),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &ro_sig, &state),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 1
        }
    );

    // A mutating action that makes progress resets both DOM stalls and ReadOnly repeat count.
    let mutated = CompositeProgressFingerprint {
        filtered_dom_hash: 0x43,
        ..state
    };
    assert_eq!(
        breaker.record_classified_action(ActionClass::DomMutating, &dom_sig, &mutated),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );

    // Because the mutating action reset the ReadOnly counter, ro_sig starts fresh at 0 repeats.
    assert_eq!(
        breaker.record_classified_action(ActionClass::ReadOnly, &ro_sig, &mutated),
        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: 0
        }
    );
}
