use std::collections::VecDeque;

use super::types::{
    ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
    CompositeProgressFingerprint, MutationOrigin,
};

/// Default 3-action anti-loop circuit breaker tracking consecutive identical Merkle hashes,
/// composite progress fingerprints, read-only repetition guards, actor-origin mutations,
/// and repeating 2-state oscillations (`A -> B -> A -> B`) via a bounded history window.
///
/// # Examples
///
/// Basic raw Merkle hash tracking:
///
/// ```
/// use browser_core::{AntiLoopCircuitBreaker, CircuitBreakerStatus, MerkleCircuitBreaker};
///
/// let mut breaker = MerkleCircuitBreaker::default();
/// assert_eq!(
///     breaker.record_action_hash(0xAA),
///     CircuitBreakerStatus::Closed { consecutive_no_op_actions: 0 }
/// );
/// assert_eq!(
///     breaker.record_action_hash(0xAA),
///     CircuitBreakerStatus::Closed { consecutive_no_op_actions: 1 }
/// );
/// assert_eq!(
///     breaker.record_action_hash(0xAA),
///     CircuitBreakerStatus::Closed { consecutive_no_op_actions: 2 }
/// );
/// assert_eq!(
///     breaker.record_action_hash(0xAA),
///     CircuitBreakerStatus::Tripped { consecutive_no_op_actions: 3 }
/// );
/// assert!(breaker.is_tripped());
///
/// breaker.reset();
/// assert!(!breaker.is_tripped());
/// ```
///
/// Classified read-only queries, composite progress fingerprints, and collaborative human edits:
///
/// ```
/// use browser_core::{
///     ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
///     CompositeProgressFingerprint, MerkleCircuitBreaker, MutationOrigin,
/// };
///
/// let mut breaker = MerkleCircuitBreaker::default();
/// let initial = CompositeProgressFingerprint {
///     filtered_dom_hash: 0x1001,
///     url_hash: 0x2002,
///     scroll_offset_px: (0, 0),
///     canvas_perceptual_hash: None,
/// };
///
/// // Varied ReadOnly queries never trip the breaker even when DOM hash is unchanged.
/// for query in ["q=rust", "q=blitz", "q=tantivy"] {
///     let sig = ActionSignature::from_parts("tantivy_search", None, query);
///     assert_eq!(
///         breaker.record_classified_action(ActionClass::ReadOnly, &sig, &initial),
///         CircuitBreakerStatus::Closed { consecutive_no_op_actions: 0 }
///     );
/// }
///
/// // Collaborative human edits update the baseline without resetting a stalled agent's count.
/// let click_sig = ActionSignature::from_parts("click", Some("#submit"), "");
/// breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &initial);
/// breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &initial);
/// breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &initial);
///
/// let human_edited = CompositeProgressFingerprint {
///     filtered_dom_hash: 0x9999,
///     ..initial
/// };
/// breaker.record_origin_mutation(MutationOrigin::Human, &human_edited);
///
/// // Next no-op agent action against the human-edited baseline still trips on the 3rd stall.
/// assert_eq!(
///     breaker.record_classified_action(ActionClass::DomMutating, &click_sig, &human_edited),
///     CircuitBreakerStatus::Tripped { consecutive_no_op_actions: 3 }
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCircuitBreaker {
    max_consecutive_repeats: u32,
    max_history: usize,
    history: VecDeque<u64>,
    last_hash: Option<u64>,
    consecutive_repeats: u32,
    last_read_only_signature: Option<u64>,
    consecutive_read_only_repeats: u32,
    tripped: bool,
}

impl MerkleCircuitBreaker {
    /// Creates a new circuit breaker with the given threshold (minimum `1`, default `3`).
    #[must_use]
    pub fn new(max_consecutive_repeats: u32) -> Self {
        let clamped = max_consecutive_repeats.max(1);
        let max_history = (clamped as usize).saturating_add(1).max(4);
        Self {
            max_consecutive_repeats: clamped,
            max_history,
            history: VecDeque::with_capacity(max_history),
            last_hash: None,
            consecutive_repeats: 0,
            last_read_only_signature: None,
            consecutive_read_only_repeats: 0,
            tripped: false,
        }
    }

    /// Records a classified agent action along with its canonical [`ActionSignature`] and
    /// [`CompositeProgressFingerprint`].
    ///
    /// - [`ActionClass::ReadOnly`]: Exempt from the DOM mutation counter; tracks consecutive
    ///   identical [`ActionSignature::fingerprint`] values and trips when
    ///   `max_consecutive_repeats` consecutive identical read-only calls occur. Varied
    ///   read-only calls reset the read-only repeat counter and return
    ///   [`CircuitBreakerStatus::Closed`].
    /// - [`ActionClass::DomMutating`], [`ActionClass::VisualMutating`], and
    ///   [`ActionClass::Navigation`]: Resets the read-only repeat counter and evaluates
    ///   [`CompositeProgressFingerprint::combined_hash`] against the stall and 2-state
    ///   oscillation detector.
    pub fn record_classified_action(
        &mut self,
        class: ActionClass,
        signature: &ActionSignature,
        progress: &CompositeProgressFingerprint,
    ) -> CircuitBreakerStatus {
        if self.tripped {
            return CircuitBreakerStatus::Tripped {
                consecutive_no_op_actions: self.consecutive_repeats,
            };
        }

        match class {
            ActionClass::ReadOnly => {
                let fp = signature.fingerprint();
                if self.last_read_only_signature == Some(fp) {
                    self.consecutive_read_only_repeats =
                        self.consecutive_read_only_repeats.saturating_add(1);
                } else {
                    self.last_read_only_signature = Some(fp);
                    self.consecutive_read_only_repeats = 1;
                }

                if self.consecutive_read_only_repeats >= self.max_consecutive_repeats {
                    self.tripped = true;
                    self.consecutive_repeats = self.consecutive_read_only_repeats;
                    return CircuitBreakerStatus::Tripped {
                        consecutive_no_op_actions: self.consecutive_read_only_repeats,
                    };
                }

                CircuitBreakerStatus::Closed {
                    consecutive_no_op_actions: self.consecutive_read_only_repeats.saturating_sub(1),
                }
            }
            ActionClass::DomMutating | ActionClass::VisualMutating | ActionClass::Navigation => {
                self.last_read_only_signature = None;
                self.consecutive_read_only_repeats = 0;
                self.record_action_hash(progress.combined_hash())
            }
        }
    }

    /// Records a state mutation tagged with its [`MutationOrigin`].
    ///
    /// - [`MutationOrigin::Human`]: Updates the baseline progress fingerprint (`last_hash` and
    ///   oscillation baseline) without decrementing or resetting the agent's
    ///   `consecutive_no_op_actions` stall counter. Human edits in `[Collaborative]` mode
    ///   therefore never grant false progress to a stalled agent and never falsely trip a
    ///   healthy agent.
    /// - [`MutationOrigin::PageTimer`]: Ignored (does not mutate the baseline or counters).
    /// - [`MutationOrigin::Agent`]: Resets the read-only repeat counter and delegates to
    ///   normal composite progress recording.
    pub fn record_origin_mutation(
        &mut self,
        origin: MutationOrigin,
        new_progress: &CompositeProgressFingerprint,
    ) {
        match origin {
            MutationOrigin::Human => {
                let combined = new_progress.combined_hash();
                self.last_hash = Some(combined);
                self.history.clear();
                self.history.push_back(combined);
            }
            MutationOrigin::PageTimer => {}
            MutationOrigin::Agent => {
                self.last_read_only_signature = None;
                self.consecutive_read_only_repeats = 0;
                let _ = self.record_action_hash(new_progress.combined_hash());
            }
        }
    }

    /// Returns `true` when the bounded history window forms a repeating 2-state oscillation
    /// such as `A -> B -> A -> B` with `A != B`.
    fn has_two_state_oscillation(&self) -> bool {
        if self.history.len() < self.max_history || self.history.len() < 4 {
            return false;
        }
        let first = self.history[0];
        let second = self.history[1];
        if first == second {
            return false;
        }
        (2..self.history.len()).all(|idx| self.history[idx] == self.history[idx - 2])
    }
}

impl Default for MerkleCircuitBreaker {
    fn default() -> Self {
        Self::new(3)
    }
}

impl AntiLoopCircuitBreaker for MerkleCircuitBreaker {
    fn record_action_hash(&mut self, state_hash: u64) -> CircuitBreakerStatus {
        if self.tripped {
            return CircuitBreakerStatus::Tripped {
                consecutive_no_op_actions: self.consecutive_repeats,
            };
        }

        if self.history.len() == self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(state_hash);

        match self.last_hash {
            Some(prev) if prev == state_hash => {
                self.consecutive_repeats += 1;
                if self.consecutive_repeats >= self.max_consecutive_repeats {
                    self.tripped = true;
                    return CircuitBreakerStatus::Tripped {
                        consecutive_no_op_actions: self.consecutive_repeats,
                    };
                }
            }
            _ => {
                self.last_hash = Some(state_hash);
                self.consecutive_repeats = 0;
            }
        }

        if self.has_two_state_oscillation() {
            self.consecutive_repeats = self.max_consecutive_repeats;
            self.tripped = true;
            return CircuitBreakerStatus::Tripped {
                consecutive_no_op_actions: self.consecutive_repeats,
            };
        }

        CircuitBreakerStatus::Closed {
            consecutive_no_op_actions: self.consecutive_repeats,
        }
    }

    fn reset(&mut self) {
        self.history.clear();
        self.last_hash = None;
        self.consecutive_repeats = 0;
        self.last_read_only_signature = None;
        self.consecutive_read_only_repeats = 0;
        self.tripped = false;
    }

    fn is_tripped(&self) -> bool {
        self.tripped
    }
}
