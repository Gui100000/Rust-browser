//! Anti-loop circuit breaker abstractions for halting unproductive AI agent cycles.
//!
//! Tracks consecutive identical DOM/Semantic Graph Merkle root hashes, composite progress
//! fingerprints (filtered DOM hash, URL hash, viewport scroll offset, and `<canvas>` perceptual
//! hashes), read-only repetition guards, actor-origin mutations, and repeating 2-state
//! oscillations (`A -> B -> A -> B`) via [`MerkleCircuitBreaker`].

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;

#[inline]
fn fnv_mix_bytes(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(FNV_PRIME_64);
    }
}

#[inline]
fn fnv_mix_str(hash: &mut u64, value: &str) {
    let len_bytes = (value.len() as u64).to_le_bytes();
    fnv_mix_bytes(hash, &len_bytes);
    fnv_mix_bytes(hash, value.as_bytes());
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS_64;
    fnv_mix_bytes(&mut hash, bytes);
    hash
}

/// Classification of an agent tool or browser action for anti-loop evaluation.
///
/// Separates non-mutating inspection tools from DOM, visual, and navigation actions so
/// read-only queries never falsely trip the DOM mutation circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionClass {
    /// Non-mutating inspection action (such as `tantivy` BM25 queries, semantic graph reads,
    /// or Set-of-Mark screenshots). Exempt from the DOM mutation counter and guarded instead
    /// against repeating the exact same [`ActionSignature`] consecutively.
    ReadOnly,
    /// Action expected to mutate the DOM or Semantic Graph (such as clicking a button or
    /// filling a form field).
    DomMutating,
    /// Action expected to mutate rendered pixels on a `<canvas>` or visual surface without
    /// necessarily changing the DOM tree.
    VisualMutating,
    /// Action expected to change the active URL, navigation history, or viewport scroll state.
    Navigation,
}

/// Origin of an observed page or browser state mutation.
///
/// Used in `[Collaborative]` mode and on pages with live timers to distinguish agent-driven
/// progress from human edits and autonomous page timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationOrigin {
    /// Mutation triggered by an AI agent action.
    Agent,
    /// Mutation triggered directly by the human operator (for example, in `[Collaborative]` mode).
    Human,
    /// Autonomous page mutation triggered by timers, clocks, or rotating banners.
    PageTimer,
}

/// Canonical, deterministic signature of an agent tool invocation.
///
/// Used by [`MerkleCircuitBreaker::record_classified_action`] to guard [`ActionClass::ReadOnly`]
/// calls against repeating the exact same tool, target, and normalized arguments consecutively
/// while permitting varied read-only queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActionSignature {
    /// Name of the invoked MCP/CDP tool or browser action.
    pub tool_name: String,
    /// Optional target identifier (such as a node ID, CSS selector, or resource URI).
    pub target: Option<String>,
    /// Deterministic 64-bit hash of the canonicalized/normalized tool arguments.
    pub normalized_args_hash: u64,
}

impl ActionSignature {
    /// Builds an [`ActionSignature`] from a tool name, optional target, and normalized argument
    /// payload by hashing `normalized_args` with deterministic 64-bit FNV-1a.
    #[must_use]
    pub fn from_parts(
        tool_name: impl Into<String>,
        target: Option<&str>,
        normalized_args: &str,
    ) -> Self {
        Self {
            tool_name: tool_name.into(),
            target: target.map(str::to_owned),
            normalized_args_hash: fnv1a_64(normalized_args.as_bytes()),
        }
    }

    /// Computes a deterministic fixed-endian 64-bit FNV-1a fingerprint over `tool_name`,
    /// `target`, and `normalized_args_hash`.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS_64;
        fnv_mix_str(&mut hash, &self.tool_name);
        match &self.target {
            Some(target) => {
                fnv_mix_bytes(&mut hash, &[1]);
                fnv_mix_str(&mut hash, target);
            }
            None => fnv_mix_bytes(&mut hash, &[0]),
        }
        fnv_mix_bytes(&mut hash, &self.normalized_args_hash.to_le_bytes());
        hash
    }
}

/// Composite progress fingerprint combining semantic, navigation, scroll, and visual state.
///
/// Enables [`MerkleCircuitBreaker`] to detect genuine progress across DOM mutations, URL or
/// history transitions, viewport scrolling, and `<canvas>` visual updates while ignoring
/// volatile DOM subtrees filtered prior to hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompositeProgressFingerprint {
    /// Volatility-filtered Semantic Graph Merkle root hash.
    pub filtered_dom_hash: u64,
    /// Deterministic hash of the active URL and/or navigation history position.
    pub url_hash: u64,
    /// Current viewport scroll offset `(x, y)` in logical pixels.
    pub scroll_offset_px: (i32, i32),
    /// Optional perceptual hash of a targeted `<canvas>` or visual surface (used for
    /// [`ActionClass::VisualMutating`] actions).
    pub canvas_perceptual_hash: Option<u64>,
}

impl CompositeProgressFingerprint {
    /// Computes a deterministic fixed-endian 64-bit FNV-1a hash combining all fingerprint
    /// channels (`filtered_dom_hash`, `url_hash`, `scroll_offset_px`, and
    /// `canvas_perceptual_hash`).
    #[must_use]
    pub fn combined_hash(&self) -> u64 {
        let mut hash = FNV_OFFSET_BASIS_64;
        fnv_mix_bytes(&mut hash, &self.filtered_dom_hash.to_le_bytes());
        fnv_mix_bytes(&mut hash, &self.url_hash.to_le_bytes());
        fnv_mix_bytes(&mut hash, &self.scroll_offset_px.0.to_le_bytes());
        fnv_mix_bytes(&mut hash, &self.scroll_offset_px.1.to_le_bytes());
        match self.canvas_perceptual_hash {
            Some(canvas_hash) => {
                fnv_mix_bytes(&mut hash, &[1]);
                fnv_mix_bytes(&mut hash, &canvas_hash.to_le_bytes());
            }
            None => fnv_mix_bytes(&mut hash, &[0]),
        }
        hash
    }
}

/// Status returned after recording an agent action against the anti-loop circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerStatus {
    /// Normal operation; state mutated or repeat count is below the threshold.
    Closed {
        /// Number of consecutive actions that did not mutate the observed state hash.
        consecutive_no_op_actions: u32,
    },
    /// Circuit breaker tripped after reaching the consecutive non-mutating action threshold.
    Tripped {
        /// Number of consecutive non-mutating actions recorded when the breaker tripped.
        consecutive_no_op_actions: u32,
    },
}

/// Interface for detecting and halting unproductive AI agent loops.
pub trait AntiLoopCircuitBreaker: Send + Sync {
    /// Records the DOM/Semantic Graph Merkle root hash observed after an agent action.
    fn record_action_hash(&mut self, state_hash: u64) -> CircuitBreakerStatus;

    /// Resets the breaker state (for example, after human intervention).
    fn reset(&mut self);

    /// Returns whether the circuit breaker is currently tripped.
    fn is_tripped(&self) -> bool;
}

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

#[cfg(test)]
mod tests {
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
}
