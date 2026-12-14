//! Anti-loop circuit breaker abstractions for halting unproductive AI agent cycles.
//!
//! Tracks consecutive identical DOM/Semantic Graph Merkle root hashes as well as repeating
//! 2-state oscillations (`A -> B -> A -> B`) via [`MerkleCircuitBreaker`].

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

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

/// Default 3-action anti-loop circuit breaker tracking consecutive identical Merkle hashes
/// and repeating 2-state oscillations (`A -> B -> A -> B`) via a bounded history window.
///
/// # Examples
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCircuitBreaker {
    max_consecutive_repeats: u32,
    max_history: usize,
    history: VecDeque<u64>,
    last_hash: Option<u64>,
    consecutive_repeats: u32,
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
            tripped: false,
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
}
