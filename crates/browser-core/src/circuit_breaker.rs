use serde::{Deserialize, Serialize};

/// Status returned after recording an agent action against the anti-loop circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitBreakerStatus {
    /// Normal operation; state mutated or repeat count is below the threshold.
    Closed { consecutive_no_op_actions: u32 },
    /// Circuit breaker tripped after reaching the consecutive non-mutating action threshold.
    Tripped { consecutive_no_op_actions: u32 },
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

/// Default 3-action anti-loop circuit breaker tracking consecutive identical Merkle hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleCircuitBreaker {
    max_consecutive_repeats: u32,
    last_hash: Option<u64>,
    consecutive_repeats: u32,
    tripped: bool,
}

impl MerkleCircuitBreaker {
    /// Creates a new circuit breaker with the given threshold (minimum `1`, default `3`).
    #[must_use]
    pub fn new(max_consecutive_repeats: u32) -> Self {
        Self {
            max_consecutive_repeats: max_consecutive_repeats.max(1),
            last_hash: None,
            consecutive_repeats: 0,
            tripped: false,
        }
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

        match self.last_hash {
            Some(prev) if prev == state_hash => {
                self.consecutive_repeats += 1;
                if self.consecutive_repeats >= self.max_consecutive_repeats {
                    self.tripped = true;
                    CircuitBreakerStatus::Tripped {
                        consecutive_no_op_actions: self.consecutive_repeats,
                    }
                } else {
                    CircuitBreakerStatus::Closed {
                        consecutive_no_op_actions: self.consecutive_repeats,
                    }
                }
            }
            _ => {
                self.last_hash = Some(state_hash);
                self.consecutive_repeats = 0;
                CircuitBreakerStatus::Closed {
                    consecutive_no_op_actions: 0,
                }
            }
        }
    }

    fn reset(&mut self) {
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
}
