//! Anti-loop circuit breaker abstractions for halting unproductive AI agent cycles.
//!
//! Tracks consecutive identical DOM/Semantic Graph Merkle root hashes, composite progress
//! fingerprints (filtered DOM hash, URL hash, viewport scroll offset, and `<canvas>` perceptual
//! hashes), read-only repetition guards, actor-origin mutations, and repeating 2-state
//! oscillations (`A -> B -> A -> B`) via [`MerkleCircuitBreaker`].

mod breaker;
mod types;

#[cfg(test)]
mod tests;

pub use self::breaker::MerkleCircuitBreaker;
pub use self::types::{
    ActionClass, ActionSignature, AntiLoopCircuitBreaker, CircuitBreakerStatus,
    CompositeProgressFingerprint, MutationOrigin,
};
