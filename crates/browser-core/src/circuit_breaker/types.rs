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
/// Used by [`MerkleCircuitBreaker::record_classified_action`](super::MerkleCircuitBreaker::record_classified_action)
/// to guard [`ActionClass::ReadOnly`] calls against repeating the exact same tool, target, and
/// normalized arguments consecutively while permitting varied read-only queries.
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
/// Enables [`MerkleCircuitBreaker`](super::MerkleCircuitBreaker) to detect genuine progress
/// across DOM mutations, URL or history transitions, viewport scrolling, and `<canvas>` visual
/// updates while ignoring volatile DOM subtrees filtered prior to hashing.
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
