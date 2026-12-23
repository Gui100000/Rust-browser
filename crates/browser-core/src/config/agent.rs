use serde::{Deserialize, Serialize};

/// Minimum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MIN_CIRCUIT_BREAKER_REPEATS: u32 = 1;

/// Maximum permitted consecutive non-mutating repeats before tripping the circuit breaker.
pub const MAX_CIRCUIT_BREAKER_REPEATS: u32 = 20;

/// Granular AI agent autonomy tier configurable in settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentAutonomyLevel {
    /// Agent may only read and summarize pages.
    ReadOnly,
    /// Agent may navigate and click, pausing on form submissions and payments.
    #[default]
    Supervised,
    /// Full autonomous mode within taint firewall and circuit breaker limits.
    Autonomous,
}

/// AI agent orchestration and safety limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// Number of consecutive non-mutating agent actions before tripping the circuit breaker.
    pub circuit_breaker_max_repeats: u32,
    /// Suspends all agent emissions while waiting for human intervention (Zero-Token Sleep).
    pub zero_token_sleep_enabled: bool,
    /// Enables incremental Merkle semantic diffing for token efficiency.
    pub incremental_semantic_diff: bool,
    /// Granular AI agent autonomy tier (`read_only`, `supervised`, or `autonomous`).
    #[serde(default)]
    pub autonomy_level: AgentAutonomyLevel,
    /// Enables native `SKILL.md` workflow discovery and invocation.
    #[serde(default = "super::default_true")]
    pub skills_enabled: bool,
    /// Enables synchronous lifecycle hook dispatch on the in-memory hook bus.
    #[serde(default = "super::default_true")]
    pub hooks_enabled: bool,
    /// Optional directories to scan for `SKILL.md` workflows on desktop targets.
    #[serde(default)]
    pub skill_directories: Vec<String>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            circuit_breaker_max_repeats: 3,
            zero_token_sleep_enabled: true,
            incremental_semantic_diff: true,
            autonomy_level: AgentAutonomyLevel::default(),
            skills_enabled: true,
            hooks_enabled: true,
            skill_directories: Vec::new(),
        }
    }
}
