use serde::{Deserialize, Serialize};

/// Policy enforcement decision returned by [`crate::rights::RightsPolicyEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RightsDecision {
    /// Navigation and automated ingestion/grounding are permitted.
    Allow,
    /// Textual grounding is permitted, but image assets must be omitted/redacted (`noimageai`).
    DisallowImageAi,
    /// Automated navigation, scraping, or LLM grounding is blocked by publisher rights policy.
    BlockAutomatedIngestion {
        /// Human-readable reason explaining why automated ingestion was blocked.
        reason: String,
    },
}

impl RightsDecision {
    /// Returns `true` if automated ingestion is completely blocked.
    #[must_use]
    pub const fn is_blocked(&self) -> bool {
        matches!(self, Self::BlockAutomatedIngestion { .. })
    }
}

/// Raw origin-level rights documents fetched for a web origin (`scheme://host[:port]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginRightsBundle {
    /// Raw contents of `/robots.txt`, if present (`HTTP 200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub robots_txt: Option<String>,
    /// Raw contents of `/.well-known/tdmrep.json`, if present (`HTTP 200`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tdmrep_json: Option<String>,
}
