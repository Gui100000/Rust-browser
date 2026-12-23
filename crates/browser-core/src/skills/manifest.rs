use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::config::ExecutionMode;
use crate::error::CoreError;
use crate::taint::TrustLevel;

/// Target consumer audience profile for a `SKILL.md` workflow definition.
///
/// Differentiates guidance tailored for interactive human operators, autonomous AI
/// agents, and stateless single-shot LLMs consuming normalized web context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillAudienceProfile {
    /// Interactive human operator using native GUI controls and accessibility tools.
    Human,
    /// Autonomous AI agent orchestrating multi-step browser actions via MCP/CDP.
    AiAgent,
    /// Stateless or single-shot LLM consuming grounded, normalized web context.
    NonAgenticLlm,
}

impl SkillAudienceProfile {
    /// All supported audience profiles in deterministic canonical order.
    pub const ALL: [Self; 3] = [Self::Human, Self::AiAgent, Self::NonAgenticLlm];

    /// Returns the canonical `snake_case` identifier for this audience profile.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::AiAgent => "ai_agent",
            Self::NonAgenticLlm => "non_agentic_llm",
        }
    }

    /// Returns the canonical discovery tag for this audience profile.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Human => "audience:human",
            Self::AiAgent => "audience:ai_agent",
            Self::NonAgenticLlm => "audience:non_agentic_llm",
        }
    }

    /// Returns the canonical built-in `"Modern Web Guidance"` skill name for this profile.
    #[must_use]
    pub const fn builtin_skill_name(self) -> &'static str {
        match self {
            Self::Human => crate::builtin_skills::MODERN_WEB_GUIDANCE_HUMAN_NAME,
            Self::AiAgent => crate::builtin_skills::MODERN_WEB_GUIDANCE_AGENT_NAME,
            Self::NonAgenticLlm => crate::builtin_skills::MODERN_WEB_GUIDANCE_LLM_NAME,
        }
    }

    /// Returns the default [`ExecutionMode`] recommended for this audience profile.
    #[must_use]
    pub const fn default_execution_mode(self) -> ExecutionMode {
        match self {
            Self::Human => ExecutionMode::Gui,
            Self::AiAgent | Self::NonAgenticLlm => ExecutionMode::Headless,
        }
    }

    /// Parses an audience profile identifier (case-insensitive, accepting `snake_case`,
    /// `kebab-case`, and concise aliases such as `"agent"` or `"llm"`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "human" | "audience:human" => Some(Self::Human),
            "ai_agent" | "ai-agent" | "agent" | "audience:ai_agent" | "audience:ai-agent" => {
                Some(Self::AiAgent)
            }
            "non_agentic_llm"
            | "non-agentic-llm"
            | "llm"
            | "audience:non_agentic_llm"
            | "audience:non-agentic-llm" => Some(Self::NonAgenticLlm),
            _ => None,
        }
    }
}

impl fmt::Display for SkillAudienceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SkillAudienceProfile {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CoreError::SkillParseError(format!(
                "unknown skill audience profile `{s}`; expected `human`, `ai_agent`, or `non_agentic_llm`"
            ))
        })
    }
}

/// Parsed representation of a native `SKILL.md` workflow definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillManifest {
    /// Unique identifier for the skill.
    pub name: String,
    /// Concise description of when and how the skill should be used.
    pub description: String,
    /// Optional target audience profile declared in YAML frontmatter (`audience: ...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<SkillAudienceProfile>,
    /// Optional lifecycle or intent triggers associated with the skill.
    #[serde(default)]
    pub triggers: Vec<String>,
    /// Optional categorization tags for discovery.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Markdown instructions body following the YAML frontmatter block.
    pub body: String,
    /// Provenance trust tier of the skill definition.
    #[serde(default = "default_trusted_system")]
    pub trust: TrustLevel,
}

impl SkillManifest {
    /// Returns `true` if this skill targets the requested [`SkillAudienceProfile`].
    ///
    /// When [`Self::audience`] is explicitly set, matching compares that field directly.
    /// When [`Self::audience`] is `None`, falls back to checking [`Self::tags`] for the
    /// profile's canonical identifier (`"human"`, `"ai_agent"`, `"non_agentic_llm"`) or
    /// namespaced tag (`"audience:..."`).
    #[must_use]
    pub fn matches_profile(&self, profile: SkillAudienceProfile) -> bool {
        if let Some(explicit) = self.audience {
            return explicit == profile;
        }
        self.tags
            .iter()
            .any(|tag| SkillAudienceProfile::parse(tag) == Some(profile))
    }
}

const fn default_trusted_system() -> TrustLevel {
    TrustLevel::TrustedSystem
}
