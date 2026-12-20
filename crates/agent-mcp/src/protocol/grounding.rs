use browser_core::{ActorIdentity, TabId, TrustLevel};
use file_normalizer::{ChannelSelection, NormalizedBundle, ProjectedNormalizedBundle};
use serde::{Deserialize, Serialize};
use web_engine::{CompatibilityDiagnostic, SemanticDiff, SetOfMarkOverlay};

use crate::handoff_gate::BoxFuture;

use super::{AgentError, default_untrusted_trust_level};

/// Request sent to the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundingRequest {
    /// Target URL to navigate to and ground.
    pub url: String,
    /// Whether to include a [`SetOfMarkOverlay`] alongside the semantic diff.
    pub include_set_of_mark: bool,
    /// Requested logical viewport width in pixels.
    pub viewport_width: u32,
    /// Requested logical viewport height in pixels.
    pub viewport_height: u32,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional [`ChannelSelection`] projection applied when `include_full_bundle` is `false`;
    /// defaults to [`ChannelSelection::llm_compact()`] when omitted.
    #[serde(default)]
    pub channel_selection: Option<ChannelSelection>,
    /// When `true`, populates legacy [`GroundingResponse::normalized_bundle`] with the full
    /// 4-channel bundle and omits [`GroundingResponse::projected_bundle`].
    #[serde(default)]
    pub include_full_bundle: bool,
}

impl GroundingRequest {
    /// Targets this grounding request at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Sets an explicit [`ChannelSelection`] projection for this grounding request.
    #[must_use]
    pub const fn with_channel_selection(mut self, selection: ChannelSelection) -> Self {
        self.channel_selection = Some(selection);
        self
    }

    /// Requests the full 4-channel [`NormalizedBundle`] instead of a compact projection.
    #[must_use]
    pub const fn with_full_bundle(mut self, include_full_bundle: bool) -> Self {
        self.include_full_bundle = include_full_bundle;
        self
    }

    /// Wraps this grounding request with explicit audit attribution metadata.
    #[must_use]
    pub fn with_attribution(
        self,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor,
            correlation_id,
        }
    }

    /// Wraps this grounding request with an explicit [`ActorIdentity`].
    #[must_use]
    pub fn with_actor(self, actor: ActorIdentity) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor: Some(actor),
            correlation_id: None,
        }
    }

    /// Wraps this grounding request with an audit correlation identifier.
    #[must_use]
    pub fn with_correlation_id(
        self,
        correlation_id: impl Into<String>,
    ) -> AttributedGroundingRequest {
        AttributedGroundingRequest {
            request: self,
            actor: None,
            correlation_id: Some(correlation_id.into()),
        }
    }
}

/// [`GroundingRequest`] envelope carrying optional [`ActorIdentity`] and audit correlation ID
/// while preserving backwards-compatible struct-literal construction on [`GroundingRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedGroundingRequest {
    /// Underlying headless grounding request parameters.
    #[serde(flatten)]
    pub request: GroundingRequest,
    /// Optional [`ActorIdentity`] initiating this grounding request; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl AttributedGroundingRequest {
    /// Attaches an explicit [`ActorIdentity`] to this attributed grounding request.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this attributed grounding request.
    #[must_use]
    pub fn with_correlation_id(mut self, correlation_id: impl Into<String>) -> Self {
        self.correlation_id = Some(correlation_id.into());
        self
    }

    /// Returns the explicit [`ActorIdentity`] or fails closed to [`ActorIdentity::AnonymousUntrusted`].
    #[must_use]
    pub fn effective_actor(&self) -> ActorIdentity {
        self.actor.clone().unwrap_or_default()
    }
}

/// Response returned by the headless LLM web grounding endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GroundingResponse {
    /// Final resolved URL after navigation.
    pub url: String,
    /// Incremental or origin-reset [`SemanticDiff`] of the page's semantic graph.
    pub semantic_diff: SemanticDiff,
    /// Optional [`SetOfMarkOverlay`] interactive element overlay when requested.
    pub set_of_mark: Option<SetOfMarkOverlay>,
    /// Optional full 4-channel [`NormalizedBundle`] populated only when `include_full_bundle` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normalized_bundle: Option<NormalizedBundle>,
    /// Optional compact [`ProjectedNormalizedBundle`] populated by default via
    /// [`ChannelSelection::llm_compact()`] (mutually exclusive with `normalized_bundle`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected_bundle: Option<ProjectedNormalizedBundle>,
    /// Structured web platform compatibility diagnostics emitted by the engine for this page.
    #[serde(default)]
    pub compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
}

/// Trait boundary for headless LLM web grounding endpoints.
pub trait GroundingEndpoint: Send + Sync {
    /// Navigates, extracts semantic diffs, and optionally computes Set-of-Mark and 4-channel normalization.
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError>;
}

/// Runtime-agnostic async trait boundary for headless LLM web grounding endpoints.
pub trait AsyncGroundingEndpoint: Send + Sync {
    /// Asynchronously navigates, extracts semantic diffs, and optionally computes Set-of-Mark
    /// and 4-channel normalization.
    fn ground(
        &self,
        request: GroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>>;

    /// Asynchronously executes a headless grounding request with explicit caller attribution and
    /// optional correlation metadata for compliance audit and action logging.
    fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        _actor: Option<ActorIdentity>,
        _correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        self.ground(request)
    }
}
