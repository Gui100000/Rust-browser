use browser_core::{ActorIdentity, TabId, TrustLevel};
use serde::{Deserialize, Serialize};

use crate::handoff_gate::BoxFuture;

use super::{AgentError, default_untrusted_trust_level};

/// Chrome DevTools Protocol (CDP) command envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpCommand {
    /// Client-supplied JSON-RPC request identifier echoed in [`CdpResponse::id`].
    pub id: u64,
    /// CDP domain and method name (e.g., `"Page.navigate"`, `"DOM.getDocument"`).
    pub method: String,
    /// JSON parameter object for the CDP method.
    pub params: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional [`ActorIdentity`] initiating this CDP command; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl CdpCommand {
    /// Targets this CDP command at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Attaches an explicit [`ActorIdentity`] to this CDP command.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this CDP command.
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

/// Chrome DevTools Protocol (CDP) response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpResponse {
    /// Request identifier echoed from [`CdpCommand::id`].
    pub id: u64,
    /// JSON result object returned by the CDP handler.
    pub result: serde_json::Value,
}

/// Trait boundary for CDP compatibility bridge.
pub trait CdpBridge: Send + Sync {
    /// Dispatches a [`CdpCommand`] through the shared-state orchestrator safety pipeline.
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError>;
}

/// Runtime-agnostic async trait boundary for the Chrome DevTools Protocol (CDP) bridge.
pub trait AsyncCdpBridge: Send + Sync {
    /// Asynchronously dispatches a [`CdpCommand`] through the shared-state orchestrator safety
    /// pipeline.
    fn send_command(&self, command: CdpCommand) -> BoxFuture<'_, Result<CdpResponse, AgentError>>;
}
