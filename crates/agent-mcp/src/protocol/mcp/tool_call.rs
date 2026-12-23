//! Inbound [`McpToolCall`] and outbound [`McpToolResponse`] envelopes plus core tool builders.

use browser_core::{ActorIdentity, TabId, TrustLevel, WasiResourceLimits};
use serde::{Deserialize, Serialize};

use super::super::default_untrusted_trust_level;

/// Inbound MCP tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolCall {
    /// Name of the MCP tool to invoke (e.g., `"navigate"`, `"get_semantic_diff"`, `"noop_probe"`).
    pub tool_name: String,
    /// JSON arguments object passed to the tool handler.
    pub arguments: serde_json::Value,
    /// Data provenance trust level; deserializes fail-closed to [`TrustLevel::UntrustedWebContent`].
    #[serde(default = "default_untrusted_trust_level")]
    pub trust: TrustLevel,
    /// Optional target [`TabId`]; defaults to the orchestrator's active tab when `None`.
    #[serde(default)]
    pub tab_id: Option<TabId>,
    /// Optional [`ActorIdentity`] initiating this tool call; defaults fail-closed to
    /// [`ActorIdentity::AnonymousUntrusted`] when omitted.
    #[serde(default)]
    pub actor: Option<ActorIdentity>,
    /// Optional correlation identifier for compliance audit tracing.
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl McpToolCall {
    /// Creates an MCP `navigate` tool call targeting `url`.
    #[must_use]
    pub fn navigate(url: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "navigate".to_owned(),
            arguments: serde_json::json!({ "url": url.into() }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `noop_probe` tool call.
    #[must_use]
    pub fn noop_probe(trust: TrustLevel) -> Self {
        Self {
            tool_name: "noop_probe".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `handoff_status` tool call with an optional requested wait cap in seconds.
    #[must_use]
    pub fn handoff_status(wait_secs: Option<u64>) -> Self {
        let arguments = match wait_secs {
            Some(secs) => serde_json::json!({ "wait_secs": secs }),
            None => serde_json::json!({}),
        };
        Self {
            tool_name: "handoff_status".to_owned(),
            arguments,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `resume_handoff` tool call correlating `handoff_id` and `request_state`.
    #[must_use]
    pub fn resume_handoff(handoff_id: impl Into<String>, request_state: impl Into<String>) -> Self {
        Self {
            tool_name: "resume_handoff".to_owned(),
            arguments: serde_json::json!({
                "handoff_id": handoff_id.into(),
                "request_state": request_state.into(),
            }),
            trust: TrustLevel::UserDirect,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `run_wasi_tool` call targeting `module_id` with explicit [`TrustLevel`].
    #[must_use]
    pub fn run_wasi_tool(module_id: impl Into<String>, trust: TrustLevel) -> Self {
        Self {
            tool_name: "run_wasi_tool".to_owned(),
            arguments: serde_json::json!({ "module_id": module_id.into() }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Attaches a standard RFC 4648 base64-encoded WebAssembly `module_bytes` payload to a
    /// `run_wasi_tool` call.
    #[must_use]
    pub fn with_wasi_module_bytes_base64(mut self, module_bytes_base64: impl Into<String>) -> Self {
        if let Some(obj) = self.arguments.as_object_mut() {
            obj.insert(
                "module_bytes".to_owned(),
                serde_json::Value::String(module_bytes_base64.into()),
            );
        }
        self
    }

    /// Attaches caller-requested [`WasiResourceLimits`] to a `run_wasi_tool` call.
    #[must_use]
    pub fn with_wasi_limits(mut self, limits: &WasiResourceLimits) -> Self {
        if let (Some(obj), Ok(val)) = (self.arguments.as_object_mut(), serde_json::to_value(limits))
        {
            obj.insert("limits".to_owned(), val);
        }
        self
    }

    /// Creates an MCP `run_terminal_command` call targeting `program` and `args` with explicit [`TrustLevel`].
    #[must_use]
    pub fn run_terminal_command(
        program: impl Into<String>,
        args: Vec<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "run_terminal_command".to_owned(),
            arguments: serde_json::json!({
                "program": program.into(),
                "args": args,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `list_action_checkpoints` read-only inspection call.
    #[must_use]
    pub fn list_action_checkpoints(trust: TrustLevel) -> Self {
        Self {
            tool_name: "list_action_checkpoints".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `rollback_agent_steps` call requesting a human-authorized rollback of
    /// `steps` mutating actions with a mandatory `human_reason`.
    #[must_use]
    pub fn rollback_agent_steps(
        steps: usize,
        human_reason: impl Into<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "rollback_agent_steps".to_owned(),
            arguments: serde_json::json!({
                "steps": steps,
                "human_reason": human_reason.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `rollback_agent_steps` call targeting a specific checkpoint ID with a
    /// mandatory `human_reason`.
    #[must_use]
    pub fn restore_to_checkpoint(
        checkpoint_id: u64,
        human_reason: impl Into<String>,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "rollback_agent_steps".to_owned(),
            arguments: serde_json::json!({
                "checkpoint_id": checkpoint_id,
                "human_reason": human_reason.into(),
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Targets this MCP tool call at a specific registered [`TabId`].
    #[must_use]
    pub const fn with_tab_id(mut self, tab_id: TabId) -> Self {
        self.tab_id = Some(tab_id);
        self
    }

    /// Attaches an explicit [`ActorIdentity`] to this MCP tool call.
    #[must_use]
    pub fn with_actor(mut self, actor: ActorIdentity) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Attaches an audit correlation identifier to this MCP tool call.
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

/// Outbound MCP tool response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpToolResponse {
    /// Whether the tool invocation completed successfully.
    pub success: bool,
    /// Structured JSON payload returned to the MCP client.
    pub payload: serde_json::Value,
}
