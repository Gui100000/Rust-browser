//! Builder methods on [`McpToolCall`] for per-tab dual/secondary context isolation and
//! bidirectional authorization messages.

use browser_core::{
    ActionRiskLevel, HumanAuthorizationResponse, PreAuthorizationScope, SelectiveCopyItem,
    TabContextMode, TrustLevel,
};
use file_normalizer::exact_copy::ExactCopyScope;
use web_engine::AgentTranslationOverride;

use super::McpToolCall;

impl McpToolCall {
    /// Attaches an optional `agent_message` (Agent -> Human rationale, validated and sanitized to
    /// `<= 1,000` chars during dispatch) to this MCP tool call's arguments.
    #[must_use]
    pub fn with_agent_message(mut self, message: impl Into<String>) -> Self {
        if let Some(obj) = self.arguments.as_object_mut() {
            obj.insert(
                "agent_message".to_owned(),
                serde_json::Value::String(message.into()),
            );
        }
        self
    }

    /// Returns the raw `agent_message` argument string if present on this MCP tool call.
    #[must_use]
    pub fn agent_message(&self) -> Option<&str> {
        self.arguments
            .get("agent_message")
            .and_then(serde_json::Value::as_str)
    }

    /// Creates an MCP `tab_context_inspect` call inspecting per-tab context isolation metadata
    /// (mode, partition IDs, risk ack, copy counts, and redacted audit log) without exposing
    /// raw secrets.
    #[must_use]
    pub fn tab_context_inspect(trust: TrustLevel) -> Self {
        Self {
            tool_name: "tab_context_inspect".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `tab_context_set_mode` call switching a tab's [`TabContextMode`] (strictly
    /// requires [`TrustLevel::UserDirect`] and an explicit `risk_acknowledgment` for
    /// [`TabContextMode::UnifiedShared`]).
    #[must_use]
    pub fn tab_context_set_mode(
        mode: TabContextMode,
        risk_acknowledgment: Option<String>,
        trust: TrustLevel,
    ) -> Self {
        let mut arguments = serde_json::json!({ "mode": mode });
        if let Some(ack) = risk_acknowledgment
            && let Some(obj) = arguments.as_object_mut()
        {
            obj.insert(
                "risk_acknowledgment".to_owned(),
                serde_json::Value::String(ack),
            );
        }
        Self {
            tool_name: "tab_context_set_mode".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `tab_context_selective_copy` call copying a single [`SelectiveCopyItem`]
    /// from Human -> Agent (strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn tab_context_selective_copy(item: &SelectiveCopyItem, trust: TrustLevel) -> Self {
        Self {
            tool_name: "tab_context_selective_copy".to_owned(),
            arguments: serde_json::json!({ "item": item }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `pre_auth_respond` call applying a [`HumanAuthorizationResponse`] (any of
    /// the 5 [`browser_core::HumanAuthorizationDecision`] variants plus optional `human_message`
    /// <= 1,000 chars; strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn pre_auth_respond(
        scope: &PreAuthorizationScope,
        max_risk_level: ActionRiskLevel,
        human_rationale: impl Into<String>,
        response: &HumanAuthorizationResponse,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "pre_auth_respond".to_owned(),
            arguments: serde_json::json!({
                "scope": scope,
                "max_risk_level": max_risk_level,
                "human_rationale": human_rationale.into(),
                "response": response,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `set_agent_translation_override` call setting or resetting a tab's
    /// [`AgentTranslationOverride`] (strictly requires [`TrustLevel::UserDirect`]).
    #[must_use]
    pub fn set_agent_translation_override(
        override_mode: &AgentTranslationOverride,
        trust: TrustLevel,
    ) -> Self {
        let arguments = match override_mode {
            AgentTranslationOverride::DefaultEnglish => {
                serde_json::json!({ "mode": "default_english" })
            }
            AgentTranslationOverride::OriginalLanguage => {
                serde_json::json!({ "mode": "original_language" })
            }
            AgentTranslationOverride::UserRequestedLanguage(lang) => serde_json::json!({
                "mode": "user_requested_language",
                "language": lang.as_str(),
            }),
        };
        Self {
            tool_name: "set_agent_translation_override".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `get_agent_translation_override` call inspecting the active per-tab AI agent
    /// translation override and provenance.
    #[must_use]
    pub fn get_agent_translation_override(trust: TrustLevel) -> Self {
        Self {
            tool_name: "get_agent_translation_override".to_owned(),
            arguments: serde_json::json!({}),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `translate_page` call translating the active tab's semantic graph for AI
    /// agents (defaults to exact English `"en"` and honors per-tab `AuthorizedAgentTranslationOverride`).
    #[must_use]
    pub fn translate_page(
        source_language: Option<String>,
        target_language: Option<String>,
        trust: TrustLevel,
    ) -> Self {
        let mut arguments = serde_json::json!({});
        if let Some(obj) = arguments.as_object_mut() {
            if let Some(src) = source_language {
                obj.insert("source_language".to_owned(), serde_json::Value::String(src));
            }
            if let Some(target) = target_language {
                obj.insert(
                    "target_language".to_owned(),
                    serde_json::Value::String(target),
                );
            }
        }
        Self {
            tool_name: "translate_page".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `exact_copy_text` call preserving 100% exact whitespace/indentation,
    /// annotating non-rendering characters, and automatically exporting untruncated artifacts
    /// when content exceeds 10,000 characters.
    #[must_use]
    pub fn exact_copy_text(
        raw_text: impl Into<String>,
        scope: ExactCopyScope,
        trust: TrustLevel,
    ) -> Self {
        Self {
            tool_name: "exact_copy_text".to_owned(),
            arguments: serde_json::json!({
                "raw_text": raw_text.into(),
                "scope": scope,
            }),
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `edit_captured_media` call operating on a base64-encoded captured screenshot
    /// or video payload.
    #[must_use]
    pub fn edit_captured_media(arguments: serde_json::Value, trust: TrustLevel) -> Self {
        Self {
            tool_name: "edit_captured_media".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `export_captured_media` call exporting an already-captured (and optionally
    /// edited) screenshot or video payload into a target [`file_normalizer::MediaFormat`].
    #[must_use]
    pub fn export_captured_media(arguments: serde_json::Value, trust: TrustLevel) -> Self {
        Self {
            tool_name: "export_captured_media".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }

    /// Creates an MCP `inspect_file_metadata` call inspecting a base64-encoded or UTF-8 file
    /// payload via [`file_normalizer::FileMetadataInspector`].
    #[must_use]
    pub fn inspect_file_metadata(arguments: serde_json::Value, trust: TrustLevel) -> Self {
        Self {
            tool_name: "inspect_file_metadata".to_owned(),
            arguments,
            trust,
            tab_id: None,
            actor: None,
            correlation_id: None,
        }
    }
}
