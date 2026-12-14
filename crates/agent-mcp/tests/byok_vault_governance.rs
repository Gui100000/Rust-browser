//! Integration tests for BYOK vault governance wiring in `agent-mcp`.
//!
//! Verifies:
//! - Backward-compatible `VaultConfig` storage and `with_vault_config` / `vault_config` accessors,
//! - Safe metadata-only `"list_byok_providers"` MCP tool (both `handle_tool_call` and `call_tool_v2`)
//!   that never leaks secret key material,
//! - Fail-closed denial and redacted compliance auditing when `UntrustedWebContent` attempts BYOK
//!   credential access,
//! - Zero-Token Sleep, `HandoffWaitGate` suspension, `McpElicitationRequest`, non-blocking v2
//!   handoff outcomes, and audit logging when `ExternalToolOutput` attempts BYOK credential access,
//! - Non-secret authorization metadata on trusted `UserDirect` / `TrustedSystem` access.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, ClientCapabilities, HandoffGateEvent, McpServerInterface, McpToolCall,
    McpToolOutcome, SharedStateOrchestrator,
};
use browser_core::{
    ActorIdentity, ApiKeyVault, AuditEventKind, AuditOutcome, ByokProviderRef, ControlMode,
    HandoffReason, HandoffState, LlmProviderId, SecretApiKey, TabId, TrustLevel, VaultConfig,
    VaultKeyHandle, ZeroizingMemoryVault,
};
use serde_json::json;
use web_engine::MockWebEngine;

fn sample_vault_config() -> (VaultConfig, ZeroizingMemoryVault, &'static str) {
    const RAW_SECRET: &str = "sk-live-top-secret-byok-key-9876543210";

    let openai = LlmProviderId::new("openai").expect("valid openai provider id");
    let openai_handle =
        VaultKeyHandle::for_provider(&openai, "default").expect("valid openai handle");
    let openai_ref = ByokProviderRef::new(
        openai,
        Some("https://api.openai.com/v1".to_owned()),
        openai_handle.clone(),
    )
    .expect("valid openai provider ref");

    let anthropic = LlmProviderId::new("anthropic").expect("valid anthropic provider id");
    let anthropic_handle =
        VaultKeyHandle::for_provider(&anthropic, "work").expect("valid anthropic handle");
    let anthropic_ref = ByokProviderRef::new(anthropic, None, anthropic_handle)
        .expect("valid anthropic provider ref");

    let memory_vault = ZeroizingMemoryVault::new();
    memory_vault
        .store_key(
            &openai_handle,
            SecretApiKey::new(RAW_SECRET).expect("valid secret"),
        )
        .expect("storing secret succeeds");

    let config = VaultConfig {
        providers: vec![openai_ref, anthropic_ref],
    };
    (config, memory_vault, RAW_SECRET)
}

fn tool_call(
    tool_name: &str,
    arguments: serde_json::Value,
    trust: TrustLevel,
    actor: ActorIdentity,
) -> McpToolCall {
    McpToolCall {
        tool_name: tool_name.to_owned(),
        arguments,
        trust,
        tab_id: None,
        actor: Some(actor),
        correlation_id: Some(format!("corr-{tool_name}")),
    }
}

#[test]
fn list_byok_providers_exposes_only_non_secret_metadata_in_v1_and_v2() {
    let (vault_config, _vault, raw_secret) = sample_vault_config();
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_vault_config(vault_config.clone());

    assert_eq!(orch.vault_config(), &vault_config);

    // Works via McpServerInterface::handle_tool_call
    let resp = orch
        .handle_tool_call(tool_call(
            "list_byok_providers",
            json!({}),
            TrustLevel::UntrustedWebContent,
            ActorIdentity::AutonomousAgent {
                agent_id: "planner-1".to_owned(),
            },
        ))
        .expect("list_byok_providers metadata call should succeed");
    assert!(resp.success);

    let serialized = serde_json::to_string(&resp.payload).expect("payload serializes");
    assert!(
        !serialized.contains(raw_secret),
        "list_byok_providers must never leak raw secret bytes"
    );

    let providers = resp.payload["providers"]
        .as_array()
        .expect("providers array present");
    assert_eq!(providers.len(), 2);

    assert_eq!(providers[0]["provider"], "openai");
    assert_eq!(providers[0]["key_handle"], "byok:openai:default");
    assert_eq!(providers[0]["endpoint_url"], "https://api.openai.com/v1");
    assert_eq!(providers[0]["enabled"], true);
    assert_eq!(
        providers[0]
            .as_object()
            .expect("provider entry is object")
            .len(),
        4,
        "provider entry must only expose provider, key_handle, endpoint_url, and enabled"
    );

    assert_eq!(providers[1]["provider"], "anthropic");
    assert_eq!(providers[1]["key_handle"], "byok:anthropic:work");
    assert!(providers[1]["endpoint_url"].is_null());
    assert_eq!(providers[1]["enabled"], true);

    // Works identically via call_tool_v2
    let v2_outcome = orch
        .call_tool_v2(tool_call(
            "list_byok_providers",
            json!({}),
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        ))
        .expect("call_tool_v2 list_byok_providers succeeds");
    match v2_outcome {
        McpToolOutcome::Complete(v2_resp) => {
            assert!(v2_resp.success);
            assert_eq!(v2_resp.payload, resp.payload);
        }
        other => panic!("expected Complete outcome, got {other:?}"),
    }
}

#[test]
fn untrusted_web_content_credential_access_is_denied_fail_closed_and_audited() {
    let (vault_config, _vault, raw_secret) = sample_vault_config();
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_vault_config(vault_config);

    let provider = LlmProviderId::new("openai").expect("valid provider id");
    let untrusted_actor = ActorIdentity::AnonymousUntrusted;

    // 1. Direct helper `evaluate_vault_access`
    let err = orch
        .evaluate_vault_access(
            TrustLevel::UntrustedWebContent,
            &provider,
            untrusted_actor.clone(),
        )
        .expect_err("UntrustedWebContent must be denied fail-closed");
    assert!(
        matches!(err, AgentError::TaintDenied(_)),
        "expected AgentError::TaintDenied, got {err:?}"
    );
    assert!(
        orch.handoff().can_emit_agent_updates(),
        "hard TaintDenied should not enter WaitingForHuman"
    );

    // 2. MCP tool `request_byok_credential` via handle_tool_call
    let err_v1 = orch
        .handle_tool_call(tool_call(
            "request_byok_credential",
            json!({ "provider": "openai", "api_key": raw_secret }),
            TrustLevel::UntrustedWebContent,
            untrusted_actor.clone(),
        ))
        .expect_err("request_byok_credential must deny UntrustedWebContent fail-closed");
    assert!(matches!(err_v1, AgentError::TaintDenied(_)));

    // 3. MCP tool `use_byok_key` via call_tool_v2
    let err_v2 = orch
        .call_tool_v2(tool_call(
            "use_byok_key",
            json!({ "provider": "openai" }),
            TrustLevel::UntrustedWebContent,
            untrusted_actor,
        ))
        .expect_err("use_byok_key via call_tool_v2 must deny UntrustedWebContent fail-closed");
    assert!(matches!(err_v2, AgentError::TaintDenied(_)));

    // Non-pausable AuditSink recorded redacted denial entries and never leaked secrets
    let records = orch.audit_records();
    assert!(
        records.iter().any(|r| {
            r.event == AuditEventKind::TaintDecision
                && r.trust == TrustLevel::UntrustedWebContent
                && matches!(r.outcome, AuditOutcome::Denied { .. })
        }),
        "expected TaintDecision Denied audit record"
    );
    assert!(
        records.iter().any(|r| {
            r.event == AuditEventKind::SensitiveAction
                && r.trust == TrustLevel::UntrustedWebContent
                && matches!(r.outcome, AuditOutcome::Denied { .. })
                && r.summary.contains("openai")
        }),
        "expected SensitiveAction Denied audit record for provider"
    );
    assert!(
        records.iter().any(|r| {
            r.event == AuditEventKind::McpToolCall
                && r.trust == TrustLevel::UntrustedWebContent
                && matches!(r.outcome, AuditOutcome::Denied { .. })
        }),
        "expected McpToolCall Denied audit record"
    );
    for record in &records {
        let json_line = record.to_json_line();
        assert!(
            !json_line.contains(raw_secret),
            "audit record must never contain raw secret material: {json_line}"
        );
    }
}

#[test]
fn external_tool_output_credential_access_triggers_waiting_for_human_gate_and_audit() {
    let (vault_config, _vault, _raw_secret) = sample_vault_config();
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_vault_config(vault_config);

    let gate = orch
        .tab_handoff_gate(TabId(1))
        .expect("default tab has handoff gate");
    assert!(!gate.is_suspended());

    let provider = LlmProviderId::new("openai").expect("valid provider id");
    let agent_actor = ActorIdentity::AutonomousAgent {
        agent_id: "tool-runner-1".to_owned(),
    };

    // 1. Direct helper `evaluate_vault_access` pauses ExternalToolOutput in WaitingForHuman
    let err = orch
        .evaluate_vault_access(
            TrustLevel::ExternalToolOutput,
            &provider,
            agent_actor.clone(),
        )
        .expect_err("ExternalToolOutput must require human approval");
    assert!(
        matches!(err, AgentError::HumanApprovalRequired(_)),
        "expected AgentError::HumanApprovalRequired, got {err:?}"
    );
    assert!(matches!(
        orch.handoff().state(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::TwoFactorAuth,
            ..
        }
    ));
    assert!(
        !orch.handoff().can_emit_agent_updates(),
        "Zero-Token Sleep must be active while waiting for human"
    );
    assert!(
        gate.is_suspended(),
        "HandoffWaitGate must be suspended on ExternalToolOutput credential access"
    );

    let elicitation = orch
        .pending_elicitation()
        .expect("pending McpElicitationRequest must be recorded");
    assert_eq!(elicitation.tab_id, TabId(1));
    assert_eq!(elicitation.reason, HandoffReason::TwoFactorAuth);
    assert_eq!(elicitation.actor.as_ref(), Some(&agent_actor));

    // Confirm HandoffWaitGate future stays Pending until human resumes
    let mut wait_fut = gate.wait_until_resumed();
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(Pin::new(&mut wait_fut).poll(&mut cx), Poll::Pending);

    // Human resumes -> gate wakes with Resumed and Zero-Token Sleep ends
    let resumed_mode = orch
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("human resume succeeds");
    assert_eq!(resumed_mode, ControlMode::AutonomousAgent);
    assert!(!gate.is_suspended());
    assert_eq!(
        Pin::new(&mut wait_fut).poll(&mut cx),
        Poll::Ready(HandoffGateEvent::Resumed)
    );

    // 2. MCP v2 `request_byok_credential` with ExternalToolOutput returns non-blocking InputRequired
    orch.set_client_capabilities(ClientCapabilities::mcp_2026_07_28());
    let outcome = orch
        .call_tool_v2(tool_call(
            "request_byok_credential",
            json!({ "provider": "openai" }),
            TrustLevel::ExternalToolOutput,
            agent_actor,
        ))
        .expect("call_tool_v2 should return non-blocking InputRequired outcome");
    match outcome {
        McpToolOutcome::InputRequired {
            ticket,
            input_requests,
        } => {
            assert_eq!(ticket.tab_id, TabId(1));
            assert_eq!(ticket.reason, HandoffReason::TwoFactorAuth);
            assert!(!input_requests.is_empty());
        }
        other => panic!("expected InputRequired outcome, got {other:?}"),
    }
    assert!(gate.is_suspended());
    assert!(orch.pending_elicitation().is_some());

    // Audit sink contains TaintDecision, HandoffTriggered, and SensitiveAction entries
    let records = orch.audit_records();
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::TaintDecision
            && r.trust == TrustLevel::ExternalToolOutput
            && r.outcome == AuditOutcome::HumanApprovalRequired
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::HandoffTriggered
            && r.outcome == AuditOutcome::HumanApprovalRequired
    }));
    assert!(records.iter().any(|r| {
        r.event == AuditEventKind::SensitiveAction
            && r.trust == TrustLevel::ExternalToolOutput
            && r.outcome == AuditOutcome::HumanApprovalRequired
            && r.summary.contains("openai")
    }));
}

#[test]
fn trusted_user_direct_byok_credential_access_returns_non_secret_metadata_only() {
    let (vault_config, _vault, raw_secret) = sample_vault_config();
    let mut orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_vault_config(vault_config);

    let provider = LlmProviderId::new("openai").expect("valid provider id");
    let resolved = orch
        .evaluate_vault_access(TrustLevel::UserDirect, &provider, ActorIdentity::Human)
        .expect("UserDirect credential access succeeds");
    assert_eq!(resolved.provider.as_str(), "openai");
    assert_eq!(resolved.key_handle.as_str(), "byok:openai:default");
    assert_eq!(
        resolved.endpoint_url.as_deref(),
        Some("https://api.openai.com/v1")
    );

    // Both `request_byok_credential` and `use_byok_key` succeed for UserDirect/TrustedSystem
    for (tool_name, trust) in [
        ("request_byok_credential", TrustLevel::UserDirect),
        ("use_byok_key", TrustLevel::TrustedSystem),
    ] {
        let resp = orch
            .handle_tool_call(tool_call(
                tool_name,
                json!({ "provider": "openai", "api_key": raw_secret }),
                trust,
                ActorIdentity::Human,
            ))
            .expect("trusted BYOK credential access succeeds");
        assert!(resp.success);
        assert_eq!(resp.payload["authorized"], true);
        assert_eq!(resp.payload["provider"], "openai");
        assert_eq!(resp.payload["key_handle"], "byok:openai:default");
        assert_eq!(resp.payload["endpoint_url"], "https://api.openai.com/v1");
        assert_eq!(resp.payload["enabled"], true);
        assert_eq!(resp.payload["secret_exposed"], false);

        let serialized = serde_json::to_string(&resp.payload).expect("payload serializes");
        assert!(
            !serialized.contains(raw_secret),
            "MCP tool response must never contain raw secret bytes"
        );
    }

    // Missing or unknown provider returns a clean Protocol error
    let unknown_err = orch
        .handle_tool_call(tool_call(
            "use_byok_key",
            json!({ "provider": "nonexistent-provider" }),
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        ))
        .expect_err("unknown provider must fail");
    assert!(matches!(unknown_err, AgentError::Protocol(_)));

    let missing_arg_err = orch
        .handle_tool_call(tool_call(
            "request_byok_credential",
            json!({}),
            TrustLevel::UserDirect,
            ActorIdentity::Human,
        ))
        .expect_err("missing provider arg must fail");
    assert!(matches!(missing_arg_err, AgentError::Protocol(_)));
}
