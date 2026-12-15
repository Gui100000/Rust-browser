//! Black-box adversarial security, Unicode fuzzing, concurrency, and sync/async parity
//! integration test suite for PR #168 (`TabContextRegistry` / `TabContextMode` + bidirectional
//! 1,000-character authorization messages) and PR #162 (Multi-Agent Text Chat Controls).

#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, AsyncSharedStateOrchestrator, BridgeChannelId, BridgeError, BridgeMessage,
    BridgeMessageRequest, ClientCapabilities, HumanInterventionAction,
    MAX_BRIDGE_CHAT_MESSAGE_CHARS, MCP_ERR_TAINT_DENIED, MIN_AGENT_MESSAGE_INTERVAL_MS,
    McpJsonRpcDispatcher, McpServerInterface, McpToolCall, McpToolOutcome, MultiAgentBridge,
    ParticipantDescriptor, ParticipantRole, SharedStateOrchestrator,
};
use browser_core::{
    ActionLogFilter, ActionRiskLevel, ActionSensitivity, ActorIdentity, AuditEventKind,
    AuditOutcome, AuditRecord, AuditSink, AuthorizationRequest, BrowserActionLogStore, ControlMode,
    CoreError, HumanAuthorizationDecision, HumanAuthorizationResponse, MAX_AUTH_MESSAGE_CHARS,
    PreAuthorizationDecision, PreAuthorizationScope, SelectiveCopyItem, StoragePartitionId,
    TabContextMode, TabId, TerminalApprovalToken, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, sanitize_auth_message,
};
use serde_json::{Value, json};
use web_engine::{AsyncMockWebEngineFactory, MockWebEngine};

fn block_on_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("expected synchronous mock future to resolve immediately"),
    }
}

#[derive(Clone, Default)]
struct SharedSpySink(Arc<Mutex<Vec<AuditRecord>>>);

impl AuditSink for SharedSpySink {
    fn record(&self, record: AuditRecord) {
        self.0.lock().expect("audit lock").push(record);
    }

    fn snapshot(&self) -> Vec<AuditRecord> {
        self.0.lock().expect("audit lock").clone()
    }
}

struct MockTerminal;

impl TerminalBackend for MockTerminal {
    fn execute_command(
        &self,
        _tab_id: TabId,
        req: &TerminalCommandRequest,
        _approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        Ok(TerminalCommandResult {
            exit_code: 0,
            stdout: format!("ok: {}", req.program),
            stderr: String::new(),
            truncated: false,
        })
    }
}

fn rogue(id: &str) -> ActorIdentity {
    ActorIdentity::AutonomousAgent {
        agent_id: id.to_owned(),
    }
}

fn sample_scope(origin: &str) -> PreAuthorizationScope {
    PreAuthorizationScope::new(origin, "form.submit", Some("planner-1".to_owned())).unwrap()
}

fn auth_req(origin: &str) -> AuthorizationRequest {
    AuthorizationRequest::new(
        origin,
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    )
}

fn agent_desc(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::AiAgent,
        format!("AI Agent {id}"),
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned(), "read_dom".to_owned()],
    )
}

fn human_desc(id: &str) -> ParticipantDescriptor {
    ParticipantDescriptor::new(
        id,
        ParticipantRole::Human,
        "Human Operator",
        TrustLevel::UserDirect,
        vec!["all".to_owned()],
    )
}

fn send_ext(
    bridge: &MultiAgentBridge,
    ch: &BridgeChannelId,
    sender: &str,
    summary: impl Into<String>,
    body: impl Into<String>,
    ts: u64,
) -> Result<BridgeMessage, BridgeError> {
    let req = BridgeMessageRequest::new(
        ch.clone(),
        sender,
        None,
        summary,
        body,
        TrustLevel::ExternalToolOutput,
    );
    bridge.send_message_at(req, ts)
}

fn assert_banned<T: std::fmt::Debug>(res: Result<T, BridgeError>) {
    assert!(matches!(
        res,
        Err(BridgeError::ParticipantPermanentlyBanned { .. })
    ));
}

fn reg_async_tab(
    orch: &AsyncSharedStateOrchestrator<AsyncMockWebEngineFactory>,
    id: TabId,
    p: &str,
) {
    orch.register_tab(id, StoragePartitionId(p.to_owned()))
        .unwrap();
}

fn rpc_call(id: usize, name: &str, args: &Value, trust: &str, tab: TabId) -> String {
    serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": name, "arguments": args, "trust_level": trust, "tab_id": tab.0 }
    }))
    .unwrap()
}

fn log_summaries(store: &BrowserActionLogStore) -> Vec<String> {
    store
        .query(&ActionLogFilter::default())
        .into_iter()
        .map(|e| e.summary)
        .collect()
}

fn assert_no_secrets(audits: &[AuditRecord], logs: &[String], secrets: &[&str]) {
    for secret in secrets {
        for r in audits {
            assert!(!r.summary.contains(secret), "secret leaked to AuditSink");
        }
        for s in logs {
            assert!(!s.contains(secret), "secret leaked to ActionLogStore");
        }
    }
}

fn is_forbidden_auth_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{00AD}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2060}'
                | '\u{FEFF}'
        )
}

struct XorShift64(u64);

impl XorShift64 {
    const fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[allow(clippy::cast_possible_truncation)]
    const fn next_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

// === 1. PR #168: Dual-Context Default Isolation, Untrusted Escalation & Redaction ===

#[test]
fn dual_context_default_isolation_and_untrusted_escalation_fail_closed_sync_and_async() {
    let (sec_ok, sec_deny, sec_key) = (
        "sk-live-secret-99887766",
        "eyJ-denied-jwt-112233",
        "topsecret-445566",
    );
    let untrusted = [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
        TrustLevel::TrustedSystem,
    ];
    let (human, ud) = (ActorIdentity::Human, TrustLevel::UserDirect);
    let (dual, uni) = (TabContextMode::DualIsolated, TabContextMode::UnifiedShared);

    // Sync SharedStateOrchestrator
    let s_audit = SharedSpySink::default();
    let mut s_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(s_audit.clone());
    let (ta, tb) = (s_orch.active_tab_id(), TabId(202));
    s_orch.register_tab(tb);

    assert_eq!(s_orch.tab_context_mode(ta).unwrap(), dual);
    assert_eq!(s_orch.tab_context_mode(tb).unwrap(), dual);

    for t in untrusted {
        let note = format!("Escalate Bearer {sec_deny} api_key={sec_key}");
        let err = s_orch
            .opt_in_unified_shared_context(ta, rogue("rogue"), t, note)
            .unwrap_err();
        assert!(matches!(err, AgentError::TaintDenied(_)));
        assert_eq!(s_orch.tab_context_mode(ta).unwrap(), dual);
    }

    for blank in ["", "   ", "\t\n"] {
        let err = s_orch
            .opt_in_unified_shared_context(ta, human.clone(), ud, blank)
            .unwrap_err();
        assert!(matches!(err, AgentError::Core(_)));
        assert_eq!(s_orch.tab_context_mode(ta).unwrap(), dual);
    }

    let ack_note = format!("Accept shared risk for token={sec_ok} on tab_a");
    let ack = s_orch
        .opt_in_unified_shared_context(ta, human.clone(), ud, ack_note)
        .unwrap();
    assert_eq!(ack.acknowledged_by, ud);
    assert!(!ack.acknowledgment_note.contains(sec_ok));
    assert_eq!(s_orch.tab_context_mode(ta).unwrap(), uni);
    assert_eq!(s_orch.tab_context_mode(tb).unwrap(), dual);

    for t in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        let err = s_orch
            .restore_dual_isolated_context(ta, rogue("rogue"), t)
            .unwrap_err();
        assert!(matches!(err, AgentError::TaintDenied(_)));
    }
    assert_eq!(s_orch.tab_context_mode(ta).unwrap(), uni);
    let s_logs = log_summaries(s_orch.action_log_store());
    assert_no_secrets(&s_audit.snapshot(), &s_logs, &[sec_ok, sec_deny, sec_key]);

    // Async AsyncSharedStateOrchestrator parity
    let a_audit = SharedSpySink::default();
    let a_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(a_audit.clone());
    let (ata, atb) = (TabId(11), TabId(22));
    reg_async_tab(&a_orch, ata, "async-a");
    reg_async_tab(&a_orch, atb, "async-b");

    assert_eq!(a_orch.tab_context_mode(ata).unwrap(), dual);
    assert_eq!(a_orch.tab_context_mode(atb).unwrap(), dual);

    for t in untrusted {
        let note = format!("Async attack Bearer {sec_deny}");
        let err = a_orch
            .opt_in_unified_shared_context(ata, rogue("async-rogue"), t, note)
            .unwrap_err();
        assert!(matches!(err, AgentError::TaintDenied(_)));
    }

    let a_note = format!("Async human opt-in api_key={sec_ok}");
    let a_ack = a_orch
        .opt_in_unified_shared_context(ata, human, ud, a_note)
        .unwrap();
    assert!(!a_ack.acknowledgment_note.contains(sec_ok));
    assert_eq!(a_orch.tab_context_mode(ata).unwrap(), uni);
    assert_eq!(a_orch.tab_context_mode(atb).unwrap(), dual);
    let a_logs = log_summaries(a_orch.action_log_store());
    assert_no_secrets(&a_audit.snapshot(), &a_logs, &[sec_ok, sec_deny]);
}

// === 2. PR #168: Selective Human -> Agent Copy & Unconditional Terminal HITL Gate ===

#[test]
fn selective_copy_isolation_boundaries_and_unconditional_terminal_hitl_sync_and_async() {
    let secret = "copied-secret-token-777888";
    let storage = SelectiveCopyItem::StorageEntry {
        origin: "https://vault.example".into(),
        key: "session_hint".into(),
        value: format!("api_key={secret}"),
    };
    let cookie = SelectiveCopyItem::CookiePartitionEntry {
        domain: "vault.example".into(),
        name: "csrf_token".into(),
        partition_id: "human-part-1".into(),
    };
    let oauth = SelectiveCopyItem::OAuthHandleRef {
        provider_id: "github".into(),
        handle_id: "gh-handle-42".into(),
        scopes: vec!["read:user".into()],
    };
    let (human, ud) = (ActorIdentity::Human, TrustLevel::UserDirect);

    // Sync orchestrator
    let s_audit = SharedSpySink::default();
    let mut s_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(s_audit.clone())
            .with_terminal_backend(MockTerminal);
    let (ta, tb) = (s_orch.active_tab_id(), TabId(303));
    s_orch.register_tab(tb);

    for t in [
        TrustLevel::UntrustedWebContent,
        TrustLevel::ExternalToolOutput,
    ] {
        let err = s_orch
            .selective_copy_human_to_agent(ta, rogue("scraper"), t, storage.clone())
            .unwrap_err();
        assert!(matches!(err, AgentError::TaintDenied(_)));
    }

    for item in [cookie, oauth, storage.clone()] {
        let rec = s_orch
            .selective_copy_human_to_agent(ta, human.clone(), ud, item)
            .unwrap();
        assert!(!rec.redacted_summary.contains(secret));
    }

    let ia = s_orch.inspect_tab_context(ta).unwrap();
    let ib = s_orch.inspect_tab_context(tb).unwrap();
    assert_eq!(ia.mode, TabContextMode::DualIsolated);
    assert!(!ia.secret_exposed);
    assert_eq!(
        (
            ia.copied_cookies_count,
            ia.copied_oauth_handles_count,
            ia.copied_storage_entries_count
        ),
        (1, 1, 1)
    );
    assert_eq!(
        (
            ib.copied_cookies_count,
            ib.copied_oauth_handles_count,
            ib.copied_storage_entries_count
        ),
        (0, 0, 0)
    );

    s_orch
        .opt_in_unified_shared_context(ta, human.clone(), ud, "Opt in tab_a")
        .unwrap();
    assert!(s_orch.is_terminal_sandbox_required(ta));
    assert!(s_orch.is_hitl_terminal_promotion_required(ta));

    let call = McpToolCall::run_terminal_command("echo", vec!["hi".into()], ud)
        .with_tab_id(ta)
        .with_agent_message("Verify build output");
    assert!(matches!(
        s_orch.handle_tool_call(call),
        Err(AgentError::HumanApprovalRequired(_))
    ));
    assert_no_secrets(
        &s_audit.snapshot(),
        &log_summaries(s_orch.action_log_store()),
        &[secret],
    );

    // Async orchestrator parity
    let a_audit = SharedSpySink::default();
    let a_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(a_audit.clone())
        .with_terminal_backend(MockTerminal);
    let (ata, atb) = (TabId(1), TabId(2));
    reg_async_tab(&a_orch, ata, "p-a");
    reg_async_tab(&a_orch, atb, "p-b");

    let rec = a_orch
        .selective_copy_human_to_agent(ata, human.clone(), ud, storage)
        .unwrap();
    assert!(!rec.redacted_summary.contains(secret));
    let aia = a_orch.inspect_tab_context(ata).unwrap();
    let aib = a_orch.inspect_tab_context(atb).unwrap();
    assert_eq!(aia.copied_storage_entries_count, 1);
    assert_eq!(aib.copied_storage_entries_count, 0);

    a_orch
        .opt_in_unified_shared_context(ata, human, ud, "Async opt in")
        .unwrap();
    assert!(a_orch.is_terminal_sandbox_required(ata));
    assert!(a_orch.is_hitl_terminal_promotion_required(ata));

    let acall = McpToolCall::run_terminal_command("echo", vec!["hi".into()], ud)
        .with_tab_id(ata)
        .with_agent_message("Verify async build output");
    let a_term = block_on_ready(a_orch.call_tool_v2(acall)).unwrap();
    assert!(matches!(
        a_term,
        McpToolOutcome::WaitingForHumanFallback { .. } | McpToolOutcome::InputRequired { .. }
    ));
    assert_no_secrets(
        &a_audit.snapshot(),
        &log_summaries(a_orch.action_log_store()),
        &[secret],
    );
}

// === 3. PR #168: Bidirectional 1,000-Char UTF-8 Boundaries Across All 5 Decisions ===

#[test]
fn bidirectional_auth_messages_1000_char_utf8_boundaries_all_five_decisions_sync_and_async() {
    let decisions = [
        HumanAuthorizationDecision::AllowOnce,
        HumanAuthorizationDecision::AllowTimes { remaining: 2 },
        HumanAuthorizationDecision::AllowForSession {
            session_id: "sess-utf8".into(),
        },
        HumanAuthorizationDecision::AllowPermanently,
        HumanAuthorizationDecision::Deny,
    ];
    let caps = ClientCapabilities {
        supports_input_required: true,
        supports_subscriptions_listen: true,
    };

    for ch in ['a', '漢', '🦀'] {
        let m999: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS - 1).collect();
        let m1000: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS).collect();
        let m1001: String = std::iter::repeat_n(ch, MAX_AUTH_MESSAGE_CHARS + 1).collect();
        let url = "https://utf8.example";

        assert_eq!(
            auth_req(url)
                .with_agent_message(&m999)
                .unwrap()
                .agent_message(),
            Some(m999.as_str())
        );
        assert_eq!(
            auth_req(url)
                .with_agent_message(&m1000)
                .unwrap()
                .agent_message(),
            Some(m1000.as_str())
        );
        assert!(auth_req(url).with_agent_message(&m1001).is_err());

        for dec in &decisions {
            assert_eq!(
                HumanAuthorizationResponse::with_message(dec.clone(), &m999)
                    .unwrap()
                    .human_message(),
                Some(m999.as_str())
            );
            let r1000 = HumanAuthorizationResponse::with_message(dec.clone(), &m1000).unwrap();
            assert_eq!(r1000.human_message(), Some(m1000.as_str()));
            assert!(HumanAuthorizationResponse::with_message(dec.clone(), &m1001).is_err());

            // Sync orchestrator handoff round-trip
            let mut s_orch =
                SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
            s_orch.set_client_capabilities(caps);
            let stab = s_orch.active_tab_id();

            let over_call =
                McpToolCall::navigate("https://utf8.example/o", TrustLevel::UntrustedWebContent)
                    .with_tab_id(stab)
                    .with_agent_message(m1001.clone());
            assert!(matches!(
                s_orch.handle_tool_call(over_call),
                Err(AgentError::Core(_))
            ));
            assert!(s_orch.pending_elicitation().is_none());

            let ok_call =
                McpToolCall::navigate("https://utf8.example/ok", TrustLevel::UntrustedWebContent)
                    .with_tab_id(stab)
                    .with_agent_message(m1000.clone());
            assert!(matches!(
                s_orch.call_tool_v2(ok_call).unwrap(),
                McpToolOutcome::InputRequired { .. }
            ));
            let rcpt = s_orch
                .resolve_handoff_with_response(r1000.clone(), Some(ControlMode::AutonomousAgent))
                .unwrap();
            assert_eq!(rcpt.decision, *dec);
            assert_eq!(rcpt.agent_message.as_deref(), Some(m1000.as_str()));
            assert_eq!(rcpt.human_message.as_deref(), Some(m1000.as_str()));

            // Async orchestrator parity
            let a_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
            a_orch
                .register_tab(TabId(1), StoragePartitionId("utf8-tab".into()))
                .unwrap();
            let grant = a_orch
                .apply_human_authorization_response(
                    TrustLevel::UserDirect,
                    sample_scope(url),
                    ActionRiskLevel::High,
                    "UTF-8 boundary verification",
                    &r1000,
                )
                .unwrap();
            if matches!(dec, HumanAuthorizationDecision::Deny) {
                assert!(grant.is_none());
            } else {
                assert_eq!(
                    grant.unwrap().human_message.as_deref(),
                    Some(m1000.as_str())
                );
                let req = auth_req(url)
                    .with_actor("planner-1")
                    .with_session_id("sess-utf8")
                    .with_agent_message(&m1000)
                    .unwrap();
                let eval = a_orch.evaluate_authorization_request(&req).unwrap();
                assert!(matches!(eval, PreAuthorizationDecision::Allowed { .. }));
            }
        }
    }
}

// === 4. PR #168: Bidi/ZW/Control Stripping, Secret Redaction & Unicode Fuzzing ===

#[test]
fn auth_messages_bidi_zw_control_stripping_secret_redaction_and_unicode_fuzzing() {
    let inv = "\u{061C}\u{200E}\u{200F}\u{202A}\u{202B}\u{202C}\u{202D}\u{202E}\
        \u{2066}\u{2067}\u{2068}\u{2069}\u{00AD}\u{200B}\u{200C}\u{200D}\u{2060}\u{FEFF}\
        \u{0000}\u{0007}\u{001B}\u{001F}\u{007F}\u{0085}\u{009F}";
    let exact = format!("{inv}{}{inv}", "Z".repeat(MAX_AUTH_MESSAGE_CHARS));
    let cleaned = sanitize_auth_message(&exact).unwrap();
    assert_eq!(cleaned.chars().count(), MAX_AUTH_MESSAGE_CHARS);
    assert!(cleaned.chars().all(|c| !is_forbidden_auth_char(c)));
    assert!(
        sanitize_auth_message(&format!("{inv}{}", "Z".repeat(MAX_AUTH_MESSAGE_CHARS + 1))).is_err()
    );

    // Deterministic Unicode fuzzing (250 adversarial strings).
    let alphabet: &[char] = &[
        'a', 'Z', '0', ' ', '-', '_', '漢', '語', '🦀', '🔒', 'é', '\u{061C}', '\u{200E}',
        '\u{200F}', '\u{202A}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{00AD}',
        '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{0000}', '\u{0008}',
        '\u{001B}', '\u{007F}', '\u{0090}', '\u{009F}',
    ];
    let mut rng = XorShift64(0xDEC0_DE16_8162_A11Eu64);
    for case in 0..250 {
        let len = if case % 10 == 0 {
            MAX_AUTH_MESSAGE_CHARS + (case % 50)
        } else {
            rng.next_usize(1_250)
        };
        let (mut raw, mut kept) = (String::with_capacity(len * 2), 0usize);
        for _ in 0..len {
            let ch = alphabet[rng.next_usize(alphabet.len())];
            if !is_forbidden_auth_char(ch) {
                kept += 1;
            }
            raw.push(ch);
        }
        let res = sanitize_auth_message(&raw);
        if kept <= MAX_AUTH_MESSAGE_CHARS {
            let ok = res.unwrap();
            assert_eq!(ok.chars().count(), kept);
            assert!(ok.chars().all(|c| !is_forbidden_auth_char(c)));
            assert_eq!(
                auth_req("https://fuzz.example")
                    .with_agent_message(&raw)
                    .unwrap()
                    .agent_message(),
                Some(ok.as_str())
            );
            let resp =
                HumanAuthorizationResponse::with_message(HumanAuthorizationDecision::Deny, &raw)
                    .unwrap();
            assert_eq!(resp.human_message(), Some(ok.as_str()));
        } else {
            assert!(res.is_err());
        }
    }

    // Secret redaction in non-pausable AuditSink & BrowserActionLogStore (sync & async).
    let (a_sec, h_sec) = ("sk-agent-secret-665544", "eyJ-human-jwt-332211");
    let dirty_a = format!("Need\u{202E} auth\u{200B}\u{0007} api_key={a_sec}");
    let dirty_h = format!("Denied\u{202E}\u{FEFF} Bearer {h_sec}");
    let h_resp =
        HumanAuthorizationResponse::with_message(HumanAuthorizationDecision::Deny, &dirty_h)
            .unwrap();

    let s_audit = SharedSpySink::default();
    let mut s_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent)
            .with_audit_sink(s_audit.clone());
    let stab = s_orch.active_tab_id();
    let _ = s_orch.handle_tool_call(
        McpToolCall::navigate("https://redact.example/a", TrustLevel::UntrustedWebContent)
            .with_tab_id(stab)
            .with_agent_message(dirty_a.clone()),
    );
    let rcpt = s_orch
        .resolve_handoff_with_response(h_resp.clone(), Some(ControlMode::AutonomousAgent))
        .unwrap();
    assert!(
        rcpt.agent_message
            .as_deref()
            .unwrap()
            .chars()
            .all(|c| !is_forbidden_auth_char(c))
    );
    assert!(
        rcpt.human_message
            .as_deref()
            .unwrap()
            .chars()
            .all(|c| !is_forbidden_auth_char(c))
    );
    assert_no_secrets(
        &s_audit.snapshot(),
        &log_summaries(s_orch.action_log_store()),
        &[a_sec, h_sec],
    );

    let a_audit = SharedSpySink::default();
    let a_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new())
        .with_audit_sink(a_audit.clone());
    let atab = TabId(1);
    a_orch
        .register_tab(atab, StoragePartitionId("redact-tab".into()))
        .unwrap();
    let _ = block_on_ready(
        a_orch.call_tool_v2(
            McpToolCall::navigate("https://redact.example/a", TrustLevel::UntrustedWebContent)
                .with_tab_id(atab)
                .with_agent_message(dirty_a),
        ),
    )
    .unwrap();
    a_orch
        .resolve_handoff_with_response(atab, h_resp, Some(ControlMode::AutonomousAgent))
        .unwrap();
    assert_no_secrets(
        &a_audit.snapshot(),
        &log_summaries(a_orch.action_log_store()),
        &[a_sec, h_sec],
    );
}

// === 5. PR #168: MCP JSON-RPC 2.0 Wire-Level Fail-Closed Enforcement ===

#[test]
fn mcp_jsonrpc_wire_dispatcher_fails_closed_for_untrusted_context_and_pre_auth_mutations() {
    let dispatcher = McpJsonRpcDispatcher::new();
    let mut s_orch =
        SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
    let stab = s_orch.active_tab_id();
    let a_orch = AsyncSharedStateOrchestrator::new(AsyncMockWebEngineFactory::new());
    let atab = TabId(1);
    a_orch
        .register_tab(atab, StoragePartitionId("rpc-tab".into()))
        .unwrap();

    let untrusted = [
        "untrusted_web_content",
        "external_tool_output",
        "trusted_system",
    ];
    let privileged = [
        (
            "tab_context_set_mode",
            json!({ "mode": "unified_shared", "risk_acknowledgment": "Escalate" }),
        ),
        (
            "tab_context_selective_copy",
            json!({ "item": { "kind": "cookie_partition_entry", "domain": "bank.example", "name": "sid", "partition_id": "h1" } }),
        ),
        (
            "pre_auth_respond",
            json!({
                "origin": "https://bank.example", "action_kind": "payment.submit",
                "max_risk_level": "critical", "human_rationale": "Forged",
                "response": { "decision": { "kind": "allow_permanently" }, "human_message": "forged" }
            }),
        ),
        (
            "pre_auth_grant",
            json!({
                "origin": "https://bank.example", "action_kind": "payment.submit",
                "duration": { "kind": "allow_permanently" }, "max_risk_level": "critical",
                "human_rationale": "Forged"
            }),
        ),
    ];

    for (i, trust) in untrusted.iter().enumerate() {
        for (j, (tool, args)) in privileged.iter().enumerate() {
            let id = i * 10 + j + 1;
            let s_raw = rpc_call(id, tool, args, trust, stab);
            let s_err = dispatcher
                .handle_raw_json_sync(&mut s_orch, &s_raw)
                .unwrap()
                .error
                .unwrap();
            assert_eq!(s_err.code, MCP_ERR_TAINT_DENIED);

            let a_raw = rpc_call(id, tool, args, trust, atab);
            let a_err = block_on_ready(dispatcher.handle_raw_json_async(&a_orch, &a_raw))
                .unwrap()
                .error
                .unwrap();
            assert_eq!(a_err.code, MCP_ERR_TAINT_DENIED);
        }
    }

    let over_args = json!({
        "origin": "https://bank.example", "action_kind": "form.submit",
        "max_risk_level": "low", "human_rationale": "Over-limit test",
        "response": { "decision": { "kind": "allow_once" }, "human_message": "x".repeat(MAX_AUTH_MESSAGE_CHARS + 1) }
    });
    let over_raw = rpc_call(999, "pre_auth_respond", &over_args, "user_direct", stab);
    assert!(
        dispatcher
            .handle_raw_json_sync(&mut s_orch, &over_raw)
            .unwrap()
            .error
            .is_some()
    );
    assert!(
        s_orch
            .pre_authorization_store()
            .list_grants()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        s_orch.tab_context_mode(stab).unwrap(),
        TabContextMode::DualIsolated
    );
    assert_eq!(
        a_orch.tab_context_mode(atab).unwrap(),
        TabContextMode::DualIsolated
    );
}

// === 6. PR #162: Multi-Agent Text Chat Controls — Non-Text / Binary / Control Flood ===

#[test]
fn multi_agent_chat_rejects_non_text_binary_and_control_floods() {
    let bridge = MultiAgentBridge::default();
    bridge.register_participant(agent_desc("agent-a")).unwrap();
    let ch = BridgeChannelId::new("text-only-room");

    let forbidden = [
        "hello\0world",
        "bad \u{FFFD} bytes",
        "\u{0001}\u{0002}\u{0007}\u{0008}\u{001B}\u{001F}",
        "prefix\u{007F}\u{0080}\u{0085}\u{009F}suffix",
        "%PDF-1.7\n1 0 obj",
        "  GIF87a binary",
        "\tGIF89a binary",
        "see data:image/png,abc",
        "clip data:audio/mpeg,abc",
        "clip data:video/mp4,abc",
        "bin data:application/octet-stream,abc",
        "font data:font/woff2,abc",
        "mesh data:model/gltf+json,abc",
        "img DaTa:ImAgE/webp,xyz",
        "sneaky data:text/plain;base64,SGVsbG8=",
    ];

    let mut ts = 10_000u64;
    for bad in forbidden {
        assert!(matches!(
            send_ext(&bridge, &ch, "agent-a", "ok", bad, ts),
            Err(BridgeError::NonTextPayload(_))
        ));
        assert!(matches!(
            send_ext(&bridge, &ch, "agent-a", bad, "ok", ts),
            Err(BridgeError::NonTextPayload(_))
        ));
        ts += MIN_AGENT_MESSAGE_INTERVAL_MS;
    }

    let ok = send_ext(
        &bridge,
        &ch,
        "agent-a",
        "Sum\tline",
        "Hello 🦀 世界!\r\nLine\t2",
        ts,
    )
    .unwrap();
    assert_eq!(ok.sender_id, "agent-a");
}

// === 7. PR #162: Exact 10,000-Char Multi-Byte UTF-8 Boundary Enforcement ===

#[test]
fn multi_agent_chat_enforces_exact_10000_char_utf8_boundaries() {
    let bridge = MultiAgentBridge::default();
    bridge
        .register_participant(agent_desc("agent-len"))
        .unwrap();
    bridge.register_participant(human_desc("human-op")).unwrap();
    let ch = BridgeChannelId::new("len-room");

    let mut ts = 1_000u64;
    for unit in ['a', '語', '🚀'] {
        let s9999: String = std::iter::repeat_n(unit, MAX_BRIDGE_CHAT_MESSAGE_CHARS - 1).collect();
        let s10000: String = std::iter::repeat_n(unit, MAX_BRIDGE_CHAT_MESSAGE_CHARS).collect();
        let s10001: String = std::iter::repeat_n(unit, MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1).collect();

        send_ext(&bridge, &ch, "agent-len", "9999", s9999, ts).unwrap();
        ts += MIN_AGENT_MESSAGE_INTERVAL_MS;
        send_ext(&bridge, &ch, "agent-len", "10000", s10000, ts).unwrap();
        ts += MIN_AGENT_MESSAGE_INTERVAL_MS;

        let err = send_ext(&bridge, &ch, "agent-len", "10001", s10001, ts).unwrap_err();
        assert!(matches!(
            err,
            BridgeError::MessageTooLong {
                chars: 10_001,
                max: 10_000
            }
        ));

        let h_req = BridgeMessageRequest::new(
            ch.clone(),
            "human-op",
            None,
            "r",
            "ok",
            TrustLevel::UserDirect,
        );
        bridge.send_message_at(h_req, ts).unwrap();
        ts += MIN_AGENT_MESSAGE_INTERVAL_MS;
    }
}

// === 8. PR #162: 1 msg/sec Rate Limit, Permanent Ban Non-Bypassability & Concurrency ===

#[test]
fn multi_agent_chat_rate_limit_permanent_ban_non_bypassable_and_concurrent_load() {
    let audit = SharedSpySink::default();
    let bridge = MultiAgentBridge::with_audit_sink(Default::default(), Arc::new(audit.clone()));
    for id in ["steady-agent", "fast-spammer", "concurrent-spammer"] {
        bridge.register_participant(agent_desc(id)).unwrap();
    }
    bridge.register_participant(human_desc("human-op")).unwrap();
    for i in 0..4 {
        bridge
            .register_participant(agent_desc(&format!("honest-{i}")))
            .unwrap();
    }

    let ch_main = BridgeChannelId::new("main-chat");
    let ch_alt = BridgeChannelId::new("alt-chat");

    // Exact 1,000ms interval succeeds.
    send_ext(&bridge, &ch_main, "steady-agent", "t0", "first", 20_000).unwrap();
    send_ext(&bridge, &ch_main, "steady-agent", "t1", "+1000ms", 21_000).unwrap();
    assert!(!bridge.is_participant_banned("steady-agent"));

    // 999ms interval triggers immediate permanent ban & eviction, non-bypassable.
    send_ext(&bridge, &ch_main, "fast-spammer", "s1", "first", 30_000).unwrap();
    let s2 = "s2 Bearer sk-fast-spam-secret-111";
    assert_banned(send_ext(
        &bridge,
        &ch_main,
        "fast-spammer",
        s2,
        "999ms",
        30_999,
    ));
    assert!(bridge.is_participant_banned("fast-spammer"));
    assert!(
        bridge
            .participants()
            .iter()
            .all(|p| p.participant_id != "fast-spammer")
    );

    assert_banned(bridge.register_participant(agent_desc("fast-spammer")));
    assert_banned(send_ext(
        &bridge,
        &ch_alt,
        "fast-spammer",
        "alt",
        "hop",
        999_000,
    ));
    assert_banned(bridge.authorize_tool_invocation("fast-spammer", "read_dom"));
    bridge
        .human_intervene(
            &ch_main,
            HumanInterventionAction::ResumeChannel,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        )
        .unwrap();
    assert!(bridge.is_participant_banned("fast-spammer"));

    // Concurrent spam burst (8 threads) + 4 concurrent honest senders.
    let (spam_threads, honest_threads) = (8usize, 4usize);
    let barrier = Barrier::new(spam_threads + honest_threads);
    let (spam_ok, spam_banned, honest_ok) = (
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    );
    let c_secret = "sk-concurrent-spam-secret-999";

    std::thread::scope(|s| {
        for idx in 0..spam_threads {
            let (b, bar, ok_c, ban_c) = (&bridge, &barrier, &spam_ok, &spam_banned);
            s.spawn(move || {
                bar.wait();
                let ch = BridgeChannelId::new("burst-channel");
                let sum = format!("burst-{idx} Bearer {c_secret}");
                let ts = 50_000 + u64::try_from(idx).unwrap_or(0);
                match send_ext(b, &ch, "concurrent-spammer", sum, "flood", ts) {
                    Ok(_) => {
                        ok_c.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(BridgeError::ParticipantPermanentlyBanned { .. }) => {
                        ban_c.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(other) => panic!("unexpected concurrent spam error: {other:?}"),
                }
            });
        }
        for idx in 0..honest_threads {
            let (b, bar, ok_c) = (&bridge, &barrier, &honest_ok);
            s.spawn(move || {
                bar.wait();
                let sender = format!("honest-{idx}");
                let ch = BridgeChannelId::new(format!("honest-ch-{idx}"));
                for step in 0..3u64 {
                    let ts = 60_000 + step * MIN_AGENT_MESSAGE_INTERVAL_MS;
                    send_ext(b, &ch, &sender, format!("step-{step}"), "1 msg/sec", ts).unwrap();
                    ok_c.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });

    assert_eq!(spam_ok.load(Ordering::SeqCst), 1);
    assert_eq!(spam_banned.load(Ordering::SeqCst), spam_threads - 1);
    assert_eq!(honest_ok.load(Ordering::SeqCst), honest_threads * 3);
    assert!(bridge.is_participant_banned("concurrent-spammer"));
    for idx in 0..honest_threads {
        assert!(!bridge.is_participant_banned(&format!("honest-{idx}")));
    }

    let records = audit.snapshot();
    for banned_id in ["fast-spammer", "concurrent-spammer"] {
        assert!(records.iter().any(|r| {
            r.event == AuditEventKind::EmergencyStop
                && matches!(r.outcome, AuditOutcome::Denied { .. })
                && r.summary.contains(banned_id)
                && r.summary.contains("permanently banned")
        }));
    }
    assert_no_secrets(&records, &[], &["sk-fast-spam-secret-111", c_secret]);
}
