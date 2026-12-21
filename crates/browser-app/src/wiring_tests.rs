//! Integration tests for `TaintGuardedVault`, `HttpFetcher`, live translation providers,
//! shared engine navigation sync, and `SessionHandoffWorkspace` UI projection in [`BrowserApp`].

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use agent_mcp::{
    HandoffPacket, JsonRpcFraming, ParticipantDescriptor, ParticipantRole, SessionHandoffError,
    SessionHandoffId,
};
use browser_core::{
    AuditOutcome, BrowserConfig, ClearBrowsingDataScope, CoreError, ExecutionMode, PrivacyConfig,
    SecretApiKey, TabManager, TrustLevel, VaultAccessOutcome, VaultKeyHandle, ViewportSize,
};
use browser_ui::{
    AgentTranslationOverrideMode, ChatModerationAction, ChatModerationCommand,
    TranslationOverrideCommand,
};
use web_engine::{
    ByokLlmTranslatorConfig, CookieJar, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse,
    HttpResponseMetadata, HttpTranslationApiConfig, InMemoryHttpFetcher, PageTranslator,
    TranslatedSegment, TranslationAudience, TranslationSegment, TranslationTargetLanguage,
    WebEngineBackend, WebEngineError,
};

use crate::{AppHostTarget, BrowserApp, default_mcp_stdio_config};

fn make_test_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    )
}

struct RecordingMockFetcher {
    responses: BTreeMap<String, String>,
    captured_headers: Mutex<Vec<BTreeMap<String, String>>>,
}

impl RecordingMockFetcher {
    fn new(url: &str, body: &str) -> Self {
        let mut responses = BTreeMap::new();
        responses.insert(url.to_owned(), body.to_owned());
        Self {
            responses,
            captured_headers: Mutex::new(Vec::new()),
        }
    }

    fn captured_headers(&self) -> Vec<BTreeMap<String, String>> {
        self.captured_headers
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl HttpFetcher for RecordingMockFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        if let Ok(mut guard) = self.captured_headers.lock() {
            guard.push(request.headers.clone());
        }
        let Some(body) = self.responses.get(&request.url) else {
            return Err(HttpFetchError::Io {
                redacted_url: request.url.clone(),
                reason: "fixture URL not registered".to_owned(),
            });
        };
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        Ok(HttpResponse {
            metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
            body: body.as_bytes().to_vec(),
        })
    }
}

#[test]
fn byok_vault_enforces_taint_firewall_and_records_redacted_audit() {
    let app = make_test_app();
    let handle = VaultKeyHandle::new("byok:openai:primary").expect("valid handle");
    let raw_secret = "sk-live-secret-9876543210";

    // UntrustedWebContent is unconditionally denied fail-closed.
    let denied_store = app.store_byok_api_key(
        TrustLevel::UntrustedWebContent,
        &handle,
        SecretApiKey::new(raw_secret).expect("valid key"),
    );
    assert!(matches!(denied_store, Err(CoreError::TaintBlocked(_))));

    // UserDirect succeeds for store, contains, scoped use, and delete.
    let stored = app
        .store_byok_api_key(
            TrustLevel::UserDirect,
            &handle,
            SecretApiKey::new(raw_secret).expect("valid key"),
        )
        .expect("UserDirect store must succeed");
    assert_eq!(stored, VaultAccessOutcome::Allowed(()));

    let exists = app
        .has_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("contains succeeds");
    assert_eq!(exists, VaultAccessOutcome::Allowed(true));

    // UntrustedWebContent cannot read or delete the stored key.
    let denied_read = app.with_byok_api_key(TrustLevel::UntrustedWebContent, &handle, |s| {
        s.expose_secret().len()
    });
    assert!(matches!(denied_read, Err(CoreError::TaintBlocked(_))));

    // ExternalToolOutput pauses fail-closed for human approval without touching the vault.
    let paused = app
        .with_byok_api_key(TrustLevel::ExternalToolOutput, &handle, |s| {
            s.expose_secret().len()
        })
        .expect("ExternalToolOutput returns RequireHumanApproval");
    assert!(paused.requires_human_approval());

    // UserDirect scoped use accesses the secret and drops it immediately.
    let used = app
        .with_byok_api_key(TrustLevel::UserDirect, &handle, |s| {
            s.expose_secret() == raw_secret
        })
        .expect("UserDirect use succeeds");
    assert_eq!(used, VaultAccessOutcome::Allowed(Some(true)));

    let deleted = app
        .delete_byok_api_key(TrustLevel::UserDirect, &handle)
        .expect("UserDirect delete succeeds");
    assert_eq!(deleted, VaultAccessOutcome::Allowed(true));

    // Audit records exist for every decision and never leak the raw secret.
    let records = app.orchestrator().audit_records();
    let vault_records: Vec<_> = records
        .iter()
        .filter(|r| r.summary.contains("byok_vault"))
        .collect();
    assert!(vault_records.len() >= 6);
    assert!(
        vault_records
            .iter()
            .any(|r| matches!(r.outcome, AuditOutcome::Denied { .. }))
    );
    assert!(
        vault_records
            .iter()
            .any(|r| matches!(r.outcome, AuditOutcome::HumanApprovalRequired))
    );
    for record in &vault_records {
        assert!(
            !record.summary.contains(raw_secret),
            "raw API key must never appear in audit records"
        );
    }
}

#[test]
fn with_http_fetcher_drives_live_html_loading_and_emits_audit() {
    let mut app = make_test_app();
    assert!(!app.has_http_fetcher());

    let memory_fetcher = InMemoryHttpFetcher::new().with_html(
        "https://docs.example.org/guide",
        "<html><head><title>Live Guide</title></head><body><main><h1>Welcome to Live Fetch</h1></main></body></html>",
        BTreeMap::new(),
    );
    app.with_http_fetcher(Arc::new(memory_fetcher));
    assert!(app.has_http_fetcher());

    app.navigate_active_tab("https://docs.example.org/guide")
        .expect("navigation succeeds");

    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://docs.example.org/guide"
    );
    let graph = app.orchestrator().engine().extract_semantic_graph();
    assert_eq!(graph.title, "Live Guide");
    assert!(
        graph
            .nodes
            .values()
            .any(|node| node.text.contains("Welcome to Live Fetch")),
        "expected fetched HTML content in SemanticGraph"
    );

    let records = app.orchestrator().audit_records();
    assert!(
        records
            .iter()
            .any(|r| r.summary.contains("attached HttpFetcher transport"))
    );

    app.clear_http_fetcher();
    assert!(!app.has_http_fetcher());
}

#[test]
fn live_byok_llm_and_rest_translation_providers_use_vault_credentials() {
    let mut app = make_test_app();
    app.orchestrator_mut().engine_mut().load_html(
        "https://it.example.org/article",
        "<html><head><title>Guida</title></head><body><main><p>Questo documento spiega come navigare in sicurezza.</p></main></body></html>",
    );

    let handle = VaultKeyHandle::new("byok:openai:translate").expect("valid handle");
    app.store_byok_api_key(
        TrustLevel::UserDirect,
        &handle,
        SecretApiKey::new("sk-translate-token-xyz").expect("valid key"),
    )
    .expect("store key succeeds");

    let llm_endpoint = "https://api.openai.com/v1/chat/completions";
    let graph = app.orchestrator().engine().extract_semantic_graph();
    let para_id = graph
        .nodes
        .iter()
        .find(|(_, node)| node.text.contains("Questo documento"))
        .map(|(id, _)| id.0)
        .expect("paragraph node exists");
    let dynamic_llm_response = format!(
        r#"{{"choices":[{{"message":{{"content":"[{{\"id\":{para_id},\"text\":\"This document explains how to browse safely.\"}}]"}}}}]}}"#
    );
    let mock_llm_fetcher = Arc::new(RecordingMockFetcher::new(
        llm_endpoint,
        &dynamic_llm_response,
    ));

    // UntrustedWebContent cannot configure a BYOK translator.
    let denied = app.configure_byok_llm_translator(
        TrustLevel::UntrustedWebContent,
        ByokLlmTranslatorConfig::openai_compatible(llm_endpoint, "gpt-4o-mini"),
        handle.clone(),
        Arc::clone(&mock_llm_fetcher) as Arc<dyn HttpFetcher>,
        false,
    );
    assert!(matches!(denied, Err(CoreError::TaintBlocked(_))));

    // UserDirect configures BYOK LLM translator and translates via zeroizing vault callback.
    app.configure_byok_llm_translator(
        TrustLevel::UserDirect,
        ByokLlmTranslatorConfig::openai_compatible(llm_endpoint, "gpt-4o-mini"),
        handle,
        Arc::clone(&mock_llm_fetcher) as Arc<dyn HttpFetcher>,
        false,
    )
    .expect("UserDirect configure succeeds");

    let translated = app
        .translate_current_page_for_agent(Some("it"))
        .expect("live BYOK translation succeeds");
    assert_eq!(translated.target_language, "en");
    assert!(
        translated
            .segments
            .iter()
            .any(|seg| seg.translated_text == "This document explains how to browse safely.")
    );

    // Verify Authorization header was injected from the vault callback.
    let headers = mock_llm_fetcher.captured_headers();
    assert_eq!(headers.len(), 1);
    assert_eq!(
        headers[0].get("Authorization").map(String::as_str),
        Some("Bearer sk-translate-token-xyz")
    );

    // Now test HttpTranslationApiProvider (LibreTranslate) + FallbackPageTranslator fallback mode.
    let rest_endpoint = "https://translate.example.org/translate";
    let rest_fetcher = Arc::new(InMemoryHttpFetcher::new());
    app.configure_http_translation_api_provider(
        TrustLevel::UserDirect,
        HttpTranslationApiConfig::libre_translate(rest_endpoint),
        None,
        rest_fetcher,
        true,
    )
    .expect("REST provider with dictionary fallback configures cleanly");

    let fallback_result = app
        .translate_current_page(TranslationAudience::Human, "en", Some("it"))
        .expect(
            "FallbackPageTranslator should fall back to dictionary on unreachable REST fixture",
        );
    assert_eq!(fallback_result.target_language, "en");

    // Resetting back to default offline dictionary works cleanly.
    app.reset_translation_engine_to_default_dictionary();
}

#[test]
fn engine_navigation_syncs_across_navigate_back_forward_reload_and_activate_tab() {
    let mut app = make_test_app();
    let fetcher = InMemoryHttpFetcher::new()
        .with_html(
            "https://alpha.example.org",
            "<html><head><title>Alpha</title></head><body><h1>Alpha Page</h1></body></html>",
            BTreeMap::new(),
        )
        .with_html(
            "https://beta.example.org",
            "<html><head><title>Beta</title></head><body><h1>Beta Page</h1></body></html>",
            BTreeMap::new(),
        )
        .with_html(
            "https://gamma.example.org",
            "<html><head><title>Gamma</title></head><body><h1>Gamma Page</h1></body></html>",
            BTreeMap::new(),
        );
    app.with_http_fetcher(Arc::new(fetcher));

    let first_tab = app.tabs().active_tab().expect("initial tab").id;

    app.navigate_active_tab("https://alpha.example.org")
        .expect("navigate alpha");
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://alpha.example.org"
    );

    app.navigate_active_tab("https://beta.example.org")
        .expect("navigate beta");
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://beta.example.org"
    );

    // go_back updates both tab manager and PureRustWebEngine.
    let back_url = app.go_back().expect("go_back succeeds");
    assert_eq!(back_url.as_deref(), Some("https://alpha.example.org"));
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://alpha.example.org"
    );

    // go_forward updates both tab manager and PureRustWebEngine.
    let fwd_url = app.go_forward().expect("go_forward succeeds");
    assert_eq!(fwd_url.as_deref(), Some("https://beta.example.org"));
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://beta.example.org"
    );

    // reload_active_tab drives engine navigation and clears loading flag when synchronous load completes.
    let reloaded = app.reload_active_tab().expect("reload succeeds");
    assert_eq!(reloaded.as_deref(), Some("https://beta.example.org"));
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://beta.example.org"
    );
    assert!(!app.tabs().is_tab_loading(first_tab));

    // Opening a second tab and activating tabs syncs PureRustWebEngine to the activated tab URL.
    let second_tab = app
        .open_tab("https://gamma.example.org")
        .expect("open gamma tab");
    app.activate_tab(second_tab).expect("activate gamma");
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://gamma.example.org"
    );

    app.activate_tab(first_tab).expect("activate first tab");
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://beta.example.org"
    );
}

#[test]
fn handoff_workspace_accessors_and_ui_projection_enforce_trust_boundaries() {
    let mut app = make_test_app();

    let mut packet_a = HandoffPacket::new(
        "sess-1",
        "planner-agent",
        "Complete checkout verification with Bearer sk-secret-should-redact",
        TrustLevel::UserDirect,
    );
    packet_a
        .pending_steps
        .push("Confirm shipping address".to_owned());

    let packet_b = HandoffPacket::new(
        "sess-2",
        "scraper-agent",
        "Summarize untrusted product reviews",
        TrustLevel::UntrustedWebContent,
    );

    let saved_a = app
        .session_handoff_workspace()
        .save_packet(packet_a)
        .expect("save packet A");
    let saved_b = app
        .session_handoff_workspace()
        .save_packet(packet_b)
        .expect("save packet B");

    assert_eq!(app.list_handoff_packets().len(), 2);
    assert_eq!(
        app.load_latest_handoff_packet().map(|p| p.handoff_id),
        Some(saved_b.handoff_id.clone())
    );
    assert!(app.load_handoff_packet(&saved_a.handoff_id).is_some());

    // Project into browser-ui and verify packet IDs, redacted titles, and taint watermarks.
    let summary = app.sync_handoff_workspace_ui();
    assert_eq!(summary.packet_count(), 2);
    assert_eq!(summary.tainted_packet_count(), 1);
    assert_eq!(app.ui().handoff_workspace().packet_count(), 2);
    assert_eq!(summary.packets[0].handoff_id, saved_b.handoff_id.as_str());
    assert_eq!(
        summary.packets[0].taint_watermark,
        TrustLevel::UntrustedWebContent
    );
    assert!(summary.packets[0].requires_taint_warning);
    assert_eq!(summary.packets[1].handoff_id, saved_a.handoff_id.as_str());
    assert_eq!(summary.packets[1].taint_watermark, TrustLevel::UserDirect);
    assert!(!summary.packets[1].requires_taint_warning);
    assert!(
        !summary.packets[1].title.contains("sk-secret-should-redact"),
        "projected title must be secret-redacted"
    );

    // Lower-trust caller cannot delete a UserDirect packet.
    let denied = app.delete_handoff_packet(&saved_a.handoff_id, TrustLevel::UntrustedWebContent);
    assert!(matches!(
        denied,
        Err(SessionHandoffError::TrustBoundaryDeleteDenied { .. })
    ));
    assert_eq!(app.ui().handoff_workspace().packet_count(), 2);

    // UserDirect caller deletes packet A and UI projection updates automatically.
    let deleted = app
        .delete_handoff_packet(&saved_a.handoff_id, TrustLevel::UserDirect)
        .expect("UserDirect delete succeeds");
    assert!(deleted);
    assert_eq!(app.ui().handoff_workspace().packet_count(), 1);

    // Deleting a non-existent ID returns Ok(false).
    let missing = app
        .delete_handoff_packet(
            &SessionHandoffId::new("handoff-999"),
            TrustLevel::UserDirect,
        )
        .expect("missing delete returns Ok(false)");
    assert!(!missing);

    // Clearing remaining packets updates UI projection to empty.
    let cleared = app
        .clear_handoff_packets(TrustLevel::UserDirect)
        .expect("UserDirect clear succeeds");
    assert_eq!(cleared, 1);
    assert_eq!(app.ui().handoff_workspace().packet_count(), 0);
}

fn call_mcp_stdio_tool_with_config(
    app: &mut BrowserApp,
    tool_name: &str,
    arguments_json: &str,
    trust: Option<&str>,
    config: agent_mcp::StdioTransportConfig,
) -> String {
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}"#;
    let trust_field = trust
        .map(|t| format!(r#","trust":"{t}""#))
        .unwrap_or_default();
    let call = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"{tool_name}","arguments":{arguments_json}{trust_field}}}}}"#
    );
    let payload = format!("{init}\n{call}\n");
    let mut output = Vec::new();
    let stats = app
        .serve_mcp_stdio(Cursor::new(payload.as_bytes()), &mut output, config)
        .expect("serve_mcp_stdio must succeed");
    assert_eq!(stats.requests_handled, 2);
    let stdout = String::from_utf8(output).expect("valid UTF-8 MCP stdout");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 JSON-RPC responses: {lines:?}");
    lines[1].to_owned()
}

fn call_mcp_stdio_tool(app: &mut BrowserApp, tool_name: &str, arguments_json: &str) -> String {
    call_mcp_stdio_tool_with_config(
        app,
        tool_name,
        arguments_json,
        None,
        default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited),
    )
}

#[test]
fn mcp_stdio_bridge_send_message_obeys_browser_app_silence_and_ban_controls() {
    let mut app = make_test_app();
    app.bridge_register_participant(ParticipantDescriptor::new(
        "worker-agent",
        ParticipantRole::AiAgent,
        "Worker Agent",
        TrustLevel::ExternalToolOutput,
        vec!["chat".to_owned()],
    ))
    .expect("register worker-agent");

    let agent_stdio_config = || {
        let mut cfg = default_mcp_stdio_config(JsonRpcFraming::NewlineDelimited);
        cfg.max_trust_level = TrustLevel::ExternalToolOutput;
        cfg.bound_actor = Some(browser_core::ActorIdentity::AutonomousAgent {
            agent_id: "worker-agent".to_owned(),
        });
        cfg
    };

    let send_args = r#"{"channel_id":"team-room","sender_id":"worker-agent","payload_summary":"status update","payload_body":"ready for review","trust_level":"external_tool_output"}"#;

    // 1. Silence via BrowserApp UI control -> live MCP bridge_send_message is immediately blocked.
    app.handle_chat_moderation_command(
        ChatModerationCommand {
            participant_id: "worker-agent".to_owned(),
            action: ChatModerationAction::SilenceParticipant,
            reason: Some("pause during review".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        },
        TrustLevel::UserDirect,
    )
    .expect("silence command succeeds");
    assert!(app.is_multi_agent_participant_silenced("worker-agent"));

    let silenced_resp = call_mcp_stdio_tool_with_config(
        &mut app,
        "bridge_send_message",
        send_args,
        Some("external_tool_output"),
        agent_stdio_config(),
    );
    assert!(
        silenced_resp.contains(r#""error":{"#),
        "silenced agent must be blocked over StdioMcpServer: {silenced_resp}"
    );
    assert!(
        silenced_resp.to_ascii_lowercase().contains("silenced"),
        "expected silenced error message, got: {silenced_resp}"
    );

    // 2. Unsilence via BrowserApp -> live MCP bridge_send_message succeeds again.
    let was_silenced = app
        .unsilence_multi_agent_participant("worker-agent", TrustLevel::UserDirect)
        .expect("unsilence succeeds");
    assert!(was_silenced);
    assert!(!app.is_multi_agent_participant_silenced("worker-agent"));

    let allowed_resp = call_mcp_stdio_tool_with_config(
        &mut app,
        "bridge_send_message",
        send_args,
        Some("external_tool_output"),
        agent_stdio_config(),
    );
    assert!(
        allowed_resp.contains(r#""isError":false"#),
        "unsilenced agent should send over StdioMcpServer: {allowed_resp}"
    );

    // 3. Ban via BrowserApp UI control -> live MCP bridge_send_message is immediately blocked.
    app.handle_chat_moderation_command(
        ChatModerationCommand {
            participant_id: "worker-agent".to_owned(),
            action: ChatModerationAction::BanParticipant,
            reason: Some("policy violation".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        },
        TrustLevel::UserDirect,
    )
    .expect("ban command succeeds");
    assert!(app.is_multi_agent_participant_effectively_banned("worker-agent"));

    let banned_resp = call_mcp_stdio_tool_with_config(
        &mut app,
        "bridge_send_message",
        send_args,
        Some("external_tool_output"),
        agent_stdio_config(),
    );
    assert!(
        banned_resp.contains(r#""error":{"#),
        "banned agent must be blocked over StdioMcpServer: {banned_resp}"
    );
    assert!(
        banned_resp.to_ascii_lowercase().contains("banned"),
        "expected banned error message, got: {banned_resp}"
    );
}

struct TaggingTestTranslator {
    tag: &'static str,
}

impl PageTranslator for TaggingTestTranslator {
    fn detect_language(&self, _text: &str) -> String {
        "it".to_owned()
    }

    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_language: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        let src = source_lang_hint.unwrap_or("it").to_owned();
        let target = target_language.as_str().to_owned();
        Ok(segments
            .iter()
            .map(|seg| TranslatedSegment {
                node_id: seg.node_id,
                source_language: src.clone(),
                target_language: target.clone(),
                original_text: seg.original_text.clone(),
                translated_text: if seg.translatable {
                    format!("[{}:{target}] {}", self.tag, seg.original_text)
                } else {
                    seg.original_text.clone()
                },
                preserved_verbatim: !seg.translatable,
            })
            .collect())
    }
}

#[test]
fn mcp_stdio_translate_page_obeys_browser_app_override_and_live_translator() {
    use agent_mcp::McpServerInterface;

    let mut app = make_test_app();
    let page_fetcher = InMemoryHttpFetcher::new().with_html(
        "https://it.example.org/docs",
        "<html><head><title>Guida</title></head><body><main><p>Questo testo verifica la traduzione MCP.</p></main></body></html>",
        BTreeMap::new(),
    );
    app.with_http_fetcher(Arc::new(page_fetcher));
    app.orchestrator_mut()
        .handle_tool_call(agent_mcp::McpToolCall::navigate(
            "https://it.example.org/docs",
            TrustLevel::UserDirect,
        ))
        .expect("navigate to Italian docs succeeds");

    let handle = VaultKeyHandle::new("byok:openai:mcp-sync").expect("valid handle");
    app.store_byok_api_key(
        TrustLevel::UserDirect,
        &handle,
        SecretApiKey::new("sk-mcp-sync-token-123").expect("valid key"),
    )
    .expect("store key succeeds");

    let graph = app.orchestrator().engine().extract_semantic_graph();
    let para_id = graph
        .nodes
        .iter()
        .find(|(_, node)| node.text.contains("Questo testo"))
        .map(|(id, _)| id.0)
        .expect("paragraph node exists");
    let llm_endpoint = "https://api.openai.com/v1/chat/completions";
    let llm_body = format!(
        r#"{{"choices":[{{"message":{{"content":"[{{\"id\":{para_id},\"text\":\"This text verifies MCP translation.\"}}]"}}}}]}}"#
    );
    let mock_fetcher = Arc::new(RecordingMockFetcher::new(llm_endpoint, &llm_body));

    // 1. Configure live BYOK LLM translator through BrowserApp -> MCP translate_page uses it!
    app.configure_byok_llm_translator(
        TrustLevel::UserDirect,
        ByokLlmTranslatorConfig::openai_compatible(llm_endpoint, "gpt-4o-mini"),
        handle,
        Arc::clone(&mock_fetcher) as Arc<dyn HttpFetcher>,
        false,
    )
    .expect("configure BYOK translator succeeds");

    let translate_args = r#"{"source_language":"it"}"#;
    let default_resp = call_mcp_stdio_tool(&mut app, "translate_page", translate_args);
    assert!(
        default_resp.contains(r#""isError":false"#),
        "MCP translate_page must succeed: {default_resp}"
    );
    assert!(
        default_resp.contains(r#""target_language":"en""#),
        "MCP translate_page must default to en: {default_resp}"
    );
    assert!(
        default_resp.contains("This text verifies MCP translation."),
        "MCP translate_page must use BrowserApp's live BYOK translator: {default_resp}"
    );
    assert_eq!(mock_fetcher.captured_headers().len(), 1);

    // 2. Set OriginalLanguage override via BrowserApp UI control -> MCP translate_page honors it.
    app.handle_translation_override_command(
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::OriginalLanguage,
            intended_trust: TrustLevel::UserDirect,
        },
        TrustLevel::UserDirect,
    )
    .expect("set OriginalLanguage override");

    let orig_resp = call_mcp_stdio_tool(&mut app, "translate_page", translate_args);
    assert!(
        orig_resp.contains(r#""isError":false"#),
        "OriginalLanguage translate_page must succeed: {orig_resp}"
    );
    assert!(
        orig_resp.contains(r#""target_language":"it""#),
        "OriginalLanguage override must target source language it: {orig_resp}"
    );
    assert!(
        orig_resp.contains("Questo testo verifica la traduzione MCP."),
        "OriginalLanguage override must keep original prose: {orig_resp}"
    );

    // 3. Set custom BCP-47 override ("fr") + configure_fallback_page_translator -> MCP uses both!
    app.handle_translation_override_command(
        TranslationOverrideCommand::SetAgentTranslationOverride {
            override_mode: AgentTranslationOverrideMode::UserRequestedLanguage("fr".to_owned()),
            intended_trust: TrustLevel::UserDirect,
        },
        TrustLevel::UserDirect,
    )
    .expect("set fr override");
    app.configure_fallback_page_translator(
        Box::new(TaggingTestTranslator { tag: "custom" }),
        false,
    );

    let custom_resp = call_mcp_stdio_tool(&mut app, "translate_page", translate_args);
    assert!(
        custom_resp.contains(r#""isError":false"#),
        "custom fr translate_page must succeed: {custom_resp}"
    );
    assert!(
        custom_resp.contains(r#""target_language":"fr""#),
        "custom override must target fr: {custom_resp}"
    );
    assert!(
        custom_resp.contains("[custom:fr] Questo testo verifica la traduzione MCP."),
        "MCP translate_page must use fallback-wrapped custom translator + fr override: {custom_resp}"
    );

    // 4. Reset override to DefaultEnglish + reset translator to default dictionary -> MCP reflects both.
    app.handle_translation_override_command(
        TranslationOverrideCommand::ResetToDefaultEnglish,
        TrustLevel::UserDirect,
    )
    .expect("reset override");
    app.reset_translation_engine_to_default_dictionary();

    let reset_resp = call_mcp_stdio_tool(&mut app, "translate_page", translate_args);
    assert!(
        reset_resp.contains(r#""isError":false"#),
        "reset translate_page must succeed: {reset_resp}"
    );
    assert!(
        reset_resp.contains(r#""target_language":"en""#),
        "reset override must target en: {reset_resp}"
    );
    assert!(
        !reset_resp.contains("[custom:"),
        "resetting to default dictionary must replace custom translator in MCP orchestrator: {reset_resp}"
    );
}

struct CookieAwareMockFetcher {
    jar: Arc<CookieJar>,
}

impl HttpFetcher for CookieAwareMockFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_owned(),
            "text/html; charset=utf-8".to_owned(),
        );

        let body = if request.url == "https://session.example.org/login" {
            self.jar.store_from_response(
                &request.url,
                &["session_id=persisted-token-42; Path=/; Secure; HttpOnly"],
            );
            "<html><head><title>Login</title></head><body><main><h1>Logged In</h1></main></body></html>"
                .to_owned()
        } else {
            let cookie = self
                .jar
                .cookie_header_for_request(&request.url, request.method, false)
                .unwrap_or_else(|| "none".to_owned());
            format!(
                "<html><head><title>Profile</title></head><body><main><p>cookie={cookie}</p></main></body></html>"
            )
        };

        Ok(HttpResponse {
            metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
            body: body.into_bytes(),
        })
    }
}

#[test]
fn clear_browsing_data_preserves_http_fetcher_adblock_policy_and_scopes_cookie_erasure() {
    for adblock_enabled in [false, true] {
        let config = BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            privacy: PrivacyConfig {
                adblock_enabled,
                ..PrivacyConfig::default()
            },
            ..BrowserConfig::default()
        };
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            config,
            ViewportSize::new(1440, 900, 1.0),
        );

        assert_eq!(
            app.orchestrator().engine().adblock_enabled(),
            adblock_enabled,
            "initial engine must reflect config.privacy.adblock_enabled"
        );

        let jar = app.cookie_jar();
        app.with_http_fetcher(Arc::new(CookieAwareMockFetcher {
            jar: Arc::clone(&jar),
        }));
        assert!(app.has_http_fetcher());

        // First request sets a cookie in the shared CookieJar; second request sees it persisted.
        app.navigate_active_tab("https://session.example.org/login")
            .expect("login navigation succeeds");
        assert_eq!(jar.len(), 1);

        app.navigate_active_tab("https://session.example.org/profile")
            .expect("profile navigation succeeds");
        let graph_before = app.orchestrator().engine().extract_semantic_graph();
        assert!(
            graph_before
                .nodes
                .values()
                .any(|node| node.text.contains("cookie=session_id=persisted-token-42")),
            "expected persisted cookie to be sent across requests"
        );

        let attach_audits_before = app
            .orchestrator()
            .audit_records()
            .iter()
            .filter(|r| r.summary.contains("attached HttpFetcher transport"))
            .count();
        assert_eq!(attach_audits_before, 1);

        // History-only erasure (scope.cookies = false) must retain cookies, HttpFetcher, and adblock policy.
        let history_only = ClearBrowsingDataScope {
            history: true,
            cookies: false,
            storage: false,
            cache: false,
            open_tabs: false,
        };
        app.clear_browsing_data(history_only);

        assert!(
            app.has_http_fetcher(),
            "HttpFetcher must remain attached after history-only clear_browsing_data"
        );
        assert_eq!(
            app.orchestrator().engine().adblock_enabled(),
            adblock_enabled,
            "adblock_enabled must be preserved across clear_browsing_data"
        );
        assert_eq!(
            jar.len(),
            1,
            "CookieJar must retain cookies when scope.cookies is false"
        );
        let attach_audits_after_history = app
            .orchestrator()
            .audit_records()
            .iter()
            .filter(|r| r.summary.contains("attached HttpFetcher transport"))
            .count();
        assert_eq!(
            attach_audits_after_history, 1,
            "re-attaching HttpFetcher must not emit a duplicate audit record"
        );

        // Navigation after history-only erasure still uses the live fetcher and persisted cookie.
        app.navigate_active_tab("https://session.example.org/profile")
            .expect("profile navigation after history erasure succeeds");
        let graph_after_history = app.orchestrator().engine().extract_semantic_graph();
        assert_eq!(graph_after_history.title, "Profile");
        assert!(
            graph_after_history
                .nodes
                .values()
                .any(|node| node.text.contains("cookie=session_id=persisted-token-42")),
            "expected persisted cookie and live fetcher to remain active after history-only erasure"
        );

        // Cookie erasure (scope.cookies = true) must clear CookieJar while keeping HttpFetcher and adblock policy.
        let cookies_scope = ClearBrowsingDataScope {
            history: false,
            cookies: true,
            storage: false,
            cache: false,
            open_tabs: false,
        };
        app.clear_browsing_data(cookies_scope);

        assert!(
            jar.is_empty(),
            "CookieJar must be cleared when scope.cookies is true"
        );
        assert!(
            app.has_http_fetcher(),
            "HttpFetcher must remain attached after cookie erasure"
        );
        assert_eq!(
            app.orchestrator().engine().adblock_enabled(),
            adblock_enabled,
            "adblock_enabled must be preserved after cookie erasure"
        );

        app.navigate_active_tab("https://session.example.org/profile")
            .expect("profile navigation after cookie erasure succeeds");
        let graph_after_cookies = app.orchestrator().engine().extract_semantic_graph();
        assert_eq!(graph_after_cookies.title, "Profile");
        assert!(
            graph_after_cookies
                .nodes
                .values()
                .any(|node| node.text.contains("cookie=none")),
            "expected live fetcher to observe cleared CookieJar after cookie erasure"
        );
    }
}

#[test]
fn clear_browsing_data_preserves_offline_mode_when_no_http_fetcher_is_attached() {
    let mut app = make_test_app();
    assert!(!app.has_http_fetcher());
    assert!(app.http_fetcher().is_none());

    app.clear_browsing_data(ClearBrowsingDataScope {
        history: true,
        cookies: true,
        storage: true,
        cache: true,
        open_tabs: false,
    });
    assert!(
        !app.has_http_fetcher(),
        "offline mode must remain without an HttpFetcher after clear_browsing_data"
    );
    assert!(app.http_fetcher().is_none());

    // Offline navigation continues to render the synthetic offline shell cleanly.
    app.navigate_active_tab("https://offline.example.org/page")
        .expect("offline fallback navigation succeeds");
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://offline.example.org/page"
    );

    // Explicitly detaching a fetcher via clear_http_fetcher also stays offline across erasure.
    let fetcher = InMemoryHttpFetcher::new().with_html(
        "https://offline.example.org/page",
        "<html><head><title>Live</title></head><body><p>Live</p></body></html>",
        BTreeMap::new(),
    );
    app.with_http_fetcher(Arc::new(fetcher));
    assert!(app.has_http_fetcher());
    app.clear_http_fetcher();
    assert!(!app.has_http_fetcher());

    app.clear_browsing_data(ClearBrowsingDataScope {
        history: true,
        cookies: true,
        storage: false,
        cache: false,
        open_tabs: false,
    });
    assert!(
        !app.has_http_fetcher(),
        "cleared HttpFetcher must not be resurrected by clear_browsing_data"
    );
}

#[test]
fn browser_app_propagates_navigation_policy_to_engine_and_live_fetcher() {
    use browser_core::NavigationPolicy;

    let custom_roots = vec![std::env::temp_dir().join("rust-browser-policy-test-root")];
    let nav_policy = NavigationPolicy {
        allowed_schemes: vec!["https".to_owned()],
        allow_about_blank: false,
        block_private_networks: true,
        block_https_downgrades: false,
        allowed_file_roots: custom_roots.clone(),
    };
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        navigation: nav_policy.clone(),
        ..BrowserConfig::default()
    };

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    );

    let engine_policy = app.orchestrator().engine().navigation_policy();
    assert_eq!(engine_policy.allowed_schemes, vec!["https".to_owned()]);
    assert!(!engine_policy.allow_about_blank);
    assert!(engine_policy.block_private_networks);
    assert!(!engine_policy.block_https_downgrades);
    assert_eq!(engine_policy.allowed_file_roots, custom_roots);

    // Propagated HTTPS-only policy rejects plaintext HTTP navigation directly on the engine.
    assert!(
        app.orchestrator_mut()
            .engine_mut()
            .navigate("http://example.org/plain")
            .is_err()
    );
    assert!(
        app.orchestrator_mut()
            .engine_mut()
            .navigate("https://example.org/secure")
            .is_ok()
    );

    #[cfg(feature = "net")]
    {
        let built_fetcher = app.build_live_http_fetcher();
        let fetcher_policy = built_fetcher.navigation_policy();
        assert_eq!(fetcher_policy.allowed_schemes, vec!["https".to_owned()]);
        assert!(!fetcher_policy.allow_about_blank);
        assert!(fetcher_policy.block_private_networks);
        assert!(!fetcher_policy.block_https_downgrades);
        assert_eq!(fetcher_policy.allowed_file_roots, custom_roots);

        let app = app
            .with_tls_build_channel(crate::TlsBuildChannel::NonProduction)
            .with_live_http_fetcher(crate::ExperimentalTlsOptIn::pure_rust_experimental())
            .expect("non-production explicit opt-in should attach live fetcher");
        let live_fetcher = app.http_fetcher().expect("live fetcher attached");
        let err = live_fetcher
            .get("http://example.org/plain?token=SECRET")
            .expect_err("live fetcher must enforce propagated HTTPS-only allowed_schemes");
        assert!(matches!(err, HttpFetchError::DisallowedScheme { .. }));
        assert!(!err.to_string().contains("SECRET"));
    }
}

#[test]
fn clear_browsing_data_preserves_custom_navigation_policy_and_enforcement() {
    use browser_core::NavigationPolicy;

    let custom_roots = vec![std::env::temp_dir().join("rust-browser-erasure-policy-root")];
    let nav_policy = NavigationPolicy {
        allowed_schemes: vec!["https".to_owned()],
        allow_about_blank: false,
        block_private_networks: true,
        block_https_downgrades: false,
        allowed_file_roots: custom_roots.clone(),
    };
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        navigation: nav_policy.clone(),
        ..BrowserConfig::default()
    };
    let expected_engine_policy = crate::bootstrap::to_engine_navigation_policy(&config.navigation);

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(
        app.orchestrator().engine().navigation_policy(),
        &expected_engine_policy
    );

    // Non-empty erasure replaces PureRustWebEngine and must preserve custom navigation policy.
    app.clear_browsing_data(ClearBrowsingDataScope {
        history: true,
        cookies: true,
        storage: false,
        cache: true,
        open_tabs: false,
    });

    assert_eq!(
        app.orchestrator().engine().navigation_policy(),
        &expected_engine_policy,
        "custom EngineNavigationPolicy must match config.navigation after clear_browsing_data"
    );
    assert_eq!(
        app.orchestrator()
            .engine()
            .navigation_policy()
            .allowed_file_roots,
        custom_roots
    );
    assert!(
        app.orchestrator_mut()
            .engine_mut()
            .navigate("http://example.org/plain")
            .is_err(),
        "HTTPS-only navigation policy must still reject plaintext http:// after clear_browsing_data"
    );
    assert!(
        app.orchestrator_mut()
            .engine_mut()
            .navigate("https://example.org/secure")
            .is_ok(),
        "HTTPS navigation must remain allowed after clear_browsing_data"
    );
}

#[test]
fn clear_browsing_data_preserves_live_media_query_preferences() {
    use web_engine::{PreferredColorScheme, PreferredContrast, PreferredReducedMotion};

    for contrast in [PreferredContrast::Less, PreferredContrast::More] {
        let mut app = make_test_app();
        app.set_media_preferences(
            PreferredColorScheme::Dark,
            contrast,
            PreferredReducedMotion::Reduce,
        );

        let before = app.media_query_context();
        assert_eq!(before.prefers_color_scheme, PreferredColorScheme::Dark);
        assert_eq!(before.prefers_contrast, contrast);
        assert_eq!(
            before.prefers_reduced_motion,
            PreferredReducedMotion::Reduce
        );

        app.clear_browsing_data(ClearBrowsingDataScope {
            history: false,
            cookies: false,
            storage: false,
            cache: true,
            open_tabs: false,
        });

        let after = app.media_query_context();
        assert_eq!(
            after.prefers_color_scheme,
            PreferredColorScheme::Dark,
            "PreferredColorScheme::Dark must survive clear_browsing_data"
        );
        assert_eq!(
            after.prefers_contrast, contrast,
            "PreferredContrast ({contrast:?}) must survive clear_browsing_data"
        );
        assert_eq!(
            after.prefers_reduced_motion,
            PreferredReducedMotion::Reduce,
            "PreferredReducedMotion::Reduce must survive clear_browsing_data"
        );
    }
}

#[cfg(feature = "adblock")]
#[test]
fn adblock_feature_blocks_ads_toggles_live_and_survives_clear_browsing_data() {
    struct CountingAdFetcher {
        fetched_urls: Mutex<Vec<String>>,
    }

    impl CountingAdFetcher {
        fn new() -> Self {
            Self {
                fetched_urls: Mutex::new(Vec::new()),
            }
        }

        fn fetched_urls(&self) -> Vec<String> {
            self.fetched_urls
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default()
        }
    }

    impl HttpFetcher for CountingAdFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            if let Ok(mut guard) = self.fetched_urls.lock() {
                guard.push(request.url.clone());
            }
            let mut headers = BTreeMap::new();
            headers.insert("content-type".to_owned(), "text/html".to_owned());
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, headers),
                body: b"<html><title>Loaded</title><body>ok</body></html>".to_vec(),
            })
        }
    }

    let ad_url = "https://ads.doubleclick.net/pagead/js/adsbygoogle.js";
    let ok_url = "https://example.org/article";

    let fetcher = Arc::new(CountingAdFetcher::new());
    let mut app = make_test_app();
    assert!(
        app.ui().adblock_available(),
        "adblock_available() must be true when compiled with --features adblock"
    );
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    // 1. Enable Ad & Tracker Blocker via BrowserApp::update_settings -> ad URL fails closed with 0 fetches.
    let mut enabled_settings = app.settings().clone();
    enabled_settings.adblock_enabled = true;
    app.update_settings(enabled_settings)
        .expect("enabling adblock_enabled must succeed");

    let blocked = app.web_engine_mut().navigate(ad_url);
    assert!(
        matches!(blocked, Err(WebEngineError::NavigationFailed { .. })),
        "ad URL must be blocked when adblock_enabled is true"
    );
    assert!(
        fetcher.fetched_urls().is_empty(),
        "blocked ad URL must not trigger any network fetch"
    );

    // Non-ad URLs continue to load normally.
    app.web_engine_mut()
        .navigate(ok_url)
        .expect("normal page must not be blocked");
    assert!(
        fetcher.fetched_urls().iter().any(|u| u == ok_url),
        "allowed page URL must be fetched"
    );

    // 2. Disable Ad & Tracker Blocker live -> ad URL loads without restarting.
    let mut disabled_settings = app.settings().clone();
    disabled_settings.adblock_enabled = false;
    app.update_settings(disabled_settings)
        .expect("disabling adblock_enabled must succeed");
    app.web_engine_mut()
        .navigate(ad_url)
        .expect("ad URL must load when adblock_enabled is toggled off");
    assert!(
        fetcher.fetched_urls().iter().any(|u| u == ad_url),
        "ad URL must be fetched when adblock_enabled is false"
    );

    // 3. Re-enable and clear_browsing_data -> rebuilt engine retains shared AdblockContentBlocker.
    let mut reenabled_settings = app.settings().clone();
    reenabled_settings.adblock_enabled = true;
    app.update_settings(reenabled_settings)
        .expect("re-enabling adblock_enabled must succeed");
    app.clear_browsing_data(ClearBrowsingDataScope::all());
    let count_before_clear_nav = fetcher.fetched_urls().len();

    let blocked_after_clear = app.web_engine_mut().navigate(ad_url);
    assert!(
        matches!(
            blocked_after_clear,
            Err(WebEngineError::NavigationFailed { .. })
        ),
        "ad URL must remain blocked after clear_browsing_data"
    );
    assert_eq!(
        fetcher.fetched_urls().len(),
        count_before_clear_nav,
        "blocked ad URL after clear_browsing_data must not trigger any network fetch"
    );

    // 4. Mobile FFI host target (Android) also wires the shared blocker via build_web_engine.
    let mobile_config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        privacy: PrivacyConfig {
            adblock_enabled: true,
            ..PrivacyConfig::default()
        },
        ..BrowserConfig::default()
    };
    let mut mobile_app = BrowserApp::new(
        AppHostTarget::Android,
        mobile_config,
        ViewportSize::new(390, 844, 3.0),
    );
    assert!(mobile_app.ui().adblock_available());
    let mobile_fetcher = Arc::new(CountingAdFetcher::new());
    mobile_app.with_http_fetcher(Arc::clone(&mobile_fetcher) as Arc<dyn HttpFetcher>);
    let mobile_blocked = mobile_app.web_engine_mut().navigate(ad_url);
    assert!(matches!(
        mobile_blocked,
        Err(WebEngineError::NavigationFailed { .. })
    ));
    assert!(mobile_fetcher.fetched_urls().is_empty());
}

#[cfg(not(feature = "adblock"))]
#[test]
fn non_adblock_build_reports_unavailable_accepts_config_and_audits_enable_request() {
    // Existing config.toml files with adblock_enabled = true must still parse and validate cleanly.
    let parsed = BrowserConfig::from_toml("[privacy]\nadblock_enabled = true\n")
        .expect("config.toml with adblock_enabled = true must remain valid in non-adblock builds");
    assert!(parsed.privacy.adblock_enabled);

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        parsed,
        ViewportSize::new(1280, 800, 1.0),
    );
    assert!(
        !app.ui().adblock_available(),
        "adblock_available() must be false when compiled without --features adblock"
    );

    let mut settings = app.settings().clone();
    settings.adblock_enabled = true;
    app.update_settings(settings)
        .expect("update_settings must not fail on existing adblock_enabled = true config");
    assert!(
        !app.ui().adblock_available(),
        "adblock_available() must remain false after update_settings"
    );

    let records = app.audit_sink().snapshot();
    assert!(
        records.iter().any(|record| {
            matches!(record.outcome, AuditOutcome::Denied { ref reason } if reason.contains("Ad & Tracker Blocker"))
        }),
        "non-adblock build must record a clear diagnostic/audit notice when adblock_enabled = true is requested"
    );
}

#[test]
fn settings_propagate_adblock_and_strict_taint_firewall_to_engine_orchestrator_and_byok_vault() {
    use browser_core::{PrivacyConfig, SecretApiKey, VaultAccessOutcome, VaultKeyHandle};

    let config = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        privacy: PrivacyConfig {
            adblock_enabled: true,
            strict_taint_firewall: true,
            ..PrivacyConfig::default()
        },
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1280, 800, 1.0),
    );
    assert!(app.web_engine().adblock_enabled());
    assert_eq!(
        app.byok_vault()
            .firewall_snapshot()
            .map(|fw| fw.is_strict()),
        Some(true)
    );

    let handle = VaultKeyHandle::new("byok:openai:settings-test").expect("valid handle");
    let stored = app
        .store_byok_api_key(
            TrustLevel::UserDirect,
            &handle,
            SecretApiKey::new("sk-settings-preserve-1234").expect("valid secret"),
        )
        .expect("store key");
    assert_eq!(stored, VaultAccessOutcome::Allowed(()));

    // Attempting to disable strict_taint_firewall must fail closed via config validation
    // without mutating adblock, firewall state, or stored credentials.
    let mut invalid = app.settings().clone();
    invalid.adblock_enabled = false;
    invalid.strict_taint_firewall = false;
    assert!(app.update_settings(invalid).is_err());
    assert!(app.web_engine().adblock_enabled());
    assert!(app.config().privacy.strict_taint_firewall);
    assert_eq!(
        app.byok_vault()
            .firewall_snapshot()
            .map(|fw| fw.is_strict()),
        Some(true)
    );

    // Toggle adblock_enabled off via update_settings while keeping strict firewall enabled.
    let mut updated = app.settings().clone();
    updated.adblock_enabled = false;
    app.update_settings(updated)
        .expect("update_settings disabling adblock");

    assert!(!app.web_engine().adblock_enabled());
    assert!(app.config().privacy.strict_taint_firewall);
    assert_eq!(
        app.byok_vault()
            .firewall_snapshot()
            .map(|fw| fw.is_strict()),
        Some(true)
    );
    // Stored key must remain intact after settings + firewall policy sync.
    assert_eq!(
        app.has_byok_api_key(TrustLevel::UserDirect, &handle)
            .expect("contains_key"),
        VaultAccessOutcome::Allowed(true)
    );

    // Verify in-place vault firewall update preserves stored keys without recreating the vault.
    app.byok_vault()
        .set_firewall(browser_core::DefaultTaintFirewall::new(false));
    assert_eq!(
        app.byok_vault()
            .firewall_snapshot()
            .map(|fw| fw.is_strict()),
        Some(false)
    );
    assert_eq!(
        app.has_byok_api_key(TrustLevel::UserDirect, &handle)
            .expect("contains_key after set_firewall"),
        VaultAccessOutcome::Allowed(true)
    );

    // Toggle adblock back on via update_settings and verify firewall re-syncs to strict=true
    // while preserving the stored BYOK key.
    let mut reenabled = app.settings().clone();
    reenabled.adblock_enabled = true;
    reenabled.strict_taint_firewall = true;
    app.update_settings(reenabled)
        .expect("update_settings re-enabling adblock and syncing strict firewall");

    assert!(app.web_engine().adblock_enabled());
    assert_eq!(
        app.byok_vault()
            .firewall_snapshot()
            .map(|fw| fw.is_strict()),
        Some(true)
    );
    assert_eq!(
        app.has_byok_api_key(TrustLevel::UserDirect, &handle)
            .expect("contains_key still true"),
        VaultAccessOutcome::Allowed(true)
    );
}

#[test]
fn media_describer_defaults_to_metadata_fallback_and_supports_runtime_injection() {
    use std::task::{Context, Poll, Waker};

    use media_describer::{
        BoxFuture, MediaDescriber, MediaDescription, MediaError, MediaKind, MediaMetadata,
        MediaPayload,
    };

    struct RecordingMediaDescriber {
        label: &'static str,
        describe_calls: Mutex<Vec<String>>,
        payload_calls: Mutex<Vec<(String, Option<usize>)>>,
    }

    impl RecordingMediaDescriber {
        fn new(label: &'static str) -> Self {
            Self {
                label,
                describe_calls: Mutex::new(Vec::new()),
                payload_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl MediaDescriber for RecordingMediaDescriber {
        fn describe<'a>(
            &'a self,
            metadata: &'a MediaMetadata,
        ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
            let summary = format!("{}:describe:{}", self.label, metadata.uri);
            if let Ok(mut guard) = self.describe_calls.lock() {
                guard.push(metadata.uri.clone());
            }
            Box::pin(async move {
                Ok(MediaDescription {
                    summary,
                    ocr_text: None,
                    confidence: 1.0,
                    trust: TrustLevel::UntrustedWebContent,
                    provenance: self.label.to_owned(),
                })
            })
        }

        fn describe_with_payload<'a>(
            &'a self,
            metadata: &'a MediaMetadata,
            payload: Option<&'a MediaPayload>,
        ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
            let payload_len = payload.map(|p| p.bytes.len());
            let summary = format!("{}:payload:{payload_len:?}", self.label);
            if let Ok(mut guard) = self.payload_calls.lock() {
                guard.push((metadata.uri.clone(), payload_len));
            }
            Box::pin(async move {
                Ok(MediaDescription {
                    summary,
                    ocr_text: payload_len.map(|len| format!("bytes={len}")),
                    confidence: 1.0,
                    trust: TrustLevel::UntrustedWebContent,
                    provenance: self.label.to_owned(),
                })
            })
        }
    }

    fn poll_ready<T>(mut fut: BoxFuture<'_, T>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("expected immediate Ready future"),
        }
    }

    let metadata = MediaMetadata {
        uri: "https://example.org/banner.png".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(640),
        height: Some(360),
        duration_ms: None,
        alt_text: Some("Rust Browser Banner".to_owned()),
    };
    let payload = MediaPayload::encoded(vec![0x89, b'P', b'N', b'G']).expect("valid PNG payload");

    // 1. Default BrowserApp uses MetadataFallbackDescriber for both describe_media and
    //    describe_media_with_payload.
    let default_app = make_test_app();
    let default_desc = poll_ready(default_app.describe_media(&metadata))
        .expect("default metadata fallback describe should succeed");
    assert_eq!(default_desc.summary, "Rust Browser Banner");
    assert_eq!(default_desc.trust, TrustLevel::UntrustedWebContent);

    let default_payload_desc =
        poll_ready(default_app.describe_media_with_payload(&metadata, Some(&payload)))
            .expect("default metadata fallback describe_with_payload should succeed");
    assert_eq!(default_payload_desc.summary, "Rust Browser Banner");

    // 2. with_media_describer injects a custom Arc<dyn MediaDescriber> during construction.
    let describer_a = Arc::new(RecordingMediaDescriber::new("describer-a"));
    let mut app =
        make_test_app().with_media_describer(Arc::clone(&describer_a) as Arc<dyn MediaDescriber>);

    let via_ref = poll_ready(app.media_describer().describe(&metadata))
        .expect("media_describer() ref should route to injected describer");
    assert_eq!(
        via_ref.summary,
        "describer-a:describe:https://example.org/banner.png"
    );

    let via_describe = poll_ready(app.describe_media(&metadata))
        .expect("describe_media should route to describer-a");
    assert_eq!(
        via_describe.summary,
        "describer-a:describe:https://example.org/banner.png"
    );

    let via_payload = poll_ready(app.describe_media_with_payload(&metadata, Some(&payload)))
        .expect("describe_media_with_payload should route to describer-a");
    assert_eq!(via_payload.summary, "describer-a:payload:Some(4)");
    assert_eq!(via_payload.ocr_text.as_deref(), Some("bytes=4"));
    assert_eq!(via_payload.provenance, "describer-a");
    assert_eq!(describer_a.describe_calls.lock().expect("lock").len(), 2);
    assert_eq!(
        *describer_a.payload_calls.lock().expect("lock"),
        vec![("https://example.org/banner.png".to_owned(), Some(4))]
    );

    // 3. set_media_describer swaps the active describer at runtime.
    let describer_b = Arc::new(RecordingMediaDescriber::new("describer-b"));
    app.set_media_describer(Arc::clone(&describer_b) as Arc<dyn MediaDescriber>);

    let after_swap_desc = poll_ready(app.describe_media(&metadata))
        .expect("describe_media should route to describer-b");
    assert_eq!(
        after_swap_desc.summary,
        "describer-b:describe:https://example.org/banner.png"
    );
    let after_swap_payload = poll_ready(app.describe_media_with_payload(&metadata, None))
        .expect("describe_media_with_payload should route to describer-b");
    assert_eq!(after_swap_payload.summary, "describer-b:payload:None");

    assert_eq!(describer_a.describe_calls.lock().expect("lock").len(), 2);
    assert_eq!(describer_b.describe_calls.lock().expect("lock").len(), 1);
    assert_eq!(
        *describer_b.payload_calls.lock().expect("lock"),
        vec![("https://example.org/banner.png".to_owned(), None)]
    );
}
