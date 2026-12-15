//! Integration tests for `TaintGuardedVault`, `HttpFetcher`, live translation providers,
//! shared engine navigation sync, and `SessionHandoffWorkspace` UI projection in [`BrowserApp`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use agent_mcp::{HandoffPacket, SessionHandoffError, SessionHandoffId};
use browser_core::{
    AuditOutcome, BrowserConfig, CoreError, ExecutionMode, SecretApiKey, TabManager, TrustLevel,
    VaultAccessOutcome, VaultKeyHandle, ViewportSize,
};
use web_engine::{
    ByokLlmTranslatorConfig, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse,
    HttpResponseMetadata, HttpTranslationApiConfig, InMemoryHttpFetcher, TranslationAudience,
    WebEngineBackend,
};

use crate::{AppHostTarget, BrowserApp};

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

    // reload_active_tab drives engine navigation and keeps loading flag true.
    let reloaded = app.reload_active_tab().expect("reload succeeds");
    assert_eq!(reloaded.as_deref(), Some("https://beta.example.org"));
    assert_eq!(
        app.orchestrator().engine().current_url(),
        "https://beta.example.org"
    );
    assert!(app.tabs().is_tab_loading(first_tab));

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
