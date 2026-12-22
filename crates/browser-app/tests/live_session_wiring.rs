//! Integration tests verifying Wave 32X live-session wiring between [`BrowserApp`] and
//! [`BrowserAppSession`]'s [`agent_mcp::AsyncSharedStateOrchestrator`]:
//! 1. Shared `PreAuthorizationStore` and active `session_id` (`AllowForSession` grants,
//!    revocations, and session rotations take effect immediately on live async MCP sessions).
//! 2. Wired custom `TerminalBackend`, `ByokCredentialVerifier` (`byok_vault`), and
//!    `WebPageTranslationEngine` execute live async MCP requests against configured backends.
//! 3. Runtime `BrowserApp::update_settings` propagates strict taint firewall, sandbox policy,
//!    adblock, viewport metrics, and media preferences to `async_orchestrator`, existing async
//!    tabs, and newly created async tabs.
//! 4. Desktop `js_worker_executable` forwards cleanly to `AsyncPureRustWebEngineFactory`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use agent_mcp::{McpJsonRpcDispatcher, OrchestratorHost};
use browser_core::{
    ActionSensitivity, ActorIdentity, BrowserConfig, ClearBrowsingDataScope, ControlMode,
    CoreError, HandoffResolution, LlmProviderId, PreAuthorizationDecision, SandboxExecutionPolicy,
    SecretApiKey, StoragePartitionId, TabId, TabManager, TerminalApprovalToken, TerminalBackend,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, VaultKeyHandle, ViewportSize,
};
use browser_ui::{GranularSettingsModel, PreAuthDecisionCommand, PreAuthDecisionWithMessage};
use web_engine::translation::{
    PageTranslator, TranslatedSegment, TranslationSegment, TranslationTargetLanguage,
    WebPageTranslationEngine,
};
use web_engine::{
    EngineError, PreferredColorScheme, PreferredContrast, PreferredReducedMotion, WebEngineBackend,
    WebEngineFactory,
};

use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};

struct RecordingTerminalBackend {
    invocations: Arc<AtomicUsize>,
}

impl TerminalBackend for RecordingTerminalBackend {
    fn execute_command(
        &self,
        _tab_id: TabId,
        request: &TerminalCommandRequest,
        _approval: TerminalApprovalToken,
    ) -> Result<TerminalCommandResult, CoreError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(TerminalCommandResult {
            exit_code: 0,
            stdout: format!("executed:{}", request.program),
            stderr: String::new(),
            truncated: false,
        })
    }
}

struct StubPageTranslator {
    invocations: Arc<AtomicUsize>,
}

impl PageTranslator for StubPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        _source_language: Option<&str>,
        target_language: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, EngineError> {
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(segments
            .iter()
            .map(|seg| TranslatedSegment {
                node_id: seg.node_id,
                source_language: "es".to_owned(),
                target_language: target_language.as_str().to_owned(),
                original_text: seg.original_text.clone(),
                translated_text: format!("[translated] {}", seg.original_text),
                preserved_verbatim: false,
            })
            .collect())
    }

    fn detect_language(&self, _sample: &str) -> String {
        "es".to_owned()
    }
}

#[test]
fn desktop_pre_auth_grant_revocation_and_session_rotation_apply_immediately_to_async_orchestrator()
{
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let session = app.into_live_session();

    // 1. Trigger a pre-auth prompt on BrowserApp and grant AllowForSession.
    let grant_id = {
        let mut guard = session.app().lock().expect("lock app");
        let pending = guard
            .evaluate_agent_action_pre_auth(
                PreAuthRequest::new(
                    "https://shop.example",
                    "form.submit",
                    ActionSensitivity::FormSubmission,
                    TrustLevel::ExternalToolOutput,
                    "Submit checkout form",
                )
                .with_actor("mcp-agent"),
            )
            .expect("initial pre-auth evaluation");
        assert!(matches!(
            pending,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));

        let outcome = guard
            .handle_pre_auth_decision_with_message(
                PreAuthDecisionWithMessage {
                    decision: PreAuthDecisionCommand::AllowForSession,
                    human_message: Some("Approved for this session".to_owned()),
                },
                TrustLevel::UserDirect,
                "approved via desktop GUI",
            )
            .expect("AllowForSession resolution should succeed");
        outcome
            .grant
            .expect("AllowForSession must mint a grant")
            .grant_id
    };

    // 2. AsyncSharedStateOrchestrator immediately observes the grant via the shared store and
    //    shared active session_id.
    let async_orch = session.async_orchestrator();
    let active_session_id = {
        let guard = session.app().lock().expect("lock app");
        guard.tabs().session_id().0.clone()
    };
    let decision = async_orch
        .pre_authorization_store()
        .evaluate_and_consume(
            "https://shop.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("mcp-agent"),
            Some(active_session_id.as_str()),
        )
        .expect("async pre-auth evaluation");
    assert!(
        matches!(decision, PreAuthorizationDecision::Allowed { .. }),
        "live async orchestrator must immediately honor desktop AllowForSession grant"
    );

    // Also verify via MCP tools/call `pre_auth_check` on the live async session.
    let dispatcher = McpJsonRpcDispatcher::new()
        .with_max_trust_level(TrustLevel::UserDirect)
        .with_bound_actor(Some(ActorIdentity::AutonomousAgent {
            agent_id: "mcp-agent".to_owned(),
        }));
    let check_req = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"pre_auth_check","arguments":{{"origin":"https://shop.example","action_kind":"form.submit","sensitivity":"form_submission","actor":"mcp-agent","session_id":"{active_session_id}"}},"trust":"external_tool_output"}}}}"#
    );
    let check_resp = session
        .dispatch_mcp_json_sync(&dispatcher, &check_req)
        .expect("host should dispatch pre_auth_check")
        .expect("request should return response");
    assert!(
        check_resp.error.is_none(),
        "pre_auth_check must succeed, got: {:?}",
        check_resp.error
    );
    let check_json = check_resp
        .result
        .expect("pre_auth_check result")
        .to_string();
    assert!(
        check_json.contains("allowed") || check_json.contains(&grant_id),
        "live MCP pre_auth_check must observe the desktop grant, got: {check_json}"
    );

    // 3. Revoking the grant on BrowserApp immediately revokes it on async_orchestrator.
    {
        let mut guard = session.app().lock().expect("lock app");
        let revoked = guard
            .revoke_pre_authorization(&grant_id)
            .expect("revocation should succeed");
        assert!(revoked);
    }
    let after_revoke = async_orch
        .pre_authorization_store()
        .evaluate_and_consume(
            "https://shop.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("mcp-agent"),
            Some(active_session_id.as_str()),
        )
        .expect("post-revoke evaluation");
    assert!(
        matches!(
            after_revoke,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ),
        "live async orchestrator must immediately observe desktop RevokePreAuthorization"
    );

    // 4. Grant another AllowForSession, then rotate session on BrowserApp -> old session grant
    //    is revoked on async_orchestrator immediately.
    {
        let mut guard = session.app().lock().expect("lock app");
        let _ = guard
            .evaluate_agent_action_pre_auth(
                PreAuthRequest::new(
                    "https://shop.example",
                    "form.submit",
                    ActionSensitivity::FormSubmission,
                    TrustLevel::ExternalToolOutput,
                    "Submit checkout form again",
                )
                .with_actor("mcp-agent"),
            )
            .expect("second pre-auth prompt");
        guard
            .handle_pre_auth_decision_with_message(
                PreAuthDecisionWithMessage {
                    decision: PreAuthDecisionCommand::AllowForSession,
                    human_message: None,
                },
                TrustLevel::UserDirect,
                "approved again",
            )
            .expect("second AllowForSession");
        let rotated = guard
            .try_rotate_session()
            .expect("session rotation should succeed");
        assert_ne!(rotated.0, active_session_id);
    }

    let after_rotate = async_orch
        .pre_authorization_store()
        .evaluate_and_consume(
            "https://shop.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            Some("mcp-agent"),
            Some(active_session_id.as_str()),
        )
        .expect("post-rotation evaluation");
    assert!(
        matches!(
            after_rotate,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ),
        "rotating session on BrowserApp must immediately invalidate AllowForSession grants on async_orchestrator"
    );

    // 5. Clearing browsing data with cookies rotates session_id and remains consistent.
    {
        let mut guard = session.app().lock().expect("lock app");
        let receipt = guard.clear_browsing_data(ClearBrowsingDataScope::session_only());
        assert!(receipt.session_rotated);
    }
}

#[test]
fn live_session_wires_custom_terminal_byok_vault_and_translation_engine() {
    let terminal_calls = Arc::new(AtomicUsize::new(0));
    let translator_calls = Arc::new(AtomicUsize::new(0));

    let mut config = BrowserConfig::default();
    let provider = LlmProviderId::new("openai").expect("valid provider id");
    let handle = VaultKeyHandle::new("byok:openai:live-test").expect("valid key handle");
    config.vault.providers.push(
        browser_core::ByokProviderRef::new(
            provider,
            Some("https://api.openai.com/v1".to_owned()),
            handle.clone(),
        )
        .expect("valid BYOK provider ref"),
    );

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_terminal_backend(Box::new(RecordingTerminalBackend {
        invocations: Arc::clone(&terminal_calls),
    }))
    .with_translation_engine(WebPageTranslationEngine::new(Box::new(
        StubPageTranslator {
            invocations: Arc::clone(&translator_calls),
        },
    )));
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    app.orchestrator_mut()
        .set_sandbox_policy(SandboxExecutionPolicy::new(true).with_desktop_terminal(true));
    let key_material = SecretApiKey::new("placeholder-material-for-live-session-test")
        .expect("valid key material");
    app.store_byok_api_key(TrustLevel::UserDirect, &handle, key_material)
        .expect("store BYOK key");

    let session = app.into_live_session();
    let dispatcher = McpJsonRpcDispatcher::new().with_max_trust_level(TrustLevel::UserDirect);

    // 1. Live MCP `request_byok_credential` verifies real key presence in the wired BYOK vault.
    let byok_req = r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"request_byok_credential","arguments":{"provider":"openai"},"trust":"user_direct","actor":{"kind":"human"}}}"#;
    let byok_resp = session
        .dispatch_mcp_json_sync(&dispatcher, byok_req)
        .expect("host should handle request_byok_credential")
        .expect("request_byok_credential should return response");
    assert!(
        byok_resp.error.is_none(),
        "request_byok_credential must succeed against wired BYOK vault, got: {:?}",
        byok_resp.error
    );

    // 2. Live MCP `translate_page` executes against the configured WebPageTranslationEngine.
    let active_tab_id = session
        .async_orchestrator()
        .active_tab_id()
        .expect("active async tab");
    session.async_orchestrator().for_each_tab_engine(|engine| {
        engine.with_inner(|inner| {
            inner.load_html(
                "https://hola.example/doc",
                "<html><body><h1>Hola mundo</h1><p>Buenos dias</p></body></html>",
            );
        });
    });
    let translate_req = format!(
        r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"translate_page","arguments":{{"target_language":"en"}},"trust":"user_direct","tab_id":{}}}}}"#,
        active_tab_id.0
    );
    let translate_resp = session
        .dispatch_mcp_json_sync(&dispatcher, &translate_req)
        .expect("host should handle translate_page")
        .expect("translate_page should return response");
    assert!(
        translate_resp.error.is_none(),
        "translate_page must succeed against wired WebPageTranslationEngine, got: {:?}",
        translate_resp.error
    );
    assert!(
        translator_calls.load(Ordering::SeqCst) >= 1,
        "live MCP translate_page must invoke the configured WebPageTranslationEngine"
    );

    // 3. Approved desktop terminal execution on async_orchestrator invokes the configured
    //    TerminalBackend rather than DisabledTerminalBackend.
    let term_result = session
        .async_orchestrator()
        .approve_and_run_terminal_command(
            active_tab_id,
            &TerminalCommandRequest::new("echo", vec!["hello".to_owned()], TrustLevel::UserDirect),
            HandoffResolution::Approved,
            ActorIdentity::Human,
        )
        .expect("approved terminal execution should use wired custom TerminalBackend");
    assert_eq!(term_result.stdout, "executed:echo");
    assert_eq!(terminal_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn update_settings_propagates_to_async_orchestrator_existing_tabs_and_new_tabs() {
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let session = app.into_live_session();

    // Update privacy & accessibility settings through BrowserApp::update_settings.
    {
        let mut guard = session.app().lock().expect("lock app");
        let mut updated = GranularSettingsModel::from_config(guard.config());
        updated.adblock_enabled = false;
        updated.font_scale = 1.5;
        updated.high_contrast_mode = true;
        updated.prefers_reduced_motion = true;
        updated.theme_preference = browser_core::ThemePreference::Dark;
        guard
            .update_settings(updated)
            .expect("update_settings should succeed");
    }

    let async_orch = session.async_orchestrator();
    let expected_sandbox_policy = {
        let guard = session.app().lock().expect("lock app");
        *guard.orchestrator().sandbox_policy()
    };
    assert_eq!(
        async_orch.sandbox_policy(),
        expected_sandbox_policy,
        "sandbox policy must stay synchronized on async_orchestrator"
    );

    // Existing async tab engine receives updated adblock, viewport font_scale, and media prefs.
    let mut checked_existing = 0usize;
    async_orch.for_each_tab_engine(|engine| {
        engine.with_inner(|inner| {
            checked_existing += 1;
            assert!(
                !inner.adblock_enabled(),
                "existing async tab must observe adblock_enabled = false"
            );
            let metrics = inner.viewport_metrics();
            assert!(
                (metrics.font_scale - 1.5).abs() < f32::EPSILON,
                "existing async tab must observe updated font_scale 1.5, got {}",
                metrics.font_scale
            );
            let media = inner.media_query_context();
            assert_eq!(media.prefers_color_scheme, PreferredColorScheme::Dark);
            assert_eq!(media.prefers_contrast, PreferredContrast::More);
            assert_eq!(media.prefers_reduced_motion, PreferredReducedMotion::Reduce);
        });
    });
    assert!(
        checked_existing >= 1,
        "expected at least one existing async tab"
    );

    // Newly created async tabs from the factory also receive all updated settings.
    let new_tab_id = TabId(99);
    async_orch
        .register_tab(new_tab_id, StoragePartitionId("session:tab-99".to_owned()))
        .expect("register new async tab");
    let new_engine = async_orch.factory().create_engine(new_tab_id.0);
    new_engine.with_inner(|inner| {
        assert!(!inner.adblock_enabled());
        let metrics = inner.viewport_metrics();
        assert!((metrics.font_scale - 1.5).abs() < f32::EPSILON);
        let media = inner.media_query_context();
        assert_eq!(media.prefers_color_scheme, PreferredColorScheme::Dark);
        assert_eq!(media.prefers_contrast, PreferredContrast::More);
        assert_eq!(media.prefers_reduced_motion, PreferredReducedMotion::Reduce);
    });
}

#[cfg(feature = "js")]
#[test]
fn desktop_js_worker_executable_forwards_to_async_factory() {
    let temp_dir = std::env::temp_dir().join(format!(
        "rust-browser-live-session-js-worker-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let worker_path = temp_dir.join("dummy-worker");
    std::fs::write(&worker_path, b"placeholder").expect("write dummy worker");

    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    )
    .with_js_worker_executable(worker_path.clone());
    let session = app.into_live_session();

    assert_eq!(
        session
            .async_orchestrator()
            .factory()
            .js_worker_executable(),
        Some(worker_path.as_path())
    );

    let _ = std::fs::remove_file(&worker_path);
    let _ = std::fs::remove_dir(&temp_dir);
}
