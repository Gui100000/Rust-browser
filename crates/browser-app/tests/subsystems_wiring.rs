//! End-to-end integration tests for the Pure-Rust subsystems wired into [`BrowserApp`]:
//! 1. Granular Pre-Authorization, Risk Safety Prompts, & Zeroizing OAuth/Cookie Vault
//! 2. Live AI Inspector, Multi-Agent Bridge, & Step-by-Step Rollback
//! 3. Segmented Action Log Viewer, Error Analysis, Deletion & JSON/NDJSON Export/Import
//! 4. Functional & Visual Site Description, Web Page Translation, Bidirectional Format Conversion,
//!    and Granular Screenshot/Video Capture.

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeMessageRequest, HumanInterventionAction, McpServerInterface,
    McpToolCall, ParticipantDescriptor, ParticipantRole, RollbackError,
};
use browser_app::{
    ActionLogCommandOutcome, AiInspectorExecutionOutcome, AppHostTarget, BrowserApp,
    PreAuthRequest, PreAuthResolutionOutcome,
};
use browser_core::action_log::{
    ActionActorSegment, ActionLogFileFormat, ActionLogFilter, ActionOutcome, ActionSeverity,
    BrowserActionLogEntry, ImportMode,
};
use browser_core::authorization::{
    ActionRiskLevel, AuthorizedCookieMetadata, CookieSameSite, OAuthClientRegistration,
    PreAuthorizationDecision, SecretCookieValue, SecretOAuthClientSecret,
};
use browser_core::{
    ActionSensitivity, BrowserConfig, CoreError, ExecutionMode, TabManager, TrustLevel,
    VaultAccessOutcome, ViewportSize,
};
use browser_ui::action_log_ui::ActionLogCommand;
use browser_ui::ai_inspector::{AgentActivityKind, AiInspectorCommand};
use browser_ui::safety_prompt::PreAuthDecisionCommand;
use browser_ui::{SafeAreaInsets, ViewportOrientation as UiOrientation};
use file_normalizer::converter::{
    ConversionError, ConversionRequest, ConversionRoute, DeviceClass, MediaFormat,
};
use media_describer::site_description::SiteDescriptionAudience;
use web_engine::capture::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureQuality,
    GranularScreenshotRequest, GranularVideoRequest, HumanZoomRegion,
    ViewportOrientation as CaptureOrientation,
};
use web_engine::recorder::VideoContainerFormat;
use web_engine::translation::TranslationAudience;

fn desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    )
}

#[test]
fn pre_auth_risk_prompt_grants_reuse_expiry_and_oauth_vault_wiring() {
    let mut app = desktop_app();

    // 1. Evaluate agent form submission -> opens SafetyPromptModel with PreAuthRiskDetails.
    let req = PreAuthRequest::new(
        "https://shop.example",
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
        "Submit order checkout form on shop.example",
    )
    .with_actor("planner-agent-1")
    .with_taint_source("dom:form#checkout")
    .with_allow_times_count(2);

    let decision = app
        .evaluate_agent_action_pre_auth(req.clone())
        .expect("pre-auth evaluation should succeed");
    assert!(matches!(
        decision,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    let details = app
        .pending_pre_auth_details()
        .expect("active safety prompt should expose PreAuthRiskDetails");
    assert_eq!(details.origin, "https://shop.example");
    assert_eq!(details.action_kind, "form.submit");
    assert_eq!(details.risk_level, ActionRiskLevel::High);
    assert_eq!(details.risk_score + details.trust_score, 100);
    assert_eq!(details.default_allow_times_count, 2);

    // 2. Non-UserDirect resolution must fail closed without dismissing prompt or minting grant.
    for bad_trust in [
        TrustLevel::ExternalToolOutput,
        TrustLevel::UntrustedWebContent,
        TrustLevel::TrustedSystem,
    ] {
        let err = app
            .resolve_pre_auth_decision(
                PreAuthDecisionCommand::AllowPermanently,
                bad_trust,
                "attempted escalation",
            )
            .expect_err("non-UserDirect pre-auth resolution must fail closed");
        assert!(matches!(err, CoreError::TaintBlocked(_)));
        assert!(app.pending_pre_auth_details().is_some());
    }

    // 3. Deny dismisses prompt and records redacted audit + action log entries.
    let denied = app
        .resolve_pre_auth_decision(
            PreAuthDecisionCommand::Deny,
            TrustLevel::UserDirect,
            "Not ready to submit token=sk-secret1234567890",
        )
        .expect("UserDirect deny should succeed");
    assert!(matches!(denied, PreAuthResolutionOutcome::Denied { .. }));
    assert!(app.pending_pre_auth_details().is_none());
    assert!(
        app.audit_sink()
            .snapshot()
            .iter()
            .all(|r| !r.summary.contains("sk-secret1234567890"))
    );

    // 4. AllowOnce: permits exactly one reuse, then requires fresh approval.
    let _ = app
        .evaluate_agent_action_pre_auth(req.clone())
        .expect("re-evaluation opens prompt");
    let once = app
        .resolve_pre_auth_decision(
            PreAuthDecisionCommand::AllowOnce,
            TrustLevel::UserDirect,
            "Approve single submission",
        )
        .expect("AllowOnce should mint grant");
    let once_grant_id = match once {
        PreAuthResolutionOutcome::Granted { grant } => grant.grant_id,
        PreAuthResolutionOutcome::Denied { .. } => panic!("expected grant"),
    };
    assert_eq!(
        app.evaluate_agent_action_pre_auth(req.clone())
            .expect("first consume"),
        PreAuthorizationDecision::Allowed {
            grant_id: once_grant_id,
            remaining_uses: Some(0),
        }
    );
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone())
            .expect("second consume must re-prompt"),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 5. AllowTimes(2): decrements 2 -> 1 -> 0 -> re-prompt.
    let _ = app
        .resolve_pre_auth_decision(
            PreAuthDecisionCommand::AllowTimes(2),
            TrustLevel::UserDirect,
            "Allow two retries",
        )
        .expect("AllowTimes(2) should mint grant");
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone()).unwrap(),
        PreAuthorizationDecision::Allowed {
            remaining_uses: Some(1),
            ..
        }
    ));
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone()).unwrap(),
        PreAuthorizationDecision::Allowed {
            remaining_uses: Some(0),
            ..
        }
    ));
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone()).unwrap(),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 6. AllowForSession: valid across repeated calls, expires on rotate_session().
    let _ = app
        .resolve_pre_auth_decision(
            PreAuthDecisionCommand::AllowForSession,
            TrustLevel::UserDirect,
            "Allow for current session",
        )
        .expect("AllowForSession should mint grant");
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone()).unwrap(),
        PreAuthorizationDecision::Allowed {
            remaining_uses: None,
            ..
        }
    ));
    let _ = app.rotate_session();
    assert!(matches!(
        app.evaluate_agent_action_pre_auth(req.clone()).unwrap(),
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));

    // 7. AllowPermanently + ZeroizingOAuthCookieVault bound cookie + revocation.
    let perm_grant_id = match app
        .resolve_pre_auth_decision(
            PreAuthDecisionCommand::AllowPermanently,
            TrustLevel::UserDirect,
            "Trusted recurring workflow",
        )
        .expect("AllowPermanently should mint grant")
    {
        PreAuthResolutionOutcome::Granted { grant } => grant.grant_id,
        PreAuthResolutionOutcome::Denied { .. } => panic!("expected permanent grant"),
    };

    let oauth_reg = OAuthClientRegistration::new(
        "github-agent",
        "client-id-123",
        "https://github.com/login/oauth/authorize",
        "https://github.com/login/oauth/access_token",
        "http://127.0.0.1:8787/callback",
        vec!["read:user".to_owned()],
    )
    .expect("valid OAuth registration");
    let secret = SecretOAuthClientSecret::new("oauth-super-secret").expect("valid secret");
    assert!(matches!(
        app.register_oauth_client(TrustLevel::UserDirect, oauth_reg, secret)
            .expect("UserDirect OAuth registration should succeed"),
        VaultAccessOutcome::Allowed(())
    ));
    assert_eq!(app.list_oauth_clients().expect("list clients").len(), 1);

    let cookie_meta = AuthorizedCookieMetadata {
        cookie_id: "shop-session-cookie".to_owned(),
        domain: "shop.example".to_owned(),
        path: "/".to_owned(),
        name: "__Host-agent_session".to_owned(),
        http_only: true,
        secure: true,
        same_site: CookieSameSite::Strict,
        expires_epoch_secs: None,
        bound_grant_id: perm_grant_id.clone(),
    };
    let cookie_val = SecretCookieValue::new("cookie-secret-val").expect("valid cookie");
    assert!(matches!(
        app.store_authorized_cookie(TrustLevel::UserDirect, cookie_meta, cookie_val)
            .expect("store cookie"),
        VaultAccessOutcome::Allowed(())
    ));

    // Accessible under UserDirect while grant is active, denied for UntrustedWebContent.
    assert!(matches!(
        app.get_authorized_cookie_if_grant_active(TrustLevel::UserDirect, "shop-session-cookie")
            .expect("active grant allows cookie read"),
        VaultAccessOutcome::Allowed(Some(_))
    ));
    assert!(matches!(
        app.get_authorized_cookie_if_grant_active(
            TrustLevel::UntrustedWebContent,
            "shop-session-cookie"
        ),
        Err(CoreError::TaintBlocked(_))
    ));

    // Revoking the grant revokes bound cookies as well.
    assert!(
        app.revoke_pre_authorization(&perm_grant_id)
            .expect("revoke")
    );
    assert!(
        app.list_authorized_cookies()
            .expect("list cookies")
            .is_empty()
    );
    assert!(!app.action_log_store().is_empty());
}

#[test]
fn ai_inspector_multi_agent_bridge_and_step_by_step_rollback_wiring() {
    let mut app = desktop_app();
    let tab_id = app.tabs().active_tab().expect("initial tab").id;
    let channel = BridgeChannelId::new("checkout-collab");

    // 1. Register participants across Human, AiAgent, and NonAgenticLlm.
    app.bridge_register_participant(ParticipantDescriptor::new(
        "human-1",
        ParticipantRole::Human,
        "Local Operator",
        TrustLevel::UserDirect,
        vec!["*".to_owned()],
    ))
    .expect("register human");
    app.bridge_register_participant(ParticipantDescriptor::new(
        "agent-1",
        ParticipantRole::AiAgent,
        "Checkout Agent",
        TrustLevel::ExternalToolOutput,
        vec!["navigate".to_owned(), "summarize".to_owned()],
    ))
    .expect("register agent");
    app.bridge_register_participant(ParticipantDescriptor::new(
        "llm-1",
        ParticipantRole::NonAgenticLlm,
        "Summarizer LLM",
        TrustLevel::ExternalToolOutput,
        vec!["summarize".to_owned()],
    ))
    .expect("register non-agentic LLM");

    // 2. Send a bridge message -> appears in inspect_stream and AI Inspector UI.
    let msg = app
        .bridge_send_message(BridgeMessageRequest::new(
            channel.clone(),
            "agent-1",
            Some("llm-1".to_owned()),
            "Summarize cart items",
            "Cart has 2 Rust books",
            TrustLevel::ExternalToolOutput,
        ))
        .expect("bridge message should send");
    assert_eq!(msg.sequence_id, 1);

    let live = app.bridge_inspect_stream(0, 10);
    assert_eq!(live.messages.len(), 1);
    assert_eq!(
        app.ui().ai_inspector().multi_agent_bridge_entries().len(),
        1
    );

    // 3. Enforce UserDirect + non-empty reason on bridge_human_intervene.
    assert!(matches!(
        app.bridge_human_intervene(
            &channel,
            HumanInterventionAction::PauseChannel,
            TrustLevel::ExternalToolOutput,
            "agent trying to pause",
        ),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        app.bridge_human_intervene(
            &channel,
            HumanInterventionAction::PauseChannel,
            TrustLevel::UserDirect,
            "   ",
        ),
        Err(AgentError::Rollback(RollbackError::EmptyReason))
    ));

    // 4. Execute AiInspectorCommands: Pause, Redact, InjectDirective, Resume.
    let pause_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::PauseAgent {
                reason: "Reviewing cart before submit".to_owned(),
            },
            tab_id,
            Some(&channel),
            TrustLevel::UserDirect,
        )
        .expect("pause command");
    assert!(matches!(
        pause_out,
        AiInspectorExecutionOutcome::Paused { .. }
    ));
    assert!(app.ui().ai_inspector().is_paused);

    let redact_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::RedactEntry {
                entry_id: msg.sequence_id,
            },
            tab_id,
            Some(&channel),
            TrustLevel::UserDirect,
        )
        .expect("redact command");
    assert!(matches!(
        redact_out,
        AiInspectorExecutionOutcome::Redacted { entry_id: 1, .. }
    ));
    assert!(app.ui().ai_inspector().activity_stream[0].redacted);

    let directive_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::InjectDirective {
                directive: "Use standard shipping only".to_owned(),
            },
            tab_id,
            Some(&channel),
            TrustLevel::UserDirect,
        )
        .expect("inject directive command");
    assert!(matches!(
        directive_out,
        AiInspectorExecutionOutcome::DirectiveInjected { .. }
    ));

    let resume_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::ResumeAgent,
            tab_id,
            Some(&channel),
            TrustLevel::UserDirect,
        )
        .expect("resume command");
    assert!(matches!(
        resume_out,
        AiInspectorExecutionOutcome::Resumed { .. }
    ));
    assert!(!app.ui().ai_inspector().is_paused);

    // 5. Record 3 mutating agent navigation checkpoints, sync to inspector, and roll back.
    for url in [
        "https://shop.example/step1",
        "https://shop.example/step2",
        "https://shop.example/step3",
    ] {
        app.orchestrator_mut()
            .handle_tool_call(
                McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab_id),
            )
            .expect("navigation creates checkpoint");
    }

    let cp_count = app
        .sync_ai_inspector_checkpoints(tab_id)
        .expect("sync checkpoints");
    assert_eq!(cp_count, 3);
    let checkpoints = app
        .list_action_checkpoints(tab_id)
        .expect("list checkpoints");
    assert_eq!(checkpoints.len(), 3);
    let first_cp_id = checkpoints[0].id;

    // Non-UserDirect rollback & empty reason fail closed.
    assert!(matches!(
        app.rollback_agent_steps(
            tab_id,
            1,
            "agent self-rollback",
            TrustLevel::ExternalToolOutput
        ),
        Err(AgentError::TaintDenied(_))
    ));
    assert!(matches!(
        app.rollback_agent_steps(tab_id, 1, "   ", TrustLevel::UserDirect),
        Err(AgentError::Rollback(RollbackError::EmptyReason))
    ));

    // 1-step rollback via AiInspectorCommand::RollbackAgentSteps.
    let rb_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::RollbackAgentSteps {
                steps: 1,
                reason: "Undo accidental step 3 navigation".to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        )
        .expect("1-step rollback should succeed");
    match rb_out {
        AiInspectorExecutionOutcome::RolledBack { receipt } => {
            assert_eq!(receipt.rolled_back_steps, 1);
            assert_eq!(receipt.target_url, "https://shop.example/step2");
        }
        other => panic!("expected RolledBack, got {other:?}"),
    }
    assert_eq!(app.ui().ai_inspector().checkpoints.len(), 2);

    // Restore to checkpoint 1 via AiInspectorCommand::RestoreCheckpoint.
    let restore_out = app
        .handle_ai_inspector_command(
            AiInspectorCommand::RestoreCheckpoint {
                checkpoint_id: first_cp_id.0,
                reason: "Return cleanly to step 1 baseline".to_owned(),
            },
            tab_id,
            None,
            TrustLevel::UserDirect,
        )
        .expect("restore checkpoint should succeed");
    match restore_out {
        AiInspectorExecutionOutcome::CheckpointRestored { receipt } => {
            assert_eq!(receipt.rolled_back_steps, 1);
            assert_eq!(receipt.target_url, "https://shop.example/step1");
        }
        other => panic!("expected CheckpointRestored, got {other:?}"),
    }

    assert!(
        app.ui()
            .ai_inspector()
            .activity_stream
            .iter()
            .any(|e| e.kind == AgentActivityKind::RollbackExecuted)
    );
    assert!(
        app.query_action_logs(&ActionLogFilter::all().with_outcome(ActionOutcome::RolledBack))
            .len()
            >= 2
    );
}

#[test]
fn segmented_action_log_filtering_analysis_deletion_and_export_import() {
    let mut app = desktop_app();

    let e_human = app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened https://www.rust-lang.org",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    let e_agent = app.record_action_log(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "form.submit",
            "Blocked untrusted submit api_key=sk-secret99999999",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_error_code("TAINT_DENIED"),
    );
    let e_llm = app.record_action_log(BrowserActionLogEntry::new(
        ActionActorSegment::NonAgenticLlm,
        "summarize",
        "Summarized documentation page",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    // Secret redaction + actor segmentation in store and UI viewer.
    assert!(!e_agent.summary.contains("sk-secret99999999"));
    assert_eq!(
        app.query_action_logs_by_segment(ActionActorSegment::Human)
            .len(),
        1
    );
    assert_eq!(
        app.query_action_logs_by_segment(ActionActorSegment::AiAgent)
            .len(),
        1
    );
    assert_eq!(
        app.query_action_logs_by_segment(ActionActorSegment::NonAgenticLlm)
            .len(),
        1
    );

    app.sync_action_log_viewer();
    let viewer = app.ui().action_log_viewer();
    assert_eq!(viewer.segment_count(ActionActorSegment::Human), 1);
    assert_eq!(viewer.segment_count(ActionActorSegment::AiAgent), 1);
    assert_eq!(viewer.segment_count(ActionActorSegment::NonAgenticLlm), 1);
    assert!(viewer.error_analysis_badge().contains("denial"));

    // Automated error-detection analysis.
    let report = app.analyze_action_logs();
    assert_eq!(report.total_entries_analyzed, 3);
    assert_eq!(report.policy_denial_count, 1);
    assert!(!report.findings.is_empty());

    // Export JSON and NDJSON via ActionLogCommand.
    let json_payload = match app
        .handle_action_log_command(ActionLogCommand::Export {
            format: ActionLogFileFormat::Json,
            filter: ActionLogFilter::all(),
        })
        .expect("JSON export")
    {
        ActionLogCommandOutcome::Exported { payload, .. } => payload,
        other => panic!("expected Exported, got {other:?}"),
    };
    assert!(!json_payload.contains("sk-secret99999999"));

    let ndjson_payload = match app
        .handle_action_log_command(ActionLogCommand::Export {
            format: ActionLogFileFormat::Ndjson,
            filter: ActionLogFilter::all(),
        })
        .expect("NDJSON export")
    {
        ActionLogCommandOutcome::Exported { payload, .. } => payload,
        other => panic!("expected Exported, got {other:?}"),
    };
    assert_eq!(ndjson_payload.lines().count(), 3);

    // Partial deletion by IDs, by filter, and full clear_all.
    assert_eq!(app.delete_action_logs_by_ids(&[e_human.entry_id]), 1);
    assert_eq!(app.action_log_store().len(), 2);
    assert_eq!(
        app.delete_action_logs_by_filter(
            &ActionLogFilter::all().with_segment(ActionActorSegment::NonAgenticLlm)
        ),
        1
    );
    assert_eq!(app.action_log_store().len(), 1);
    assert_eq!(app.clear_all_action_logs(), 1);
    assert!(app.action_log_store().is_empty());
    app.sync_action_log_viewer();
    assert!(app.ui().action_log_viewer().entries.is_empty());

    // Compliance AuditSink must still retain erasure audit entries after clear_all.
    assert!(!app.audit_sink().snapshot().is_empty());

    // Import back via JSON (Replace) and NDJSON (Append).
    let imported_json = app
        .handle_action_log_command(ActionLogCommand::Import {
            format: ActionLogFileFormat::Json,
            payload: json_payload,
            mode: ImportMode::Replace,
        })
        .expect("JSON import");
    match imported_json {
        ActionLogCommandOutcome::Imported { report, .. } => {
            assert_eq!(report.imported_count, 3);
        }
        other => panic!("expected Imported, got {other:?}"),
    }
    app.sync_action_log_viewer();
    assert_eq!(app.ui().action_log_viewer().entries.len(), 3);
    assert_eq!(e_llm.segment, ActionActorSegment::NonAgenticLlm);

    let imported_ndjson = app
        .import_action_logs(
            ActionLogFileFormat::Ndjson,
            &ndjson_payload,
            ImportMode::Append,
        )
        .expect("NDJSON import");
    assert_eq!(imported_ndjson.imported_count, 3);
    assert_eq!(app.action_log_store().len(), 6);
}

#[test]
fn site_description_translation_conversion_and_granular_capture_wiring() {
    let mut app = desktop_app();

    // Load a sample page into PureRustWebEngine.
    app.web_engine_mut().load_html(
        "https://shop.example/fr",
        r#"<html lang="fr"><head><title>Boutique Rust</title></head>
            <body>
                <header><nav><a href="/home">Accueil</a></nav></header>
                <main>
                    <h1>Bonjour</h1>
                    <p>Bienvenue dans la boutique</p>
                    <button id="buy">Acheter</button>
                </main>
            </body></html>"#,
    );

    // 1. Functional & Visual Site Description across all three audiences.
    let human_desc = app.describe_current_page(SiteDescriptionAudience::Human);
    let agent_desc = app.describe_current_page(SiteDescriptionAudience::AiAgent);
    let llm_desc = app.describe_current_page(SiteDescriptionAudience::NonAgenticLlm);
    assert!(!human_desc.rendered_text.is_empty());
    assert!(!agent_desc.rendered_text.is_empty());
    assert!(!llm_desc.rendered_text.is_empty());
    assert_eq!(human_desc.audience, SiteDescriptionAudience::Human);
    assert_eq!(agent_desc.audience, SiteDescriptionAudience::AiAgent);
    assert_eq!(llm_desc.audience, SiteDescriptionAudience::NonAgenticLlm);

    // 2. Web Page Translation Engine: exact English ("en") for AI agents, BCP-47 for humans.
    let agent_tr = app
        .translate_current_page(TranslationAudience::AiAgent, "de", Some("fr"))
        .expect("AI agent translation should succeed");
    assert_eq!(agent_tr.target_language.as_str(), "en");
    assert!(!agent_tr.cache_hit);

    let agent_tr_cached = app
        .translate_current_page_for_agent(Some("fr"))
        .expect("second agent translation hits cache");
    assert_eq!(agent_tr_cached.target_language.as_str(), "en");
    assert!(agent_tr_cached.cache_hit);

    let human_tr = app
        .translate_current_page(TranslationAudience::Human, "pt-br", Some("fr"))
        .expect("human BCP-47 translation should succeed");
    assert_eq!(human_tr.target_language.as_str(), "pt-BR");

    assert!(
        app.translate_current_page(TranslationAudience::Human, "bad lang!", None)
            .is_err()
    );

    // 3. Bidirectional Format Converter + DeviceClass mobile fail-closed policy.
    let md_req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        b"# Title\n\n```rust\n    let x = 1;\n```\n".to_vec(),
    );
    let md_res = app
        .convert_format(&md_req)
        .expect("Markdown -> Html conversion should succeed");
    assert_eq!(md_res.route, ConversionRoute::PureRustInProcess);
    let html_out = String::from_utf8(md_res.output_bytes).expect("UTF-8 HTML");
    assert!(html_out.contains("    let x = 1;"));

    let mut ext_req = ConversionRequest::new(
        MediaFormat::ExternalMedia("mp4".to_owned()),
        MediaFormat::PngFrameSequence,
        b"\x00\x00\x00\x18ftypmp42".to_vec(),
    );
    ext_req.device_class = DeviceClass::Desktop;

    // On Desktop host -> returns structured desktop converter fallback descriptor.
    let desktop_ext = app
        .convert_format(&ext_req)
        .expect("desktop external codec returns fallback route");
    assert!(matches!(
        desktop_ext.route,
        ConversionRoute::RequiresDesktopConverterFallback { .. }
    ));

    // On Mobile host -> fails closed even if caller passed DeviceClass::Desktop!
    let mobile_app = BrowserApp::new(
        AppHostTarget::Ios,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );
    assert_eq!(mobile_app.device_class(), DeviceClass::Phone);
    assert!(matches!(
        mobile_app.convert_format(&ext_req),
        Err(ConversionError::MobileFallbackDenied { .. })
    ));

    // 4. Granular Screenshot & Video Capture synced with browser_ui::ViewportOrientation.
    assert_eq!(app.layout().orientation, UiOrientation::Landscape);
    assert_eq!(app.capture_orientation(), CaptureOrientation::Landscape);

    app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
    assert_eq!(app.layout().orientation, UiOrientation::Portrait);
    assert_eq!(app.capture_orientation(), CaptureOrientation::Portrait);

    let default_shot = app
        .capture_viewport_screenshot()
        .expect("viewport screenshot should succeed");
    assert_eq!(default_shot.orientation, CaptureOrientation::Portrait);
    assert!(default_shot.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let zoomed_req = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Desktop)
        .with_orientation(CaptureOrientation::Landscape)
        .with_aspect_ratio(AspectRatioPreset::Ratio16x9)
        .with_dimensions(640, 360)
        .with_quality(CaptureQuality::High)
        .with_crop(CaptureCropSpec::HumanPreset(HumanZoomRegion::TopLeft))
        .with_zoom_scale(2);
    let zoomed_shot = app
        .capture_granular_screenshot(&zoomed_req)
        .expect("zoomed granular screenshot should succeed");
    assert_eq!(zoomed_shot.zoom_scale, 2);
    assert!(zoomed_shot.applied_crop.width > 0);
    assert!(zoomed_shot.applied_crop.height > 0);
    assert!(zoomed_shot.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let video_req = GranularVideoRequest::for_device(CaptureDeviceProfile::Desktop)
        .with_orientation(CaptureOrientation::Landscape)
        .with_aspect_ratio(AspectRatioPreset::Ratio16x9)
        .with_dimensions(320, 180)
        .with_fps(15)
        .with_format(VideoContainerFormat::PngFrameSequence);
    let geom = app
        .start_granular_video_recording(video_req)
        .expect("start video recording");
    assert_eq!(geom.viewport.width, 320);
    assert_eq!(geom.viewport.height, 180);
    let _ = app.record_granular_video_frame(0).expect("record frame 0");
    let _ = app
        .record_granular_video_frame(100)
        .expect("record frame 1");
    let recording = app
        .stop_granular_video_recording()
        .expect("stop video recording");
    assert!(!recording.container_bytes.is_empty());
    let frames = app
        .extract_media_frames(&MediaFormat::PngFrameSequence, &recording.container_bytes)
        .expect("extract frames via BidirectionalFormatConverter");
    assert!(!frames.is_empty());
}

#[test]
fn browser_app_http_fetcher_forwards_midflight_cancellation_through_engine() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};
    use web_engine::net::FetchCancellation;
    use web_engine::{
        EngineNavigationPolicy, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse,
        HttpResponseMetadata, PureRustWebEngine,
    };

    struct CancellableProbeFetcher {
        cancellable_calls: AtomicUsize,
        wait_for_cancel: bool,
        entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    }

    impl HttpFetcher for CancellableProbeFetcher {
        fn fetch(&self, _request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            panic!("BrowserApp must forward fetch_cancellable without falling back to fetch");
        }

        fn fetch_cancellable(
            &self,
            request: &HttpRequest,
            cancellation: &FetchCancellation,
        ) -> Result<HttpResponse, HttpFetchError> {
            self.cancellable_calls.fetch_add(1, Ordering::SeqCst);
            if let Some(tx) = self.entered_tx.lock().expect("lock entered_tx").take() {
                let _ = tx.send(());
            }
            if self.wait_for_cancel {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !cancellation.is_cancelled() {
                    if Instant::now() >= deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                if cancellation.is_cancelled() {
                    return Err(HttpFetchError::Cancelled {
                        redacted_url: request.url.clone(),
                    });
                }
            }
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::from([(
                        "content-type".to_owned(),
                        "text/html; charset=utf-8".to_owned(),
                    )]),
                ),
                body: b"<html><head><title>Cancellable</title></head><body>OK</body></html>"
                    .to_vec(),
            })
        }
    }

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    );

    // 1. Verify BrowserApp's attached Arc<dyn HttpFetcher> forwards fetch_cancellable directly
    //    into PureRustWebEngine (no private ArcHttpFetcher dropping fetch_cancellable).
    let immediate_probe = Arc::new(CancellableProbeFetcher {
        cancellable_calls: AtomicUsize::new(0),
        wait_for_cancel: false,
        entered_tx: Mutex::new(None),
    });
    let immediate_dyn: Arc<dyn HttpFetcher> = immediate_probe.clone();
    app.with_http_fetcher(immediate_dyn);

    let meta = app
        .orchestrator_mut()
        .engine_mut()
        .fetch_and_load_url("https://example.com/cancellable-probe")
        .expect("fetch_and_load_url must invoke fetch_cancellable on boxed Arc<dyn HttpFetcher>");
    assert_eq!(
        meta.response.final_url,
        "https://example.com/cancellable-probe"
    );
    assert!(
        immediate_probe.cancellable_calls.load(Ordering::SeqCst) >= 1,
        "expected fetch_cancellable to be called on attached Arc<dyn HttpFetcher>"
    );

    // 2. Verify mid-flight FetchCancellation propagates through app.http_fetcher() and
    //    PureRustWebEngine::fetch_remote_document_cancellable.
    let (entered_tx, entered_rx) = mpsc::channel();
    let blocking_probe: Arc<dyn HttpFetcher> = Arc::new(CancellableProbeFetcher {
        cancellable_calls: AtomicUsize::new(0),
        wait_for_cancel: true,
        entered_tx: Mutex::new(Some(entered_tx)),
    });
    app.with_http_fetcher(blocking_probe);

    let attached = app
        .http_fetcher()
        .expect("BrowserApp should expose attached Arc<dyn HttpFetcher>");
    let cancel = FetchCancellation::new();
    let cancel_trigger = cancel.clone();
    let canceller = thread::spawn(move || {
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("mid-flight fetch_cancellable entered");
        cancel_trigger.cancel();
    });

    let err = PureRustWebEngine::fetch_remote_document_cancellable(
        attached.as_ref(),
        &EngineNavigationPolicy::default(),
        "https://example.com/midflight-cancel",
        &cancel,
    )
    .expect_err("mid-flight cancel through BrowserApp Arc<dyn HttpFetcher> must abort");
    assert!(
        err.to_string().contains("cancelled"),
        "expected cancelled error, got {err}"
    );
    canceller.join().expect("canceller thread");
}

#[test]
fn mobile_host_device_class_preserves_tablet_on_landscape_rotation_and_never_exposes_desktop() {
    use browser_core::DeviceFormFactor;

    for host in [AppHostTarget::Android, AppHostTarget::Ios] {
        // 1. Portrait tablet (820x1180) rotated to landscape (1180x820) remains DeviceClass::Tablet.
        let mut tablet_app = BrowserApp::new(
            host,
            BrowserConfig::default(),
            ViewportSize::new(820, 1180, 2.0),
        );
        assert_eq!(tablet_app.layout().form_factor, DeviceFormFactor::Tablet);
        assert_eq!(tablet_app.device_class(), DeviceClass::Tablet);

        tablet_app
            .handle_viewport_resize(ViewportSize::new(1180, 820, 2.0), SafeAreaInsets::default());
        assert_eq!(tablet_app.layout().form_factor, DeviceFormFactor::Tablet);
        assert_eq!(tablet_app.device_class(), DeviceClass::Tablet);

        // 2. Very large mobile tablet (1366x1024) maps Desktop form_factor fail-closed to Tablet
        //    (never exposing DeviceClass::Desktop on Android/iOS).
        tablet_app.handle_viewport_resize(
            ViewportSize::new(1366, 1024, 2.0),
            SafeAreaInsets::default(),
        );
        assert_eq!(tablet_app.layout().form_factor, DeviceFormFactor::Desktop);
        assert_eq!(tablet_app.device_class(), DeviceClass::Tablet);

        // 3. Portrait phone (390x844) rotated to landscape (844x390) remains DeviceClass::Phone.
        let mut phone_app = BrowserApp::new(
            host,
            BrowserConfig::default(),
            ViewportSize::new(390, 844, 3.0),
        );
        assert_eq!(phone_app.layout().form_factor, DeviceFormFactor::Phone);
        assert_eq!(phone_app.device_class(), DeviceClass::Phone);

        phone_app
            .handle_viewport_resize(ViewportSize::new(844, 390, 3.0), SafeAreaInsets::default());
        assert_eq!(phone_app.layout().form_factor, DeviceFormFactor::Phone);
        assert_eq!(phone_app.device_class(), DeviceClass::Phone);
    }

    // 4. Desktop host at 1440x900 remains DeviceClass::Desktop.
    let desktop_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(desktop_app.layout().form_factor, DeviceFormFactor::Desktop);
    assert_eq!(desktop_app.device_class(), DeviceClass::Desktop);
}
