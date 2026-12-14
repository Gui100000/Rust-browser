//! End-to-end integration tests verifying all 5 newly merged user-approved features wired into
//! `BrowserApp` and `HeadlessUiShell`:
//! 1. Per-Tab Dual/Secondary Browser Context (default ON) (`PR #161`, `#166`, `#168`)
//! 2. Bidirectional 1,000-Char Authorization Messages (`PR #161`, `#166`, `#168`)
//! 3. Multi-Agent Text Chat Controls Inspection (`PR #162`)
//! 4. Agent Translation Flexibility (`PR #163`)
//! 5. Exact Copy/Selection + Non-Rendering Char Markers + Auto-Export > 10,000 Chars (`PR #163`)

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_mcp::{
    AgentError, BridgeChannelId, BridgeError, BridgeMessageRequest, MAX_BRIDGE_CHAT_MESSAGE_CHARS,
    McpServerInterface, McpToolCall, ParticipantDescriptor, ParticipantRole,
};
use browser_app::{AppHostTarget, BrowserApp, PreAuthRequest};
use browser_core::{
    ActionSensitivity, AuthorizationRequest, BrowserConfig, ControlMode, HandoffState,
    HumanAuthorizationDecision, MAX_AUTH_MESSAGE_CHARS, PreAuthorizationDecision,
    SelectiveCopyItem, TabContextMode, TabManager, TrustLevel, ViewportSize,
};
use browser_ui::{
    DUAL_ISOLATED_BADGE_LABEL, PreAuthDecisionCommand, PreAuthDecisionWithMessage,
    TabContextCommand, UNIFIED_SHARED_BADGE_LABEL,
};
use file_normalizer::exact_copy::{AgentCopyPayload, ExactCopyExportConfig, ExactCopyScope};
use web_engine::translation::{
    AgentTranslationOverride, TranslationOverrideProvenance, TranslationTargetLanguage,
};
use web_engine::{DomNodeData, WebEngineError};

fn desktop_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
}

#[test]
fn per_tab_dual_context_lifecycle_ui_sync_commands_and_sandbox_invariants() {
    let mut app = desktop_app();
    let tab1 = app.tabs().active_tab().expect("initial tab exists").id;

    // 1. Default ON: DualIsolated on startup and synced to HeadlessUiShell::tab_context_panel.
    assert_eq!(
        app.active_tab_context_mode().expect("mode readable"),
        TabContextMode::DualIsolated
    );
    assert_eq!(app.ui().tab_context_panel().active_tab_id, Some(tab1));
    assert_eq!(
        app.ui().tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );
    assert_eq!(
        app.ui().tab_context_panel().active_mode_badge(),
        DUAL_ISOLATED_BADGE_LABEL
    );
    assert!(app.is_terminal_sandbox_required(tab1));
    assert!(app.is_hitl_terminal_promotion_required(tab1));

    // 2. Human editing of per-tab agent settings + fail-closed taint check.
    let err = app
        .set_agent_tab_setting(tab1, TrustLevel::UntrustedWebContent, "locale", "fr-FR")
        .expect_err("untrusted web content must not edit agent settings");
    assert!(matches!(err, AgentError::TaintDenied(_)));

    app.set_agent_tab_setting(tab1, TrustLevel::UserDirect, "locale", "en-US")
        .expect("human setting edit succeeds");
    app.set_agent_tab_setting(
        tab1,
        TrustLevel::UserDirect,
        "api_token",
        "Bearer super_secret_token_12345",
    )
    .expect("human setting edit with secret succeeds");

    let inspection = app
        .inspect_active_tab_context()
        .expect("inspection succeeds");
    assert_eq!(inspection.tab_id, tab1);
    assert_eq!(inspection.mode, TabContextMode::DualIsolated);
    assert!(inspection.is_dual_isolated);
    assert!(!inspection.secret_exposed);
    assert!(inspection.terminal_sandbox_required);
    assert!(inspection.hitl_terminal_promotion_required);
    assert_eq!(
        inspection
            .redacted_settings
            .get("locale")
            .map(String::as_str),
        Some("en-US")
    );
    assert!(
        !inspection
            .redacted_settings
            .get("api_token")
            .expect("api_token key present")
            .contains("super_secret_token_12345"),
        "secret values must be redacted in TabContextInspection"
    );
    assert_eq!(
        app.ui()
            .tab_context_panel()
            .active_context()
            .expect("panel context synced")
            .agent_profile()
            .settings
            .get("locale")
            .map(String::as_str),
        Some("en-US")
    );

    // 3. Selective Human -> Agent copy syncs into both orchestrator and UI panel.
    let copy_record = app
        .selective_copy_to_agent(
            tab1,
            TrustLevel::UserDirect,
            SelectiveCopyItem::CookiePartitionEntry {
                domain: "docs.rs".to_owned(),
                name: "theme".to_owned(),
                partition_id: "part-docs".to_owned(),
            },
        )
        .expect("selective copy succeeds");
    assert_eq!(copy_record.tab_id, tab1);
    assert_eq!(copy_record.item_kind, "cookie_partition_entry");
    assert_eq!(
        app.inspect_active_tab_context()
            .expect("inspection")
            .copied_cookies_count,
        1
    );
    assert_eq!(
        app.ui()
            .tab_context_panel()
            .active_context()
            .expect("synced context")
            .copy_audit_log()
            .len(),
        1
    );

    // 4. Opt-in UnifiedShared mode with explicit risk acknowledgment; terminal sandbox & HITL remain required.
    let ack = app
        .opt_in_unified_shared_tab_context(
            tab1,
            TrustLevel::UserDirect,
            "I accept shared browser context risks for tab 1",
        )
        .expect("opt-in succeeds");
    assert_eq!(
        ack.acknowledgment_note,
        "I accept shared browser context risks for tab 1"
    );
    assert_eq!(
        app.active_tab_context_mode().expect("mode"),
        TabContextMode::UnifiedShared
    );
    assert_eq!(
        app.ui().tab_context_panel().active_mode(),
        TabContextMode::UnifiedShared
    );
    assert_eq!(
        app.ui().tab_context_panel().active_mode_badge(),
        UNIFIED_SHARED_BADGE_LABEL
    );
    assert!(
        app.is_terminal_sandbox_required(tab1),
        "terminal sandbox must remain unconditionally required even in UnifiedShared"
    );
    assert!(
        app.is_hitl_terminal_promotion_required(tab1),
        "HITL terminal gate must remain unconditionally required even in UnifiedShared"
    );

    // 5. Open a second tab: defaults to DualIsolated, tab switch syncs panel model.
    let tab2 = app
        .open_tab("https://www.rust-lang.org")
        .expect("open second tab");
    assert_eq!(app.ui().tab_context_panel().active_tab_id, Some(tab2));
    assert_eq!(
        app.active_tab_context_mode().expect("tab2 mode"),
        TabContextMode::DualIsolated
    );
    assert_eq!(
        app.ui().tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );

    // Switch back to tab1 and route ShellActionCommand::TabContext via HeadlessUiShell.
    app.activate_tab(tab1).expect("activate tab1");
    assert_eq!(app.ui().tab_context_panel().active_tab_id, Some(tab1));
    assert_eq!(
        app.ui().tab_context_panel().active_mode(),
        TabContextMode::UnifiedShared
    );

    app.ui_mut()
        .push_tab_context_command(TabContextCommand::SetAgentSetting {
            tab_id: tab1,
            key: "theme".to_owned(),
            value: "dark".to_owned(),
        });
    app.ui_mut()
        .push_tab_context_command(TabContextCommand::RemoveAgentSetting {
            tab_id: tab1,
            key: "locale".to_owned(),
        });
    app.ui_mut()
        .push_tab_context_command(TabContextCommand::RestoreDualIsolated { tab_id: tab1 });
    app.drain_and_apply_shell_commands();

    let after_cmds = app.inspect_active_tab_context().expect("inspection");
    assert_eq!(after_cmds.mode, TabContextMode::DualIsolated);
    assert!(after_cmds.unified_risk_ack.is_none());
    assert_eq!(
        after_cmds
            .redacted_settings
            .get("theme")
            .map(String::as_str),
        Some("dark")
    );
    assert!(!after_cmds.redacted_settings.contains_key("locale"));
    assert_eq!(
        app.ui().tab_context_panel().active_mode(),
        TabContextMode::DualIsolated
    );
    assert!(app.ui().tab_context_panel().last_error.is_none());
}

#[test]
fn bidirectional_1000_char_authorization_messages_across_all_five_decisions_and_handoff() {
    let mut app = desktop_app();

    // 1. AuthorizationRequest with incoming agent_message (including bidi override stripped) surfaces on SafetyPromptModel.
    let auth_req = AuthorizationRequest::new(
        "https://shop.example",
        "form.submit",
        ActionSensitivity::FormSubmission,
        TrustLevel::ExternalToolOutput,
    )
    .with_actor("checkout-agent")
    .with_agent_message("Need approval to submit order\u{202E}; if denied I will save as draft.")
    .expect("valid agent message");

    let eval = app
        .evaluate_authorization_request(
            &auth_req,
            "Submit checkout form on shop.example",
            Some("dom:form#checkout".to_owned()),
            3,
        )
        .expect("evaluation succeeds");
    assert!(matches!(
        eval,
        PreAuthorizationDecision::RequiresHumanApproval { .. }
    ));
    let prompt = app
        .ui()
        .active_safety_prompt()
        .expect("safety prompt opened");
    assert_eq!(
        prompt.agent_message.as_deref(),
        Some("Need approval to submit order; if denied I will save as draft.")
    );

    // Reject non-human resolution fail-closed.
    let bad_payload = PreAuthDecisionWithMessage::new(
        PreAuthDecisionCommand::AllowOnce,
        Some("spoofed approval"),
    )
    .expect("valid payload");
    let denied_err = app
        .handle_pre_auth_decision_with_message(
            bad_payload,
            TrustLevel::UntrustedWebContent,
            "spoofed",
        )
        .expect_err("non-UserDirect must fail closed");
    assert!(matches!(denied_err, AgentError::TaintDenied(_)));

    // 2. Exercise all 5 decision variants with Human -> Agent messages via ShellActionCommand::PreAuthDecisionWithMessage.
    let variants = [
        (
            "action.deny",
            PreAuthDecisionCommand::Deny,
            "Please save as draft instead.",
            false,
        ),
        (
            "action.once",
            PreAuthDecisionCommand::AllowOnce,
            "Approved once for this checkout.",
            true,
        ),
        (
            "action.times",
            PreAuthDecisionCommand::AllowTimes(2),
            "Approved for 2 retries.",
            true,
        ),
        (
            "action.session",
            PreAuthDecisionCommand::AllowForSession,
            "Approved for this browsing session.",
            true,
        ),
        (
            "action.permanent",
            PreAuthDecisionCommand::AllowPermanently,
            "Always allow on trusted shop.example.",
            true,
        ),
    ];

    for (action_kind, decision, human_msg, expect_grant) in variants {
        let req = PreAuthRequest::new(
            "https://shop.example",
            action_kind,
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            format!("Execute {action_kind}"),
        )
        .with_actor("checkout-agent")
        .with_agent_message(format!("Agent context for {action_kind}"))
        .expect("valid agent message");
        let eval = app
            .evaluate_agent_action_pre_auth(req)
            .expect("pre-auth evaluation succeeds");
        assert!(matches!(
            eval,
            PreAuthorizationDecision::RequiresHumanApproval { .. }
        ));
        assert_eq!(
            app.ui()
                .active_safety_prompt()
                .and_then(|p| p.agent_message.as_deref()),
            Some(format!("Agent context for {action_kind}").as_str())
        );

        let queued = app
            .ui_mut()
            .resolve_pre_auth_prompt_with_message(decision, Some(human_msg))
            .expect("valid <=1000-char human message")
            .expect("prompt was open");
        assert_eq!(queued.decision, decision);
        assert_eq!(queued.human_message.as_deref(), Some(human_msg));

        app.drain_and_apply_shell_commands();
        assert!(app.ui().active_safety_prompt().is_none());

        // Verify grant state in PreAuthorizationStore for granted variants vs Deny.
        let followup = app
            .evaluate_agent_action_pre_auth(
                PreAuthRequest::new(
                    "https://shop.example",
                    action_kind,
                    ActionSensitivity::FormSubmission,
                    TrustLevel::ExternalToolOutput,
                    format!("Followup {action_kind}"),
                )
                .with_actor("checkout-agent"),
            )
            .expect("followup evaluation");
        if expect_grant {
            assert!(
                matches!(followup, PreAuthorizationDecision::Allowed { .. }),
                "variant {decision:?} must mint an active grant"
            );
        } else {
            assert!(
                matches!(
                    followup,
                    PreAuthorizationDecision::RequiresHumanApproval { .. }
                ),
                "Deny must not mint a grant"
            );
            // Dismiss the reopened prompt before next iteration.
            app.ui_mut().dismiss_safety_prompt();
        }
    }

    // 3. Reject > 1,000-char messages fail-closed.
    let over_limit = "x".repeat(MAX_AUTH_MESSAGE_CHARS + 1);
    assert!(
        PreAuthDecisionWithMessage::new(PreAuthDecisionCommand::AllowOnce, Some(&over_limit))
            .is_err()
    );

    // 4. HandoffTicket incoming agent_message surfaced onto SafetyPromptModel and resolved via resolve_handoff_with_response.
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let call = McpToolCall::navigate("https://docs.rs", TrustLevel::UntrustedWebContent)
        .with_agent_message(
            "Untrusted link requests navigation; approve or suggest another doc page.",
        );
    let err = app
        .orchestrator_mut()
        .handle_tool_call(call)
        .expect_err("untrusted navigation triggers handoff");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));

    let handoff_prompt = app
        .open_handoff_safety_prompt_for_active_tab()
        .expect("handoff prompt opened");
    assert_eq!(
        handoff_prompt.agent_message.as_deref(),
        Some("Untrusted link requests navigation; approve or suggest another doc page.")
    );

    let outcome = app
        .handle_pre_auth_decision_with_message(
            PreAuthDecisionWithMessage::new(
                PreAuthDecisionCommand::AllowOnce,
                Some("Approved once; only read the API summary."),
            )
            .expect("valid message"),
            TrustLevel::UserDirect,
            "Human approved handoff",
        )
        .expect("handoff resolution succeeds");
    let receipt = outcome.handoff_receipt.expect("handoff receipt returned");
    assert_eq!(receipt.decision, HumanAuthorizationDecision::AllowOnce);
    assert_eq!(
        receipt.human_message.as_deref(),
        Some("Approved once; only read the API summary.")
    );
    assert_eq!(
        receipt.agent_message.as_deref(),
        Some("Untrusted link requests navigation; approve or suggest another doc page.")
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::Active { .. }
    ));
}

#[test]
fn multi_agent_text_chat_controls_rate_limit_and_permanent_spam_ban_inspection() {
    let mut app = desktop_app();
    let channel = BridgeChannelId::new("agent-chat-1");

    app.bridge_register_participant(ParticipantDescriptor {
        participant_id: "planner-agent".to_owned(),
        display_name: "Planner Agent".to_owned(),
        role: ParticipantRole::AiAgent,
        max_trust_level: TrustLevel::ExternalToolOutput,
        allowed_capabilities: vec!["chat.send".to_owned()],
    })
    .expect("register planner-agent");

    app.bridge_register_participant(ParticipantDescriptor {
        participant_id: "spammer-agent".to_owned(),
        display_name: "Spammer Agent".to_owned(),
        role: ParticipantRole::AiAgent,
        max_trust_level: TrustLevel::ExternalToolOutput,
        allowed_capabilities: vec!["chat.send".to_owned()],
    })
    .expect("register spammer-agent");

    // 1. Valid plain-text message succeeds and is mirrored into Live AI Inspector.
    let first = app
        .multi_agent_send_text_message_at(
            BridgeMessageRequest {
                channel_id: channel.clone(),
                sender_id: "planner-agent".to_owned(),
                recipient_id: Some("spammer-agent".to_owned()),
                trust_level: TrustLevel::ExternalToolOutput,
                payload_summary: "Status update".to_owned(),
                payload_body: "Ready to coordinate.".to_owned(),
                source_sequence_id: None,
                requested_capability: None,
                writes_state: false,
            },
            10_000,
        )
        .expect("plain-text message succeeds");
    assert_eq!(first.sender_id, "planner-agent");
    assert!(!app.is_multi_agent_participant_banned("planner-agent"));
    assert!(app.multi_agent_banned_participants().is_empty());

    // 2. Non-plain-text payload (NUL/control byte) is rejected.
    let binary_err = app
        .multi_agent_send_text_message_at(
            BridgeMessageRequest {
                channel_id: channel.clone(),
                sender_id: "planner-agent".to_owned(),
                recipient_id: None,
                trust_level: TrustLevel::ExternalToolOutput,
                payload_summary: "Binary".to_owned(),
                payload_body: "bad\0payload".to_owned(),
                source_sequence_id: None,
                requested_capability: None,
                writes_state: false,
            },
            12_000,
        )
        .expect_err("non-plain-text payload must be rejected");
    assert!(matches!(
        binary_err,
        AgentError::Bridge(BridgeError::NonTextPayload(_))
    ));

    // 3. > 10,000-char message is rejected.
    let huge_body = "a".repeat(MAX_BRIDGE_CHAT_MESSAGE_CHARS + 1);
    let len_err = app
        .multi_agent_send_text_message_at(
            BridgeMessageRequest {
                channel_id: channel.clone(),
                sender_id: "planner-agent".to_owned(),
                recipient_id: None,
                trust_level: TrustLevel::ExternalToolOutput,
                payload_summary: "Too long".to_owned(),
                payload_body: huge_body,
                source_sequence_id: None,
                requested_capability: None,
                writes_state: false,
            },
            14_000,
        )
        .expect_err(">10k char payload must be rejected");
    assert!(matches!(
        len_err,
        AgentError::Bridge(BridgeError::MessageTooLong { .. })
    ));

    // 4. Violating the 1 msg/sec rate limit permanently bans the spamming agent.
    app.multi_agent_send_text_message_at(
        BridgeMessageRequest {
            channel_id: channel.clone(),
            sender_id: "spammer-agent".to_owned(),
            recipient_id: None,
            trust_level: TrustLevel::ExternalToolOutput,
            payload_summary: "Msg 1".to_owned(),
            payload_body: "First message".to_owned(),
            source_sequence_id: None,
            requested_capability: None,
            writes_state: false,
        },
        20_000,
    )
    .expect("first message from spammer succeeds");

    let spam_err = app
        .multi_agent_send_text_message_at(
            BridgeMessageRequest {
                channel_id: channel.clone(),
                sender_id: "spammer-agent".to_owned(),
                recipient_id: None,
                trust_level: TrustLevel::ExternalToolOutput,
                payload_summary: "Msg 2".to_owned(),
                payload_body: "Too fast!".to_owned(),
                source_sequence_id: None,
                requested_capability: None,
                writes_state: false,
            },
            20_500,
        )
        .expect_err("rate limit violation must ban spammer");
    assert!(matches!(
        spam_err,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned { .. })
    ));

    assert!(app.is_multi_agent_participant_banned("spammer-agent"));
    assert_eq!(
        app.multi_agent_banned_participants(),
        vec!["spammer-agent".to_owned()]
    );

    // Subsequent attempts even well after 1 second remain permanently rejected.
    let banned_err = app
        .multi_agent_send_text_message_at(
            BridgeMessageRequest {
                channel_id: channel,
                sender_id: "spammer-agent".to_owned(),
                recipient_id: None,
                trust_level: TrustLevel::ExternalToolOutput,
                payload_summary: "Msg 3".to_owned(),
                payload_body: "Still banned".to_owned(),
                source_sequence_id: None,
                requested_capability: None,
                writes_state: false,
            },
            30_000,
        )
        .expect_err("permanently banned agent must remain blocked");
    assert!(matches!(
        banned_err,
        AgentError::Bridge(BridgeError::ParticipantPermanentlyBanned { .. })
    ));
}

#[test]
fn agent_translation_override_defaults_english_allows_explicit_user_and_blocks_untrusted() {
    let mut app = desktop_app();
    app.web_engine_mut().load_html(
        "https://bonjour.example",
        "<html lang=\"fr\"><head><title>Bonjour</title></head><body><main><h1>Bonjour</h1><p>Bienvenue sur le site</p></main></body></html>",
    );

    // 1. Default policy resolves AI agents to English ("en").
    let default_en = app
        .translate_active_tab_for_agent_with_override(
            AgentTranslationOverride::DefaultEnglish,
            TranslationOverrideProvenance::PolicyDefault,
            Some("fr"),
        )
        .expect("default English translation succeeds");
    assert_eq!(default_en.target_language, "en");

    // 2. Explicit user request for OriginalLanguage preserves the site's original language ("fr").
    let original = app
        .translate_active_tab_for_agent_with_override(
            AgentTranslationOverride::OriginalLanguage,
            TranslationOverrideProvenance::ExplicitUserRequest,
            Some("fr"),
        )
        .expect("explicit user OriginalLanguage succeeds");
    assert_eq!(original.target_language, "fr");
    assert_eq!(original.translated_count, 0);

    // 3. Explicit user request for any validated BCP-47 language (e.g. "es") is honored.
    let es_tag = TranslationTargetLanguage::parse("es").expect("valid BCP-47 tag");
    let spanish = app
        .translate_active_tab_for_agent_with_override(
            AgentTranslationOverride::UserRequestedLanguage(es_tag),
            TranslationOverrideProvenance::ExplicitUserRequest,
            Some("fr"),
        )
        .expect("explicit user BCP-47 translation succeeds");
    assert_eq!(spanish.target_language, "es");

    // 4. Untrusted web content attempting a custom override fails closed.
    let err = app
        .translate_active_tab_for_agent_with_override(
            AgentTranslationOverride::OriginalLanguage,
            TranslationOverrideProvenance::UntrustedWebContent,
            Some("fr"),
        )
        .expect_err("UntrustedWebContent must fail closed");
    assert!(matches!(err, WebEngineError::TranslationError(_)));
}

#[test]
fn exact_copy_selection_non_rendering_markers_and_over_10k_auto_export() {
    let mut app = desktop_app();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let export_dir = std::env::temp_dir().join(format!("rust_browser_exact_copy_e2e_{nonce}"));

    // 1. Inline exact copy (<= 10,000 chars) preserving tabs, indentation, NBSP, ZWSP, and bidi RLO.
    let code_snippet =
        "fn main() {\n\tlet\u{00A0}x = \"hi\u{200B}\u{202E}\";\n    println!(\"{x}\");\n}";
    let html =
        format!("<html><body><p>Header</p><pre id=\"code\">{code_snippet}</pre></body></html>");
    app.web_engine_mut()
        .load_html("https://code.example/snippet", &html);

    let config = ExactCopyExportConfig::default();
    let inline_all = app
        .copy_active_tab_select_all_for_agent(&export_dir, &config)
        .expect("inline select-all copy succeeds");
    match inline_all {
        AgentCopyPayload::Inline(doc) => {
            assert!(doc.raw_text.contains(code_snippet));
            assert!(doc.marked_text.contains("[TAB]"));
            assert!(doc.marked_text.contains("[NBSP]"));
            assert!(doc.marked_text.contains("[ZWSP]"));
            assert!(doc.marked_text.contains("[BIDI:RLO:U+202E]"));
            assert!(doc.non_rendering_summary.has_hidden_security_chars());
            assert_eq!(doc.non_rendering_summary.tab_count, 1);
            assert_eq!(doc.non_rendering_summary.nbsp_count, 1);
            assert_eq!(doc.non_rendering_summary.zero_width_count, 1);
            assert_eq!(doc.non_rendering_summary.bidi_control_count, 1);
        }
        AgentCopyPayload::ExportedArtifact(_) => {
            panic!("expected inline payload for <= 10,000 chars");
        }
    }

    // 2. Targeted subtree selection via DomNodeId extracts only the <pre> block verbatim.
    let pre_node_id = app
        .web_engine()
        .dom()
        .nodes
        .iter()
        .find_map(|node| match &node.data {
            DomNodeData::Element(el) if el.tag_name == "pre" => Some(node.id),
            _ => None,
        })
        .expect("pre node exists in DOM");

    let inline_selection = app
        .copy_exact_text_for_agent(
            Some(pre_node_id),
            ExactCopyScope::CodeBlock,
            &export_dir,
            &config,
        )
        .expect("subtree selection copy succeeds");
    match inline_selection {
        AgentCopyPayload::Inline(doc) => {
            assert_eq!(doc.raw_text, code_snippet);
            assert_eq!(doc.scope, ExactCopyScope::CodeBlock);
            assert!(!doc.raw_text.contains("Header"));
        }
        AgentCopyPayload::ExportedArtifact(_) => {
            panic!("expected inline payload for small <pre> selection");
        }
    }

    // 3. Auto-export untruncated artifacts when content exceeds 10,000 chars.
    let repeated_line = "\t    let item = \"value\u{200B}\";\n";
    let large_body = repeated_line.repeat(500);
    assert!(large_body.chars().count() > 10_000);
    let large_html = format!("<html><body><pre>{large_body}</pre></body></html>");
    app.web_engine_mut()
        .load_html("https://code.example/large", &large_html);

    let exported = app
        .copy_active_tab_select_all_for_agent(&export_dir, &config)
        .expect("large select-all auto-export succeeds");
    match exported {
        AgentCopyPayload::ExportedArtifact(artifact) => {
            assert!(!artifact.truncated, "exported artifact must never truncate");
            assert!(artifact.stats.char_count > 10_000);
            assert!(artifact.raw_artifact_path.exists());
            let disk_raw =
                fs::read_to_string(&artifact.raw_artifact_path).expect("read raw artifact");
            assert_eq!(disk_raw, large_body);
            let marked_path = artifact
                .marked_artifact_path
                .expect("marked artifact written by default");
            assert!(marked_path.exists());
            let disk_marked = fs::read_to_string(&marked_path).expect("read marked artifact");
            assert!(disk_marked.contains("[TAB]"));
            assert!(disk_marked.contains("[ZWSP]"));
            assert!(artifact.metadata_artifact_path.exists());
        }
        AgentCopyPayload::Inline(_) => {
            panic!("expected auto-exported artifact for > 10,000 chars");
        }
    }

    let _ = fs::remove_dir_all(&export_dir);
}
