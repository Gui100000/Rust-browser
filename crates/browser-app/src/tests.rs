#[cfg(feature = "accesskit")]
use std::collections::BTreeMap;

use super::*;
use browser_core::{
    ActionSensitivity, AuditEventKind, AuditOutcome, BrowserConfig, ClearBrowsingDataScope,
    ControlMode, CoreError, ExecutionMode, HandoffResolution, HookDecision, InMemoryAuditSink,
    LifecycleEvent, LifecycleHook, RightsPolicyEvaluator, TabManager, TabState, TaintDecision,
    TaintedValue, TerminalApprovalToken, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, TrustLevel, VaultConfig, ViewportSize, WasiExecutionRequest,
    WasiExecutionResult, WasiResourceLimits, WasiSandbox, mint_terminal_approval_from_human,
};
#[cfg(feature = "desktop-profiles")]
use browser_core::{ActorIdentity, AuditRecord, AuditSink, HandoffState, SkillRegistry};
use browser_migrator::{ExportSelection, PortableMigrationBundle};
use browser_ui::{
    GraphicsStackProfile, InputEvent, InputOutcome, LayoutMode, SafeAreaInsets,
    SafetyPromptActionKind, SurfaceAttachmentState, UiCommand, UiHostCommand, UiHostEvent, UiShell,
};
use file_normalizer::NormalizationInput;
use web_engine::{AriaRole, LayoutViewport, PureRustWebEngine, SemanticGraph, WebEngineBackend};

#[test]
fn workspace_integration_hot_swap_and_cross_device_embedding() {
    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    let initial = app.status_summary();
    assert_eq!(initial.execution_mode, ExecutionMode::Headless);
    assert_eq!(initial.layout_mode, LayoutMode::DesktopMultiPane);
    assert_eq!(initial.active_tab_count, 1);

    // Hot-swap Headless -> GUI without dropping tab state
    app.open_tab("https://rust-lang.org")
        .expect("public https URL should open");
    app.hot_swap_mode(ExecutionMode::Gui);
    let after_gui = app.status_summary();
    assert_eq!(after_gui.execution_mode, ExecutionMode::Gui);
    assert_eq!(after_gui.handoff_badge, "Human Mode");
    assert_eq!(after_gui.active_tab_count, 2);

    // Mobile viewport adaptation
    app.handle_viewport_resize(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(
        app.status_summary().layout_mode,
        LayoutMode::PhoneCompactSinglePane
    );

    // Taint firewall integration
    assert!(app.config().privacy.strict_taint_firewall);
    let tainted_url = TaintedValue::new(
        "https://untrusted.example/phish",
        TrustLevel::UntrustedWebContent,
        "dom:a#cta",
    );
    assert_eq!(tainted_url.value(), &"https://untrusted.example/phish");
    assert_eq!(tainted_url.provenance(), "dom:a#cta");
    assert!(matches!(
        app.taint_firewall()
            .evaluate(tainted_url.trust(), ActionSensitivity::CredentialAccess),
        TaintDecision::Deny { .. }
    ));
    assert!(matches!(
        app.taint_firewall()
            .evaluate(tainted_url.trust(), ActionSensitivity::Navigation),
        TaintDecision::RequireHumanApproval { .. }
    ));
    assert!(matches!(
        app.taint_firewall()
            .evaluate(tainted_url.trust(), ActionSensitivity::LocalFileUpload),
        TaintDecision::RequireHumanApproval { .. }
    ));
    assert_eq!(tainted_url.into_value(), "https://untrusted.example/phish");

    // Portable migration bundle integration
    let encoded = app
        .export_portable_bundle(&PortableMigrationBundle::default())
        .expect("portable bundle export should work across all host targets");
    assert!(encoded.contains("\"schema_version\": 1"));
}

#[test]
fn browser_app_taint_firewall_fails_closed_even_when_non_strict() {
    let mut cfg = BrowserConfig::default();
    cfg.privacy.strict_taint_firewall = false;

    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1280, 800, 1.0),
    );
    assert!(!app.config().privacy.strict_taint_firewall);

    for sensitivity in [
        ActionSensitivity::Navigation,
        ActionSensitivity::FormSubmission,
        ActionSensitivity::LocalFileUpload,
    ] {
        assert!(matches!(
            app.taint_firewall()
                .evaluate(TrustLevel::UntrustedWebContent, sensitivity),
            TaintDecision::RequireHumanApproval { .. }
        ));
        assert!(matches!(
            app.taint_firewall()
                .evaluate(TrustLevel::ExternalToolOutput, sensitivity),
            TaintDecision::RequireHumanApproval { .. }
        ));
    }

    assert_eq!(
        app.taint_firewall()
            .evaluate(TrustLevel::UntrustedWebContent, ActionSensitivity::ReadOnly),
        TaintDecision::Allow
    );
    assert_eq!(
        app.taint_firewall()
            .evaluate(TrustLevel::UserDirect, ActionSensitivity::LocalFileUpload),
        TaintDecision::Allow
    );
}

#[test]
fn browser_app_new_falls_back_to_about_blank_for_unsafe_homepage() {
    for unsafe_homepage in [
        "file:///etc/passwd",
        "  JavaScript:alert(1)  ",
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
    ] {
        let cfg = BrowserConfig {
            default_homepage: unsafe_homepage.to_owned(),
            ..BrowserConfig::default()
        };
        let app = BrowserApp::new(
            AppHostTarget::Desktop,
            cfg,
            ViewportSize::new(1280, 800, 1.0),
        );
        let tabs = app.tabs.list_tabs();
        assert_eq!(tabs.len(), 1);
        assert_eq!(
            tabs[0].url, "about:blank",
            "expected '{unsafe_homepage}' to fall back to about:blank"
        );
    }

    let safe_cfg = BrowserConfig {
        default_homepage: "  https://www.rust-lang.org  ".to_owned(),
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        safe_cfg,
        ViewportSize::new(1280, 800, 1.0),
    );
    let tabs = app.tabs.list_tabs();
    assert_eq!(tabs.len(), 1);
    assert_eq!(tabs[0].url, "https://www.rust-lang.org");
}

#[test]
fn hot_swap_mode_updates_handoff_badge_and_preserves_hitl_gate() {
    use agent_mcp::{AgentError, GroundingEndpoint, GroundingRequest, McpServerInterface};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(app.status_summary().handoff_badge, "Headless Grounding");
    assert!(app.orchestrator.handoff().can_emit_agent_updates());

    app.hot_swap_mode(ExecutionMode::Gui);
    let after = app.status_summary();
    assert_eq!(after.execution_mode, ExecutionMode::Gui);
    assert_eq!(after.handoff_badge, "Human Mode");
    assert!(!app.orchestrator.handoff().can_emit_agent_updates());

    // Switching back to Headless re-enables agent emissions and updates badge
    app.hot_swap_mode(ExecutionMode::Headless);
    let back_to_headless = app.status_summary();
    assert_eq!(back_to_headless.execution_mode, ExecutionMode::Headless);
    assert_eq!(back_to_headless.handoff_badge, "Headless Grounding");
    assert!(app.orchestrator.handoff().can_emit_agent_updates());

    // Untrusted grounding request triggers HITL gate on the wired orchestrator
    let err = app
        .orchestrator
        .ground(GroundingRequest {
            url: "https://untrusted.invalid".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1440,
            viewport_height: 900,
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("wired orchestrator must gate untrusted navigation");
    assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
    assert!(app.orchestrator.pending_elicitation().is_some());

    // Hot-swapping mode while WaitingForHuman must not bypass the HITL gate
    app.hot_swap_mode(ExecutionMode::Headless);
    assert!(!app.orchestrator.handoff().can_emit_agent_updates());
    assert_eq!(
        app.status_summary().handoff_badge,
        "Waiting for Human (Zero-Token Sleep)"
    );
}

#[test]
fn open_tab_rejects_ssrf_and_dangerous_schemes_without_adding_tabs() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    assert_eq!(app.status_summary().active_tab_count, 1);

    for bad_url in [
        "http://169.254.169.254/ssrf-marker",
        "http://127.0.0.1:1/ssrf-marker",
        "http://[::1]/ssrf-marker",
        "http://[::ffff:127.0.0.1]/ssrf-marker",
        "http://10.0.0.1/ssrf-marker",
        "http://192.168.1.1/ssrf-marker",
        "http://localhost/admin",
        "file:///tmp/ssrf-marker",
        "javascript:void(0)",
        "data:text/html,test",
    ] {
        assert!(
            matches!(app.open_tab(bad_url), Err(CoreError::NavigationBlocked(_))),
            "BrowserApp::open_tab must reject '{bad_url}'"
        );
    }

    assert_eq!(app.status_summary().active_tab_count, 1);
}

#[test]
fn normalize_document_emits_on_4channel_normalized_hook() {
    use std::sync::{Arc, Mutex};

    struct RecordingHook {
        events: Arc<Mutex<Vec<LifecycleEvent>>>,
    }

    impl LifecycleHook for RecordingHook {
        fn name(&self) -> &str {
            "norm-recorder"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            self.events
                .lock()
                .expect("mutex should not be poisoned")
                .push(event.clone());
            HookDecision::Continue
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    app.register_hook(RecordingHook {
        events: Arc::clone(&events),
    });

    let input = NormalizationInput {
        source_uri: "https://example.org/guide.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "# Guide\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n".to_owned(),
    };
    let bundle = app
        .normalize_document(&input)
        .expect("markdown normalization should succeed");
    assert_eq!(bundle.code_blocks.len(), 1);

    let recorded = events.lock().expect("mutex");
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0],
        LifecycleEvent::On4ChannelNormalized {
            source_uri: "https://example.org/guide.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            markdown_len: bundle.markdown.len(),
            code_block_count: 1,
        }
    );
}

#[test]
fn evaluate_sensitive_action_emits_hook_and_never_bypasses_taint_deny() {
    use std::sync::{Arc, Mutex};

    struct PolicyAuditHook {
        events: Arc<Mutex<Vec<LifecycleEvent>>>,
        block_delete: bool,
    }

    impl LifecycleHook for PolicyAuditHook {
        fn name(&self) -> &str {
            "sensitive-audit"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            self.events
                .lock()
                .expect("mutex should not be poisoned")
                .push(event.clone());
            if let LifecycleEvent::OnSensitiveAction { action, .. } = event
                && self.block_delete
                && action == "delete_account"
            {
                return HookDecision::Block {
                    reason: "account deletion blocked by hook".to_owned(),
                };
            }
            HookDecision::Continue
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let mut app = BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );
    app.register_hook(PolicyAuditHook {
        events: Arc::clone(&events),
        block_delete: true,
    });

    // 1. UntrustedWebContent + PaymentOrDestructive -> TaintDecision::Deny (cannot be bypassed by hook returning Continue)
    let denied = app.evaluate_sensitive_action(
        "submit_payment",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::UntrustedWebContent,
        "dom:button#pay",
    );
    assert!(matches!(denied, TaintDecision::Deny { .. }));

    // 2. UserDirect + delete_account -> TaintFirewall allows, but hook escalates to Deny
    let hook_blocked = app.evaluate_sensitive_action(
        "delete_account",
        ActionSensitivity::PaymentOrDestructive,
        TrustLevel::UserDirect,
        "user:cli",
    );
    assert_eq!(
        hook_blocked,
        TaintDecision::Deny {
            reason: "account deletion blocked by hook".to_owned()
        }
    );

    // 3. UserDirect + read -> both allow
    let allowed = app.evaluate_sensitive_action(
        "read_dom",
        ActionSensitivity::ReadOnly,
        TrustLevel::UserDirect,
        "user:cli",
    );
    assert_eq!(allowed, TaintDecision::Allow);

    let recorded = events.lock().expect("mutex");
    assert_eq!(recorded.len(), 3);
    assert!(
        recorded
            .iter()
            .all(|e| e.kind_name() == "on_sensitive_action")
    );
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn desktop_profiles_loads_skills_from_directory() {
    let temp_dir =
        std::env::temp_dir().join(format!("rust_browser_skills_test_{}", std::process::id()));
    let nested_dir = temp_dir.join("nested-skill");
    std::fs::create_dir_all(&nested_dir).expect("create temp skill dir");
    std::fs::write(
        nested_dir.join("SKILL.md"),
        "---\nname: desktop-loaded\ndescription: Loaded from filesystem\n---\nInstructions",
    )
    .expect("write SKILL.md");

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    let count = app
        .load_skills_from_directory(&temp_dir)
        .expect("loading skills from desktop directory should succeed");
    assert_eq!(count, 1);
    let loaded = app
        .skill_registry()
        .get("desktop-loaded")
        .expect("loaded skill should be registered");
    assert_eq!(loaded.description, "Loaded from filesystem");
    assert_eq!(loaded.trust, TrustLevel::UserDirect);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn browser_app_syncs_accessibility_and_autonomy_settings_across_startup_and_save() {
    use browser_core::AgentAutonomyLevel;

    let mut initial_cfg = BrowserConfig::default();
    initial_cfg.accessibility.high_contrast_mode = true;
    initial_cfg.accessibility.font_scale = 2.0;
    initial_cfg.agent.autonomy_level = AgentAutonomyLevel::ReadOnly;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        initial_cfg,
        ViewportSize::new(1440, 900, 1.0),
    );

    // Startup propagates BrowserConfig into the UI shell settings
    assert!(app.settings().high_contrast_mode);
    assert!((app.settings().font_scale - 2.0).abs() < f32::EPSILON);
    assert_eq!(app.settings().autonomy_level, AgentAutonomyLevel::ReadOnly);

    // Updating settings through BrowserApp updates both UI shell and BrowserConfig
    let mut updated = app.settings().clone();
    updated.high_contrast_mode = false;
    updated.font_scale = 4.5; // should clamp to 3.0
    updated.autonomy_level = AgentAutonomyLevel::Autonomous;
    app.update_settings(updated)
        .expect("valid settings update should succeed");

    assert!(!app.settings().high_contrast_mode);
    assert!((app.settings().font_scale - 3.0).abs() < f32::EPSILON);
    assert_eq!(
        app.settings().autonomy_level,
        AgentAutonomyLevel::Autonomous
    );
    assert!(!app.config().accessibility.high_contrast_mode);
    assert!((app.config().accessibility.font_scale - 3.0).abs() < f32::EPSILON);
    assert_eq!(
        app.config().agent.autonomy_level,
        AgentAutonomyLevel::Autonomous
    );

    // TOML round-trip reload into a new BrowserApp preserves updated settings
    let saved_toml = app.config().to_toml().expect("config should serialize");
    let reloaded_cfg =
        BrowserConfig::from_toml(&saved_toml).expect("saved config should deserialize");
    let reloaded_app = BrowserApp::new(
        AppHostTarget::Desktop,
        reloaded_cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert!(!reloaded_app.settings().high_contrast_mode);
    assert!((reloaded_app.settings().font_scale - 3.0).abs() < f32::EPSILON);
    assert_eq!(
        reloaded_app.settings().autonomy_level,
        AgentAutonomyLevel::Autonomous
    );
}

#[test]
fn handle_input_emergency_stop_triggers_zero_token_sleep_and_updates_badge() {
    use agent_mcp::{AgentError, McpServerInterface, McpToolCall};
    use browser_core::{HandoffReason, HandoffState};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    assert!(app.orchestrator().handoff().can_emit_agent_updates());

    let handled = app.handle_input(InputEvent::EmergencyStopHotkey);
    assert!(handled);
    assert!(app.ui().emergency_stop_triggered());
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::ManualEmergencyStop,
            previous_mode: ControlMode::HeadlessGrounding,
            token_emissions_suspended: true,
        }
    );
    assert_eq!(
        app.status_summary().handoff_badge,
        "Waiting for Human (Zero-Token Sleep)"
    );

    let blocked = app
        .orchestrator_mut()
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect_err("agent calls must be blocked after emergency stop");
    assert_eq!(blocked, AgentError::ZeroTokenSleepActive);

    app.reset_emergency_stop();
    assert!(!app.ui().emergency_stop_triggered());
}

#[test]
fn open_and_close_tab_isolates_orchestrator_contexts_and_partitions() {
    use agent_mcp::{
        AgentError, GroundingEndpoint, GroundingRequest, McpServerInterface, McpToolCall,
    };

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab1 = app.tabs().active_tab().expect("initial tab exists").id;
    let tab2 = app
        .open_tab("https://untrusted.example")
        .expect("second tab opens");

    let p1 = &app.tabs().get_tab(tab1).expect("tab1").storage_partition;
    let p2 = &app.tabs().get_tab(tab2).expect("tab2").storage_partition;
    assert_ne!(p1, p2);

    let bank_resp = app
        .orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate("https://bank.example", TrustLevel::UserDirect).with_tab_id(tab1),
        )
        .expect("tab1 bank navigation should succeed");
    let bank_root_hash = bank_resp.payload["root_hash"].as_u64().unwrap();

    let grounding_resp = app
        .orchestrator_mut()
        .ground(GroundingRequest {
            url: "https://untrusted.example/next".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab2),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("tab2 grounding should succeed");
    assert_ne!(
        grounding_resp.semantic_diff.previous_root_hash,
        bank_root_hash
    );
    assert!(
        !grounding_resp.semantic_diff.added.is_empty()
            || !grounding_resp.semantic_diff.modified.is_empty()
    );
    assert!(grounding_resp.projected_bundle.is_some());
    assert!(grounding_resp.normalized_bundle.is_none());

    app.close_tab(tab2).expect("tab2 closes cleanly");
    let err = app
        .orchestrator_mut()
        .ground(GroundingRequest {
            url: "https://untrusted.example".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab2),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("closed tab must be rejected");
    assert_eq!(err, AgentError::Core(CoreError::TabNotFound(tab2)));
}

#[test]
fn sync_compatibility_notices_projects_only_drm_diagnostics_with_non_circumvention_disclosure() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(app.status_summary().unsupported_drm_notice_count, 0);
    assert!(app.ui().compatibility_notices().is_empty());

    // Load HTML containing both a non-standard CSS warning and a proprietary DRM script into
    // the unified PureRustWebEngine owned by SharedStateOrchestrator.
    app.web_engine_mut().load_html(
        "https://stream.example/watch",
        r#"<!doctype html>
        <html>
          <head>
            <style>.player { display: -webkit-box; }</style>
          </head>
          <body>
            <script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script>
          </body>
        </html>"#,
    );

    let seq_before = app.ui().announcement_sequence();
    let focus_before = app.ui().focus_state().active_target;
    app.sync_compatibility_notices();

    assert!(app.status_summary().unsupported_drm_notice_count >= 1);
    assert_eq!(
        app.ui().compatibility_notices().len(),
        app.status_summary().unsupported_drm_notice_count
    );
    assert!(
        app.ui()
            .compatibility_notices()
            .iter()
            .all(|n| !n.feature.contains("-webkit-box")),
        "non-DRM CSS warnings must not surface as DRM compatibility notices"
    );
    assert!(
        app.ui().compatibility_notices().iter().all(|notice| {
            notice.non_circumvention_disclosure == DRM_NON_CIRCUMVENTION_DISCLOSURE
                && notice
                    .non_circumvention_disclosure
                    .to_ascii_lowercase()
                    .contains("circumvent")
        }),
        "every DRM notice must include the non-circumvention disclosure"
    );
    assert!(
        app.ui().compatibility_notices().iter().any(|notice| {
            notice.feature.to_ascii_lowercase().contains("widevine")
                || notice.feature.to_ascii_lowercase().contains("eme")
                || notice.message.to_ascii_lowercase().contains("drm")
        }),
        "expected Widevine/EME DRM compatibility notice, got {:?}",
        app.ui().compatibility_notices()
    );
    assert_eq!(app.ui().focus_state().active_target, focus_before);
    let seq_after = app.ui().announcement_sequence();
    assert_eq!(seq_after, seq_before + 1);

    // Re-syncing unchanged diagnostics does not bump announcement_sequence.
    app.sync_compatibility_notices();
    assert_eq!(app.ui().announcement_sequence(), seq_after);

    // Loading a clean non-DRM page clears stale notices.
    app.web_engine_mut().load_html(
        "https://clean.example/",
        "<!doctype html><html><body><p>Clean page</p></body></html>",
    );
    app.sync_compatibility_notices();
    assert_eq!(app.status_summary().unsupported_drm_notice_count, 0);
    assert!(app.ui().compatibility_notices().is_empty());
    assert_eq!(app.ui().announcement_sequence(), seq_after + 1);
}

#[test]
fn browser_app_encrypted_portable_bundle_round_trip_and_filtering() {
    use browser_migrator::{MigrationError, PortableBookmark, PortableHistoryEntry};

    let app = BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );

    let mut bundle = PortableMigrationBundle::default();
    bundle.bookmarks.push(PortableBookmark {
        title: "Rust".to_owned(),
        url: "https://www.rust-lang.org".to_owned(),
        folder: Some("Dev".to_owned()),
    });
    bundle.history.push(PortableHistoryEntry {
        url: "https://docs.rs".to_owned(),
        title: "Docs.rs".to_owned(),
        visit_count: 2,
    });

    let selection = ExportSelection {
        include_bookmarks: true,
        include_history: false,
        include_settings: true,
    };
    let encoded = app
        .export_encrypted_bundle(&bundle, "mobile-sync-passphrase", selection)
        .expect("encrypted export via BrowserApp should succeed");
    assert!(!encoded.contains("rust-lang.org"));

    let decoded = app
        .import_encrypted_bundle(&encoded, "mobile-sync-passphrase")
        .expect("encrypted import via BrowserApp should succeed");
    assert_eq!(decoded.bookmarks, bundle.bookmarks);
    assert!(decoded.history.is_empty());

    assert!(matches!(
        app.import_encrypted_bundle(&encoded, "wrong-passphrase"),
        Err(MigrationError::Decryption(_))
    ));
}

#[test]
fn form_factor_override_is_honored_across_new_resize_and_update_settings() {
    use browser_core::DeviceFormFactor;
    use browser_ui::{ChromeFocusTarget, ChromePlacement};

    let cfg = BrowserConfig {
        form_factor_override: Some(DeviceFormFactor::Phone),
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );

    let initial_layout = app.layout();
    assert_eq!(initial_layout.form_factor, DeviceFormFactor::Phone);
    assert_eq!(initial_layout.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(
        initial_layout.chrome_placement,
        ChromePlacement::BottomReachableBar
    );
    assert!(!initial_layout.show_tab_sidebar);
    assert_eq!(initial_layout.min_touch_target_px, 48);
    assert!(!initial_layout.chrome_bar_rect.is_empty());
    assert!(!initial_layout.address_bar_rect.is_empty());
    assert!(!initial_layout.web_viewport_rect.is_empty());
    assert!(
        !initial_layout
            .focus_landmarks()
            .contains(&ChromeFocusTarget::TabTree)
    );
    assert_eq!(
        app.status_summary().layout_mode,
        LayoutMode::PhoneCompactSinglePane
    );

    // Resizing to another desktop-sized viewport must keep the Phone override and clamp safe area.
    app.handle_viewport_resize(
        ViewportSize::new(1600, 1000, 1.0),
        SafeAreaInsets {
            top: 24,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    let resized_layout = app.layout();
    assert_eq!(resized_layout.form_factor, DeviceFormFactor::Phone);
    assert_eq!(resized_layout.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(resized_layout.safe_area.top, 24);
    assert_eq!(resized_layout.safe_area.bottom, 34);
    assert!(
        resized_layout
            .safe_area_rect
            .contains_rect(&resized_layout.chrome_bar_rect)
    );
    assert!(
        resized_layout
            .safe_area_rect
            .contains_rect(&resized_layout.web_viewport_rect)
    );

    // Updating settings must preserve form_factor_override on both config and UI shell.
    let mut settings = app.settings().clone();
    settings.high_contrast_mode = true;
    app.update_settings(settings)
        .expect("valid settings update should succeed");
    assert_eq!(
        app.config().form_factor_override,
        Some(DeviceFormFactor::Phone)
    );
    assert_eq!(app.layout().mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(
        app.ui().form_factor_override(),
        Some(DeviceFormFactor::Phone)
    );
}

#[test]
fn tab_mutations_keep_ui_tab_tree_and_url_bar_synchronized() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            default_homepage: "https://home.example".to_owned(),
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );

    let home_id = app.tabs().active_tab().expect("initial tab").id;
    assert_eq!(app.ui().tab_tree().nodes.len(), 1);
    assert_eq!(app.ui().tab_tree().active_tab_id, Some(home_id));
    assert_eq!(app.ui().url_bar().value, "https://home.example");

    let docs_id = app
        .open_tab("https://docs.rs")
        .expect("docs tab should open");
    assert_eq!(app.ui().tab_tree().nodes.len(), 2);
    assert_eq!(app.ui().tab_tree().active_tab_id, Some(docs_id));
    assert_eq!(app.ui().url_bar().value, "https://docs.rs");

    let child_id = app
        .open_child_tab(docs_id, "https://docs.rs/serde")
        .expect("child tab should open");
    assert_eq!(app.ui().tab_tree().nodes.len(), 3);
    assert_eq!(app.ui().tab_tree().active_tab_id, Some(child_id));
    assert_eq!(app.ui().url_bar().value, "https://docs.rs/serde");
    assert_eq!(app.ui().tab_tree().node(child_id).expect("child").depth, 1);

    // Collapsing parent hides child in visible_nodes.
    app.set_tab_expanded(docs_id, false)
        .expect("collapse parent should succeed");
    assert!(!app.ui().tab_tree().node(docs_id).expect("docs").expanded);
    assert!(!app.ui().tab_tree().node(child_id).expect("child").visible);

    // Re-expanding and activating home tab updates both orchestrator and url_bar.
    app.set_tab_expanded(docs_id, true)
        .expect("expand parent should succeed");
    assert!(app.ui().tab_tree().node(child_id).expect("child").visible);

    app.activate_tab(home_id)
        .expect("activating home tab should succeed");
    assert_eq!(app.orchestrator().active_tab_id(), home_id);
    assert_eq!(app.ui().tab_tree().active_tab_id, Some(home_id));
    assert_eq!(app.ui().url_bar().value, "https://home.example");

    // Closing docs_id reparents child_id and keeps tab_tree + url_bar synchronized.
    app.close_tab(docs_id)
        .expect("closing docs tab should succeed");
    assert_eq!(app.ui().tab_tree().nodes.len(), 2);
    assert!(app.ui().tab_tree().node(docs_id).is_none());
    assert_eq!(app.ui().tab_tree().node(child_id).expect("child").depth, 0);
    assert_eq!(app.ui().url_bar().value, "https://home.example");
}

#[test]
fn handle_input_command_routes_keyboard_tab_navigation_and_safety_prompts() {
    use browser_core::HandoffReason;
    use browser_ui::{ArrowDirection, ChromeFocusTarget, SafetyPromptModel};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            default_homepage: "https://one.example".to_owned(),
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab1 = app.tabs().active_tab().expect("tab1").id;
    let tab2 = app
        .open_child_tab(tab1, "https://two.example")
        .expect("tab2");
    assert_eq!(app.tabs().active_tab().expect("active").id, tab2);

    // Initial desktop focus is UrlBar; FocusNext moves to TabTree.
    assert_eq!(
        app.handle_input_command(InputEvent::FocusNext),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree,
        }
    );
    // ArrowDown enters TabItem(tab1).
    assert_eq!(
        app.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Down,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabItem(tab1),
        }
    );
    // ActivateFocused emits SelectTab(tab1) and activates tab1 in tabs, orchestrator, and url_bar.
    assert_eq!(
        app.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: tab1 })
    );
    assert_eq!(app.tabs().active_tab().expect("active").id, tab1);
    assert_eq!(app.orchestrator().active_tab_id(), tab1);
    assert_eq!(app.ui().url_bar().value, "https://one.example");

    // ArrowLeft on expanded parent tab1 collapses its child subtree.
    assert_eq!(
        app.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Left,
        }),
        InputOutcome::Command(UiCommand::ToggleTabExpanded {
            tab_id: tab1,
            expanded: false,
        })
    );
    assert!(!app.tabs().get_tab(tab1).expect("tab1").expanded);
    assert!(!app.ui().tab_tree().node(tab2).expect("tab2").visible);

    // ArrowRight re-expands tab1.
    assert_eq!(
        app.handle_input_command(InputEvent::ArrowMove {
            direction: ArrowDirection::Right,
        }),
        InputOutcome::Command(UiCommand::ToggleTabExpanded {
            tab_id: tab1,
            expanded: true,
        })
    );
    assert!(app.tabs().get_tab(tab1).expect("tab1").expanded);
    assert!(app.ui().tab_tree().node(tab2).expect("tab2").visible);

    // Emergency stop + handoff safety prompt resolution via keyboard.
    assert_eq!(
        app.handle_input_command(InputEvent::EmergencyStopHotkey),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert_eq!(
        app.tabs().get_tab(tab1).expect("tab1").state,
        TabState::WaitingForHuman
    );
    app.ui_mut()
        .open_safety_prompt(SafetyPromptModel::from_handoff_reason(
            HandoffReason::ManualEmergencyStop,
        ));
    // Default safe action (index 0) is TakeManualControl.
    assert_eq!(
        app.handle_input_command(InputEvent::ActivateFocused),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::TakeManualControl,
        })
    );
    assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
    assert_eq!(app.status_summary().handoff_badge, "Human Mode");
    assert_eq!(
        app.tabs().get_tab(tab1).expect("tab1").state,
        TabState::Ready
    );
    assert!(!app.ui().emergency_stop_triggered());
}

#[test]
fn update_settings_font_scale_immediately_updates_layout_and_web_engine_metrics() {
    use web_engine::WebEngineBackend;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 2.0),
    );

    let initial_layout = app.layout();
    assert!((initial_layout.scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
    assert!((initial_layout.scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
    assert_eq!(initial_layout.min_touch_target_px, 32);
    assert_eq!(
        initial_layout.scale_metrics.min_touch_target_physical_px,
        64
    );

    let initial_engine = app.engine_viewport_metrics();
    assert_eq!(initial_engine, LayoutViewport::new(1440, 900, 2.0, 1.0));

    // Load HTML into the synchronized web engine to verify live layout & Set-of-Mark scaling.
    app.web_engine_mut().load_html(
        "https://docs.rust-browser.dev/guide",
        r#"<html><body>
            <h1>Cross-Device Architecture</h1>
            <p>High-DPI scaling and 200% accessibility text zoom preserve readable line wrapping.</p>
            <button>Submit Feedback</button>
        </body></html>"#,
    );
    let som_1x = app.web_engine().capture_set_of_mark(1440, 900);
    assert_eq!(som_1x.items.len(), 1);
    let button_height_1x = som_1x.items[0].bounds.height;

    // Updating font_scale to 2.0 must immediately update UI scale metrics and web-engine layout
    // without calling handle_viewport_resize.
    let mut settings = app.settings().clone();
    settings.font_scale = 2.0;
    app.update_settings(settings)
        .expect("valid font_scale update should succeed");

    let zoomed_layout = app.layout();
    assert_eq!(zoomed_layout.mode, LayoutMode::DesktopMultiPane);
    assert!((zoomed_layout.scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
    assert!((zoomed_layout.scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
    assert!(
        zoomed_layout.scale_metrics.chrome_font_size_px
            > initial_layout.scale_metrics.chrome_font_size_px
    );
    assert!(
        zoomed_layout.scale_metrics.chrome_bar_height_px
            > initial_layout.scale_metrics.chrome_bar_height_px
    );
    assert_eq!(zoomed_layout.min_touch_target_px, 64);
    assert_eq!(
        zoomed_layout.scale_metrics.min_touch_target_physical_px,
        128
    );

    let zoomed_engine = app.engine_viewport_metrics();
    assert_eq!(zoomed_engine, LayoutViewport::new(1440, 900, 2.0, 2.0));

    let som_2x = app.web_engine().capture_set_of_mark(1440, 900);
    assert_eq!(som_2x.items.len(), 1);
    assert!(
        som_2x.items[0].bounds.height > button_height_1x,
        "200% font_scale must enlarge interactive button height ({} -> {})",
        button_height_1x,
        som_2x.items[0].bounds.height
    );
}

#[test]
fn handle_viewport_resize_scales_physical_touch_targets_and_engine_across_profiles() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );

    // Desktop at 1x, 2x, 3x
    assert_eq!(app.layout().mode, LayoutMode::DesktopMultiPane);
    assert_eq!(app.layout().min_touch_target_px, 32);
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 32);

    app.handle_viewport_resize(ViewportSize::new(1440, 900, 2.0), SafeAreaInsets::default());
    assert_eq!(app.layout().mode, LayoutMode::DesktopMultiPane);
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 64);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 2.0, 1.0)
    );

    app.handle_viewport_resize(ViewportSize::new(1440, 900, 3.0), SafeAreaInsets::default());
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 96);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 3.0, 1.0)
    );

    // Tablet at 2x and 3x
    app.handle_viewport_resize(ViewportSize::new(820, 1180, 2.0), SafeAreaInsets::default());
    assert_eq!(app.layout().mode, LayoutMode::TabletSplitView);
    assert_eq!(app.layout().min_touch_target_px, 44);
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 88);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(820, 1180, 2.0, 1.0)
    );

    app.handle_viewport_resize(ViewportSize::new(820, 1180, 3.0), SafeAreaInsets::default());
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 132);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(820, 1180, 3.0, 1.0)
    );

    // Phone at 2x and 3x
    app.handle_viewport_resize(
        ViewportSize::new(390, 844, 2.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(app.layout().mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(app.layout().min_touch_target_px, 48);
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 96);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(390, 844, 2.0, 1.0)
    );

    app.handle_viewport_resize(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 144);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(390, 844, 3.0, 1.0)
    );

    // External PureRustWebEngine synchronization helper matches active metrics.
    let mut external_engine = PureRustWebEngine::new();
    app.sync_web_engine_metrics(&mut external_engine);
    assert_eq!(
        external_engine.viewport_metrics(),
        app.engine_viewport_metrics()
    );
}

#[test]
fn clear_browsing_data_session_only_preserves_tabs_rotates_session_and_resets_engine() {
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.font_scale = 1.5;
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 2.0),
    );
    let tab1 = app.tabs().active_tab().expect("initial tab").id;
    let tab2 = app
        .open_tab("https://private-bank.example/account")
        .expect("second tab opens");
    let old_session = app.tabs().session_id().clone();
    let old_p1 = app
        .tabs()
        .get_tab(tab1)
        .expect("tab1")
        .storage_partition
        .clone();
    let old_p2 = app
        .tabs()
        .get_tab(tab2)
        .expect("tab2")
        .storage_partition
        .clone();

    // Populate engine DOM + snapshot watermark before clearing.
    app.web_engine_mut().load_html(
        "https://private-bank.example/account",
        "<html><body><main><h1>Account</h1><button>Transfer</button></main></body></html>",
    );
    assert!(app.web_engine_mut().take_semantic_diff().is_none());
    assert!(app.web_engine_mut().take_semantic_diff().is_some());

    let receipt = app.clear_browsing_data(ClearBrowsingDataScope::session_only());
    assert_eq!(receipt.tabs_closed, 0);
    assert_eq!(receipt.partitions_reset, 2);
    assert!(receipt.session_rotated);
    assert_ne!(receipt.new_session_id.as_ref(), Some(&old_session));
    assert_eq!(
        receipt.new_session_id.as_ref(),
        Some(app.tabs().session_id())
    );

    // Open tabs and active URL bar are preserved while storage partitions rotated.
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(app.status_summary().active_tab_count, 2);
    assert_eq!(
        app.ui().url_bar().value,
        "https://private-bank.example/account"
    );
    assert_ne!(
        app.tabs().get_tab(tab1).expect("tab1").storage_partition,
        old_p1
    );
    assert_ne!(
        app.tabs().get_tab(tab2).expect("tab2").storage_partition,
        old_p2
    );

    // PureRustWebEngine snapshot state was reset cleanly while preserving viewport/font metrics.
    assert!(app.web_engine_mut().take_semantic_diff().is_none());
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 2.0, 1.5)
    );

    // Compliance audit sink recorded a redacted DataErased event without raw URLs
    // (in addition to the Navigation audit record emitted by open_tab -> navigate_human).
    let records = app.audit_sink().snapshot();
    let erased = records
        .iter()
        .find(|record| record.event == AuditEventKind::DataErased)
        .expect("DataErased audit record must be recorded");
    assert_eq!(erased.outcome, AuditOutcome::Allowed);
    assert_eq!(erased.tab_id, Some(tab2));
    assert!(!erased.summary.contains("private-bank.example"));
}

#[test]
fn clear_browsing_data_all_closes_tabs_across_manager_orchestrator_and_ui() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let tab1 = app.tabs().active_tab().expect("initial tab").id;
    let tab2 = app.open_tab("https://docs.rs").expect("second tab opens");
    let old_session = app.tabs().session_id().clone();

    let receipt = app.clear_browsing_data(ClearBrowsingDataScope::all());
    assert_eq!(receipt.tabs_closed, 2);
    assert_eq!(receipt.partitions_reset, 2);
    assert!(receipt.session_rotated);
    assert_ne!(receipt.new_session_id.as_ref(), Some(&old_session));

    // Tabs are cleared across TabManager, HeadlessUiShell, and SharedStateOrchestrator.
    assert!(app.tabs().list_tabs().is_empty());
    assert!(app.tabs().active_tab().is_none());
    assert_eq!(app.status_summary().active_tab_count, 0);
    assert!(app.ui().tab_tree().visible_nodes().is_empty());
    assert!(app.ui().url_bar().value.is_empty());
    assert!(app.orchestrator_mut().set_active_tab(tab1).is_err());
    assert!(app.orchestrator_mut().set_active_tab(tab2).is_err());
}

#[test]
fn clear_browsing_data_history_only_and_empty_scope_do_not_rotate_session() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let original_session = app.tabs().session_id().clone();

    // Empty scope preserves engine snapshot and does not rotate session.
    app.web_engine_mut().load_html(
        "https://example.org",
        "<html><body><main><h1>Keep</h1></main></body></html>",
    );
    assert!(app.web_engine_mut().take_semantic_diff().is_none());
    let empty_receipt = app.clear_browsing_data(ClearBrowsingDataScope::default());
    assert!(!empty_receipt.session_rotated);
    assert_eq!(empty_receipt.tabs_closed, 0);
    assert_eq!(app.tabs().session_id(), &original_session);
    assert!(app.web_engine_mut().take_semantic_diff().is_some());

    // History-only clears engine snapshot without rotating session or closing tabs.
    let history_scope = ClearBrowsingDataScope {
        history: true,
        ..ClearBrowsingDataScope::default()
    };
    let history_receipt = app.clear_browsing_data(history_scope);
    assert!(!history_receipt.session_rotated);
    assert_eq!(history_receipt.tabs_closed, 0);
    assert_eq!(history_receipt.partitions_reset, 0);
    assert_eq!(app.tabs().session_id(), &original_session);
    assert_eq!(app.status_summary().active_tab_count, 1);
    assert!(app.web_engine_mut().take_semantic_diff().is_none());
}

#[test]
fn rotate_session_helper_rotates_id_syncs_ui_and_records_audit_entry() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );
    let initial = app.tabs().session_id().clone();
    let rotated_1 = app.rotate_session();
    let rotated_2 = app.rotate_session();

    assert_ne!(rotated_1, initial);
    assert_ne!(rotated_2, rotated_1);
    assert_eq!(app.tabs().session_id(), &rotated_2);
    assert_eq!(app.status_summary().active_tab_count, 1);

    let records = app.audit_sink().snapshot();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|record| record.event == AuditEventKind::DataErased
                && record.outcome == AuditOutcome::Allowed)
    );
}

#[test]
fn evaluate_sensitive_action_records_redacted_audit_entries_even_when_hooks_paused() {
    let mut cfg = BrowserConfig::default();
    cfg.agent.hooks_enabled = false;
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1280, 800, 1.0),
    )
    .with_audit_sink(Box::new(InMemoryAuditSink::with_capacity(16)));

    assert!(!app.hook_bus().is_enabled());

    let denied = app.evaluate_sensitive_action(
        "submit_login",
        ActionSensitivity::CredentialAccess,
        TrustLevel::UntrustedWebContent,
        "https://alice:hunter2@evil.example/login?access_token=secret_tok_999",
    );
    assert!(matches!(denied, TaintDecision::Deny { .. }));

    let approval = app.evaluate_sensitive_action(
        "navigate",
        ActionSensitivity::Navigation,
        TrustLevel::UntrustedWebContent,
        "dom:a#promo?token=tok_12345",
    );
    assert!(matches!(
        approval,
        TaintDecision::RequireHumanApproval { .. }
    ));

    let allowed = app.evaluate_sensitive_action(
        "read_page",
        ActionSensitivity::ReadOnly,
        TrustLevel::UserDirect,
        "user:omnibox",
    );
    assert_eq!(allowed, TaintDecision::Allow);

    let records = app.audit_sink().snapshot();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].sequence, 1);
    assert_eq!(records[0].event, AuditEventKind::SensitiveAction);
    assert!(matches!(records[0].outcome, AuditOutcome::Denied { .. }));
    assert!(!records[0].summary.contains("hunter2"));
    assert!(!records[0].summary.contains("secret_tok_999"));
    assert!(records[0].summary.contains("[REDACTED]"));

    assert_eq!(records[1].sequence, 2);
    assert_eq!(records[1].outcome, AuditOutcome::HumanApprovalRequired);
    assert!(!records[1].summary.contains("tok_12345"));
    assert!(records[1].summary.contains("[REDACTED]"));

    assert_eq!(records[2].sequence, 3);
    assert_eq!(records[2].outcome, AuditOutcome::Allowed);
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn file_audit_sink_appends_redacted_jsonl_records_to_temp_file() {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rust-browser-file-audit-sink-{}-{unique}.jsonl",
        std::process::id()
    ));

    let sink = FileAuditSink::new(&path).expect("temp audit file should open");
    assert_eq!(sink.path(), path.as_path());

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    )
    .with_audit_sink(Box::new(sink));

    let _ = app.evaluate_sensitive_action(
        "credential_read",
        ActionSensitivity::CredentialAccess,
        TrustLevel::UntrustedWebContent,
        "https://bob:topsecret@example.com?password=my_password",
    );
    let _ = app.clear_browsing_data(ClearBrowsingDataScope::session_only());

    assert_eq!(app.audit_sink().snapshot().len(), 2);

    let contents = std::fs::read_to_string(&path).expect("audit file should be readable");
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"sequence\":1"));
    assert!(lines[0].contains("\"event\":\"sensitive_action\""));
    assert!(lines[0].contains("[REDACTED]"));
    assert!(!contents.contains("topsecret"));
    assert!(!contents.contains("my_password"));
    assert!(lines[1].contains("\"sequence\":2"));
    assert!(lines[1].contains("\"event\":\"data_erased\""));

    // Re-opening the same path with a second FileAuditSink preserves previous lines (append-only).
    let sink2 = FileAuditSink::new(&path).expect("re-opening temp audit file should succeed");
    sink2.record(AuditRecord::new(
        ActorIdentity::Human,
        TrustLevel::UserDirect,
        AuditEventKind::Navigation,
        AuditOutcome::Allowed,
        "navigated to example.org",
    ));
    let contents_after = std::fs::read_to_string(&path).expect("audit file should remain readable");
    assert_eq!(contents_after.lines().count(), 3);

    let _ = std::fs::remove_file(&path);
}

fn build_sample_semantic_graph() -> SemanticGraph {
    use web_engine::{AriaStates, BoundingBox, NodeId, SemanticNode};

    let mut graph = SemanticGraph::new("https://auth.example/2fa", "Two-Factor Verification");
    let mut root = SemanticNode::new(NodeId(1), AriaRole::Document, "Two-Factor Verification");
    root.children = vec![NodeId(2), NodeId(3), NodeId(4)];

    let code_input = SemanticNode::new(NodeId(2), AriaRole::TextBox, "Verification code")
        .with_bounds(BoundingBox {
            x: 24.0,
            y: 48.0,
            width: 240.0,
            height: 40.0,
        })
        .with_aria_states(&AriaStates {
            value: Some("123456".to_owned()),
            ..AriaStates::default()
        });

    let disabled_resend = SemanticNode::new(NodeId(3), AriaRole::Button, "Resend (wait)")
        .with_bounds(BoundingBox {
            x: 24.0,
            y: 96.0,
            width: 140.0,
            height: 36.0,
        })
        .with_aria_states(&AriaStates {
            disabled: true,
            ..AriaStates::default()
        });

    let verify_btn =
        SemanticNode::new(NodeId(4), AriaRole::Button, "Verify").with_bounds(BoundingBox {
            x: 24.0,
            y: 144.0,
            width: 120.0,
            height: 40.0,
        });

    graph.root_id = Some(NodeId(1));
    graph.upsert_node(root);
    graph.upsert_node(code_input);
    graph.upsert_node(disabled_resend);
    graph.upsert_node(verify_btn);
    graph
}

#[test]
fn semantic_graph_projection_and_round_trip_focus_traversal_without_traps() {
    use browser_ui::{ChromeFocusTarget, FocusExitDirection};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    let graph = build_sample_semantic_graph();
    app.mount_semantic_graph_accessibility(&graph);

    let subtree = app
        .ui()
        .viewport_accessibility()
        .expect("projected viewport subtree should be mounted");
    assert_eq!(subtree.title, "Two-Factor Verification");
    assert_eq!(subtree.focus_order, vec![2, 4]);

    // Verify window-coordinate bounding-box translation includes desktop chrome + sidebar offsets.
    let layout = app.layout();
    let code_bounds = subtree.nodes[&2]
        .window_bounds
        .expect("translated window bounds");
    assert_eq!(code_bounds.x, layout.web_viewport_rect.x as f32 + 24.0);
    assert_eq!(code_bounds.y, layout.web_viewport_rect.y as f32 + 48.0);

    // Resizing to compact Phone with safe-area insets refreshes translated bounds automatically.
    app.handle_viewport_resize(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    let phone_bounds = app
        .ui()
        .viewport_accessibility()
        .expect("subtree retained across resize")
        .nodes[&2]
        .window_bounds
        .expect("retranslated phone bounds");
    assert_eq!(phone_bounds.x, 24.0);
    assert_eq!(phone_bounds.y, 47.0 + 48.0);

    // Resize back to Desktop and verify round-trip forward + backward keyboard traversal without traps.
    app.handle_viewport_resize(ViewportSize::new(1440, 900, 1.0), SafeAreaInsets::default());
    app.ui_mut().set_focus(ChromeFocusTarget::UrlBar);

    for expected in [
        ChromeFocusTarget::TabTree,
        ChromeFocusTarget::HandoffSwitch,
        ChromeFocusTarget::EmergencyStopButton,
        ChromeFocusTarget::SettingsPanel,
        ChromeFocusTarget::ViewportNode(2),
        ChromeFocusTarget::ViewportNode(4),
        ChromeFocusTarget::UrlBar,
    ] {
        assert_eq!(
            app.handle_input_command(InputEvent::FocusNext),
            InputOutcome::FocusChanged { target: expected }
        );
    }

    for expected in [
        ChromeFocusTarget::ViewportNode(4),
        ChromeFocusTarget::ViewportNode(2),
        ChromeFocusTarget::SettingsPanel,
    ] {
        assert_eq!(
            app.handle_input_command(InputEvent::FocusPrevious),
            InputOutcome::FocusChanged { target: expected }
        );
    }

    // Explicit FocusBoundaryExit returns to adjacent chrome landmark without trapping.
    assert_eq!(
        app.handle_input_command(InputEvent::FocusBoundaryExit {
            direction: FocusExitDirection::Forward,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::UrlBar
        }
    );
}

#[test]
fn hot_swap_mode_runs_accessibility_lifecycle_preserving_tabs_and_semantic_graph() {
    use browser_ui::{ChromeFocusTarget, RecordingAccessibilityBridge};

    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert!(!app.ui().is_accessibility_attached());

    let recorder = RecordingAccessibilityBridge::new();
    app.ui_mut()
        .set_accessibility_bridge(Box::new(recorder.clone()));

    // Open a second tab and load HTML into PureRustWebEngine while Headless.
    app.open_tab("https://rust-lang.org")
        .expect("public https URL should open");
    app.web_engine_mut().load_html(
        "https://rust-lang.org",
        "<html><head><title>Rust</title></head><body><main><button>Install</button></main></body></html>",
    );
    let graph_before = app.web_engine().extract_semantic_graph();
    assert!(!graph_before.nodes.is_empty());
    assert!(recorder.is_empty());

    let seq_before = app.ui().announcement_sequence();

    // Hot-swap Headless -> Gui: attaches adapter, mounts viewport subtree, sets initial focus,
    // and emits a HandoffSwitchState live-region announcement without dropping tabs.
    app.hot_swap_mode(ExecutionMode::Gui);
    assert!(app.ui().is_accessibility_attached());
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::UrlBar
    );
    assert!(app.ui().announcement_sequence() > seq_before);
    assert_eq!(app.ui().handoff_switch().status_badge, "Human Mode");
    let mounted = app
        .ui()
        .viewport_accessibility()
        .expect("viewport subtree should be mounted on Gui hot-swap");
    assert!(!mounted.nodes.is_empty());
    assert!(!recorder.is_empty());
    let latest_gui_snap = recorder.latest().expect("latest Gui snapshot");
    assert!(latest_gui_snap.viewport_subtree.is_some());
    assert!(
        latest_gui_snap
            .latest_announcement
            .message
            .contains("Human Mode")
    );

    let published_count_in_gui = recorder.len();

    // Hot-swap Gui -> Headless: detaches OS adapter without dropping tabs or SemanticGraph.
    app.hot_swap_mode(ExecutionMode::Headless);
    assert!(!app.ui().is_accessibility_attached());
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(app.web_engine().extract_semantic_graph(), graph_before);

    // Further UI focus transitions while detached do not publish to the detached bridge.
    let count_after_detach = recorder.len();
    assert!(count_after_detach >= published_count_in_gui);
    app.handle_input_command(InputEvent::FocusNext);
    assert_eq!(recorder.len(), count_after_detach);
}

#[cfg(feature = "accesskit")]
#[test]
fn unified_accesskit_tree_bridge_mounts_projected_semantic_graph_with_disjoint_ids_and_translated_bounds()
 {
    use browser_ui::{AccessKitBridge, ChromeFocusTarget};

    let cfg = BrowserConfig {
        execution_mode: ExecutionMode::Headless,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    let bridge = AccessKitBridge::new();
    app.ui_mut()
        .set_accessibility_bridge(Box::new(bridge.clone()));

    let graph = build_sample_semantic_graph();
    app.mount_semantic_graph_accessibility(&graph);
    assert!(bridge.is_empty());

    app.hot_swap_mode(ExecutionMode::Gui);
    let update = bridge
        .latest()
        .expect("AccessKit TreeUpdate emitted on Gui hot-swap");
    assert_eq!(update.focus, AccessKitBridge::URL_BAR_NODE_ID);

    let by_id: BTreeMap<_, _> = update.nodes.iter().map(|(id, node)| (*id, node)).collect();
    let viewport_host = by_id[&AccessKitBridge::WEB_VIEWPORT_NODE_ID];
    assert_eq!(viewport_host.label(), Some("Two-Factor Verification"));
    assert_eq!(
        viewport_host.children(),
        &[AccessKitBridge::viewport_node_id(1)]
    );

    // Focus into viewport node 2 ("Verification code") and confirm TreeUpdate focus tracks it.
    app.ui_mut().set_focus(ChromeFocusTarget::ViewportNode(2));
    let focused_update = bridge.latest().expect("focused TreeUpdate");
    assert_eq!(focused_update.focus, AccessKitBridge::viewport_node_id(2));
    let by_id_focused: BTreeMap<_, _> = focused_update
        .nodes
        .iter()
        .map(|(id, node)| (*id, node))
        .collect();
    let input_node = by_id_focused[&AccessKitBridge::viewport_node_id(2)];
    assert_eq!(input_node.label(), Some("Verification code"));
    assert_eq!(input_node.value(), Some("123456"));
    let layout = app.layout();
    let expected_x0 = f64::from(layout.web_viewport_rect.x) + 24.0;
    let expected_y0 = f64::from(layout.web_viewport_rect.y) + 48.0;
    let bounds = input_node.bounds().expect("translated AccessKit bounds");
    assert_eq!(bounds.x0, expected_x0);
    assert_eq!(bounds.y0, expected_y0);
    assert_eq!(bounds.x1, expected_x0 + 240.0);
    assert_eq!(bounds.y1, expected_y0 + 40.0);
}

#[test]
fn wasi_sandbox_runs_across_desktop_android_and_ios_and_records_redacted_audit() {
    // Core Wasm module exporting `main() -> i32` computing `20 + 22 = 42`.
    let add_42_wasm = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
        0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00, 0x00, 0x0a,
        0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
    ];

    for (target, viewport) in [
        (AppHostTarget::Desktop, ViewportSize::new(1440, 900, 1.0)),
        (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
        (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
    ] {
        let mut app = BrowserApp::new(target, BrowserConfig::default(), viewport);
        let mut req = WasiExecutionRequest::new("html-cleaner", TrustLevel::ExternalToolOutput);
        req.module_bytes = add_42_wasm.clone();
        req.env
            .insert("API_KEY".to_owned(), "sk-secret-wasi-env-token".to_owned());

        let result = app.run_wasi_tool(req);
        let records = app.audit_sink().snapshot();
        assert_eq!(records.len(), 1);
        assert!(!records[0].summary.contains("sk-secret-wasi-env-token"));
        assert!(records[0].summary.contains("html-cleaner"));

        #[cfg(feature = "wasmi")]
        {
            let res = result
                .expect("WASI sandbox must execute on Desktop, Tablet, and Phone with `wasmi`");
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "42");
            assert!(res.fuel_consumed > 0);
            assert_eq!(records[0].outcome, AuditOutcome::Allowed);
        }
        #[cfg(not(feature = "wasmi"))]
        {
            let err = result.expect_err(
                "WASI sandbox must fail closed via UnavailableWasiSandbox without `wasmi`",
            );
            assert!(
                matches!(err, CoreError::ConfigError(ref msg) if msg.contains("wasmi")),
                "expected ConfigError mentioning wasmi, got: {err:?}"
            );
            assert!(matches!(records[0].outcome, AuditOutcome::Error { .. }));
        }
    }

    // Untrusted web content requesting virtual directory mounts pauses for human approval.
    let mut phone_app = BrowserApp::new(
        AppHostTarget::Ios,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    )
    .with_wasi_limits(
        WasiResourceLimits::new(10_000, 1024 * 1024, 1_000, vec!["/workspace".to_owned()])
            .expect("valid WASI limits"),
    );
    let untrusted_wasi =
        WasiExecutionRequest::new("untrusted-guest", TrustLevel::UntrustedWebContent);
    assert_eq!(
        phone_app.run_wasi_tool(untrusted_wasi),
        Err(CoreError::WaitingForHuman)
    );
    let phone_records = phone_app.audit_sink().snapshot();
    assert_eq!(
        phone_records.last().map(|r| &r.outcome),
        Some(&AuditOutcome::HumanApprovalRequired)
    );
}

#[test]
fn terminal_command_unconditionally_denied_on_android_ios_tablet_phone_and_untrusted() {
    let valid_req =
        TerminalCommandRequest::new("git", vec!["status".to_owned()], TrustLevel::UserDirect);

    // Android and iOS targets must unconditionally deny terminal commands and direct to WasiSandbox.
    for (target, viewport) in [
        (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
        (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
    ] {
        let mut app = BrowserApp::new(target, BrowserConfig::default(), viewport);
        let tab_id = app.tabs().active_tab().expect("initial tab").id;
        let token =
            mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &valid_req)
                .expect("token minting succeeds in isolation");

        let req_err = app
            .request_terminal_approval(tab_id, &valid_req)
            .expect_err("mobile target must deny terminal approval");
        assert!(
            matches!(req_err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")),
            "unexpected error: {req_err:?}"
        );

        let run_err = app
            .run_terminal_command(valid_req.clone(), Some(token))
            .expect_err("mobile target must deny terminal execution even with token");
        assert!(
            matches!(run_err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")),
            "unexpected error: {run_err:?}"
        );
        assert!(app.audit_sink().snapshot().len() >= 2);
    }

    // Desktop host resized to Tablet or Phone form factor must also unconditionally deny.
    for viewport in [
        ViewportSize::new(840, 1180, 2.0),
        ViewportSize::new(390, 844, 3.0),
    ] {
        let mut app = BrowserApp::new(AppHostTarget::Desktop, BrowserConfig::default(), viewport);
        let tab_id = app.tabs().active_tab().expect("initial tab").id;
        let err = app
            .run_terminal_command(valid_req.clone(), None)
            .expect_err("Tablet/Phone form factor must deny terminal execution");
        assert!(
            matches!(err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")),
            "unexpected error: {err:?}"
        );
        assert!(app.request_terminal_approval(tab_id, &valid_req).is_err());
    }

    // UntrustedWebContent must be unconditionally denied even on Desktop with strict=false.
    let mut non_strict_cfg = BrowserConfig::default();
    non_strict_cfg.privacy.strict_taint_firewall = false;
    let mut desktop_app = BrowserApp::new(
        AppHostTarget::Desktop,
        non_strict_cfg,
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab_id = desktop_app.tabs().active_tab().expect("initial tab").id;
    let untrusted_req = TerminalCommandRequest::new(
        "sh",
        vec!["-c".to_owned(), "whoami".to_owned()],
        TrustLevel::UntrustedWebContent,
    );
    assert!(matches!(
        desktop_app.request_terminal_approval(tab_id, &untrusted_req),
        Err(CoreError::TaintBlocked(_))
    ));
    assert!(matches!(
        desktop_app.run_terminal_command(untrusted_req, None),
        Err(CoreError::TaintBlocked(_))
    ));
}

#[test]
fn desktop_terminal_enforces_human_approval_token_and_feature_gate() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab_id = app.tabs().active_tab().expect("initial tab").id;
    let mut req = TerminalCommandRequest::new(
        "cargo",
        vec![
            "test".to_owned(),
            "--token".to_owned(),
            "Authorization: Bearer super-secret-terminal-token".to_owned(),
        ],
        TrustLevel::ExternalToolOutput,
    );
    req.env
        .insert("SECRET_KEY".to_owned(), "top-secret-env-val".to_owned());

    #[cfg(feature = "desktop-profiles")]
    {
        // Calling run_terminal_command without an approval token enters WaitingForHuman.
        let missing_approval = app
            .run_terminal_command(req.clone(), None)
            .expect_err("missing approval token must pause for human approval");
        assert_eq!(missing_approval, CoreError::WaitingForHuman);
        assert!(matches!(
            app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ));
        assert!(!app.orchestrator().handoff().can_emit_agent_updates());

        // Denied handoff must never mint a token.
        assert!(matches!(
            app.resolve_terminal_approval(
                HandoffResolution::Denied {
                    reason: Some("rejected".to_owned()),
                },
                tab_id,
                &req,
            ),
            Err(CoreError::TaintBlocked(_))
        ));

        // Request approval again, approve via HandoffResolution::Approved, and execute.
        app.request_terminal_approval(tab_id, &req)
            .expect("desktop terminal approval request should enter WaitingForHuman");
        let token = app
            .resolve_terminal_approval(HandoffResolution::Approved, tab_id, &req)
            .expect("human approval should mint TerminalApprovalToken");
        assert!(token.is_human_approved());
        assert_eq!(token.tab_id(), tab_id);

        let result = app
            .run_terminal_command(req.clone(), Some(token))
            .expect("approved desktop terminal command should succeed");
        assert_eq!(result.exit_code, 0);

        // Verify non-pausable audit log recorded events and redacted secrets.
        let records = app.audit_sink().snapshot();
        assert!(records.len() >= 4);
        for rec in &records {
            assert!(!rec.summary.contains("super-secret-terminal-token"));
            assert!(!rec.summary.contains("top-secret-env-val"));
        }
        assert_eq!(
            records.last().map(|r| &r.outcome),
            Some(&AuditOutcome::Allowed)
        );
    }

    #[cfg(not(feature = "desktop-profiles"))]
    {
        // --no-default-features builds must unconditionally deny desktop terminal execution.
        let token = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &req)
            .expect("minting token in core succeeds");
        let err = app
            .run_terminal_command(req, Some(token))
            .expect_err("--no-default-features must deny terminal execution");
        assert!(matches!(err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")));
    }
}

#[test]
fn browser_app_defaults_to_pure_rust_offline_tls_profile() {
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(
        app.tls_provider_profile(),
        TlsProviderProfile::PureRustOfflineDefault
    );
    assert!(app.tls_provider_profile().is_pure_rust());
    assert!(
        !app.tls_provider_profile()
            .supports_post_quantum_x25519mlkem768()
    );
    assert!(app.tls_provider_profile().is_production_release_allowed());
    let diag = app.tls_policy_diagnostic();
    assert!(diag.contains("pure-rust-offline-default"));
    assert!(diag.contains("aws-lc-sys"));
    assert!(diag.contains("ring"));
    assert!(diag.contains("openssl-sys"));
    assert!(diag.contains("native-tls"));
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn browser_app_desktop_os_terminal_runner_enforces_hitl_and_host_target() {
    let work_dir = std::env::temp_dir();

    // Android and iOS targets must fail closed when attaching DesktopOsTerminalRunner.
    for (target, viewport) in [
        (AppHostTarget::Android, ViewportSize::new(840, 1180, 2.0)),
        (AppHostTarget::Ios, ViewportSize::new(390, 844, 3.0)),
    ] {
        let app = BrowserApp::new(target, BrowserConfig::default(), viewport);
        let err = app
            .with_desktop_os_terminal_runner(DesktopTerminalRunnerConfig::with_working_dir(
                &work_dir,
            ))
            .err()
            .expect("mobile host target must reject DesktopOsTerminalRunner");
        assert!(
            matches!(err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")),
            "unexpected error: {err:?}"
        );
    }

    #[cfg(unix)]
    {
        let mut runner_cfg = DesktopTerminalRunnerConfig::with_working_dir(&work_dir);
        runner_cfg.allowed_programs = Some(vec!["/bin/echo".to_owned()]);
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        )
        .with_desktop_os_terminal_runner(runner_cfg)
        .expect("desktop target should attach DesktopOsTerminalRunner");

        let tab_id = app.tabs().active_tab().expect("initial tab").id;
        let req = TerminalCommandRequest::new(
            "/bin/echo",
            vec!["desktop-runner-ok".to_owned()],
            TrustLevel::ExternalToolOutput,
        );

        // Missing HITL approval enters WaitingForHuman without spawning a process.
        let missing = app
            .run_terminal_command(req.clone(), None)
            .expect_err("missing HITL approval must return WaitingForHuman");
        assert_eq!(missing, CoreError::WaitingForHuman);

        // Explicit human approval mints a token and runs the OS process directly.
        let token = app
            .resolve_terminal_approval(HandoffResolution::Approved, tab_id, &req)
            .expect("human approval should mint token");
        let result = app
            .run_terminal_command(req, Some(token))
            .expect("approved desktop OS command should succeed");
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.stdout.trim(), "desktop-runner-ok");
        assert!(!result.truncated);
    }
}

#[test]
fn handle_viewport_resize_atomically_updates_orchestrator_form_factor_and_engine_metrics_preserving_custom_wasi()
 {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use browser_core::DeviceFormFactor;

    struct CountingWasiSandbox {
        calls: Arc<AtomicUsize>,
    }

    impl WasiSandbox for CountingWasiSandbox {
        fn execute_wasi(
            &self,
            _request: &WasiExecutionRequest,
            _limits: &WasiResourceLimits,
        ) -> Result<WasiExecutionResult, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(WasiExecutionResult {
                stdout: "custom-wasi-ok".to_owned(),
                stderr: String::new(),
                exit_code: 0,
                fuel_consumed: 7,
                truncated: false,
            })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_wasi_sandbox(Box::new(CountingWasiSandbox {
        calls: Arc::clone(&calls),
    }));

    assert_eq!(
        app.orchestrator().device_form_factor(),
        DeviceFormFactor::Desktop
    );
    assert_eq!(app.web_engine().viewport_metrics().width, 1440);
    assert_eq!(app.web_engine().viewport_metrics().height, 900);

    // Resize to Phone viewport: orchestrator form factor and engine viewport metrics update
    // atomically without clobbering the custom WASI sandbox.
    app.handle_viewport_resize(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(
        app.orchestrator().device_form_factor(),
        DeviceFormFactor::Phone
    );
    let phone_metrics = app.web_engine().viewport_metrics();
    assert_eq!(phone_metrics.width, 390);
    assert_eq!(phone_metrics.height, 844);
    assert!((phone_metrics.scale_factor - 3.0).abs() < f32::EPSILON);

    let wasi_res = app
        .run_wasi_tool(WasiExecutionRequest::new(
            "custom-helper",
            TrustLevel::UserDirect,
        ))
        .expect("custom WASI sandbox must remain intact after viewport resize");
    assert_eq!(wasi_res.stdout, "custom-wasi-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Attempting to disable strict_taint_firewall via update_settings must fail closed without
    // weakening SandboxExecutionPolicy or disturbing the custom WASI sandbox.
    let mut invalid = app.settings().clone();
    invalid.strict_taint_firewall = false;
    let err = app
        .update_settings(invalid)
        .expect_err("disabling strict_taint_firewall via update_settings must fail closed");
    assert!(matches!(err, CoreError::ConfigError(_)));
    assert_eq!(
        app.orchestrator().device_form_factor(),
        DeviceFormFactor::Phone
    );
    assert!(app.orchestrator().sandbox_policy().is_strict());

    // Valid settings update (toggling adblock) succeeds and keeps the custom WASI sandbox intact.
    let mut valid = app.settings().clone();
    valid.adblock_enabled = true;
    app.update_settings(valid)
        .expect("valid adblock toggle should succeed");
    assert!(web_engine::WebEngineBackend::adblock_enabled(
        app.web_engine()
    ));
    let wasi_res2 = app
        .run_wasi_tool(WasiExecutionRequest::new(
            "custom-helper-2",
            TrustLevel::UserDirect,
        ))
        .expect("custom WASI sandbox must remain intact after update_settings");
    assert_eq!(wasi_res2.stdout, "custom-wasi-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn shared_audit_sink_wasi_sandbox_and_terminal_backend_across_app_and_orchestrator() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agent_mcp::{McpServerInterface, McpToolCall};

    struct CountingWasiSandbox {
        calls: Arc<AtomicUsize>,
    }

    impl WasiSandbox for CountingWasiSandbox {
        fn execute_wasi(
            &self,
            _request: &WasiExecutionRequest,
            _limits: &WasiResourceLimits,
        ) -> Result<WasiExecutionResult, CoreError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(WasiExecutionResult {
                stdout: "shared-wasi".to_owned(),
                stderr: String::new(),
                exit_code: 0,
                fuel_consumed: 3,
                truncated: false,
            })
        }
    }

    struct CountingTerminalBackend {
        calls: Arc<AtomicUsize>,
    }

    impl TerminalBackend for CountingTerminalBackend {
        fn execute_command(
            &self,
            tab_id: browser_core::TabId,
            request: &TerminalCommandRequest,
            approval: TerminalApprovalToken,
        ) -> Result<TerminalCommandResult, CoreError> {
            approval.verify(tab_id, request)?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(TerminalCommandResult::with_bounded_output(
                "shared-terminal".to_owned(),
                String::new(),
                0,
                request.max_output_bytes,
            ))
        }
    }

    let wasi_calls = Arc::new(AtomicUsize::new(0));
    let terminal_calls = Arc::new(AtomicUsize::new(0));
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_audit_sink(Box::new(InMemoryAuditSink::with_capacity(64)))
    .with_wasi_sandbox(Box::new(CountingWasiSandbox {
        calls: Arc::clone(&wasi_calls),
    }))
    .with_terminal_backend(Box::new(CountingTerminalBackend {
        calls: Arc::clone(&terminal_calls),
    }));

    // 1. Audit sink is shared between BrowserApp methods and orchestrator MCP tool calls.
    let _ = app.evaluate_sensitive_action(
        "read_dom",
        ActionSensitivity::ReadOnly,
        TrustLevel::UserDirect,
        "test:app",
    );
    let after_app_action = app.audit_sink().snapshot().len();
    assert_eq!(after_app_action, 1);
    assert_eq!(app.orchestrator().audit_records().len(), 1);

    let _ = app
        .orchestrator_mut()
        .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect))
        .expect("MCP noop_probe should succeed in headless mode");
    assert!(
        app.audit_sink().snapshot().len() > after_app_action,
        "orchestrator MCP tool call must record into BrowserApp's shared AuditSink"
    );
    assert_eq!(
        app.audit_sink().snapshot().len(),
        app.orchestrator().audit_records().len()
    );

    // 2. WASI sandbox is shared between BrowserApp::run_wasi_tool, BrowserApp::wasi_sandbox(),
    // and orchestrator.wasi_sandbox().
    let wasi_req = WasiExecutionRequest::new("shared-mod", TrustLevel::UserDirect);
    let res_app = app
        .run_wasi_tool(wasi_req.clone())
        .expect("BrowserApp::run_wasi_tool should invoke shared WASI sandbox");
    assert_eq!(res_app.stdout, "shared-wasi");
    assert_eq!(wasi_calls.load(Ordering::SeqCst), 1);

    let res_orch = app
        .orchestrator()
        .wasi_sandbox()
        .execute_wasi(&wasi_req, app.wasi_limits())
        .expect("orchestrator.wasi_sandbox() should invoke the same WASI sandbox");
    assert_eq!(res_orch.stdout, "shared-wasi");
    assert_eq!(wasi_calls.load(Ordering::SeqCst), 2);

    // 3. Terminal backend is shared between BrowserApp and orchestrator.
    let tab_id = app.tabs().active_tab().expect("initial tab").id;
    let term_req = TerminalCommandRequest::new(
        "echo",
        vec!["hi".to_owned()],
        TrustLevel::ExternalToolOutput,
    );
    let token1 = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &term_req)
        .expect("human approval token");
    let term_res_app = app
        .terminal_backend()
        .execute_command(tab_id, &term_req, token1)
        .expect("BrowserApp::terminal_backend() should invoke shared backend");
    assert_eq!(term_res_app.stdout, "shared-terminal");
    assert_eq!(terminal_calls.load(Ordering::SeqCst), 1);

    let token2 = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &term_req)
        .expect("human approval token");
    let term_res_orch = app
        .orchestrator()
        .terminal_backend()
        .execute_command(tab_id, &term_req, token2)
        .expect("orchestrator.terminal_backend() should invoke the same backend");
    assert_eq!(term_res_orch.stdout, "shared-terminal");
    assert_eq!(terminal_calls.load(Ordering::SeqCst), 2);
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn terminal_approval_rejects_unprompted_substitution_idle_minting_and_cross_tab_execution() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab1 = app.tabs().active_tab().expect("initial tab1").id;
    let benign_req = TerminalCommandRequest::new(
        "echo",
        vec!["benign".to_owned()],
        TrustLevel::ExternalToolOutput,
    );
    let substituted_req = TerminalCommandRequest::new(
        "echo",
        vec!["substituted-evil".to_owned()],
        TrustLevel::ExternalToolOutput,
    );

    // 1. Idle minting must fail closed with CoreError::TaintBlocked.
    let idle_err = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab1, &benign_req)
        .expect_err("resolve_terminal_approval while idle must fail");
    assert!(matches!(idle_err, CoreError::TaintBlocked(_)));

    // 2. Unprompted command substitution must fail closed and clear pending approval.
    app.request_terminal_approval(tab1, &benign_req)
        .expect("request_terminal_approval should enter WaitingForHuman");
    let subst_err = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab1, &substituted_req)
        .expect_err("substituted command must be rejected");
    assert!(matches!(subst_err, CoreError::TaintBlocked(_)));

    // Pending state was cleared by the failed resolution, so even the original request cannot
    // be resolved without a fresh prompt.
    let replay_resolve_err = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab1, &benign_req)
        .expect_err("cleared pending approval must reject subsequent resolve");
    assert!(matches!(replay_resolve_err, CoreError::TaintBlocked(_)));

    // 3. Cross-tab resolve_terminal_approval must fail closed.
    let tab2 = app.open_tab("https://example.org/tab2").expect("open tab2");
    assert_eq!(app.tabs().active_tab().expect("active tab").id, tab2);
    app.request_terminal_approval(tab1, &benign_req)
        .expect("request_terminal_approval for tab1 should succeed");
    let wrong_tab_resolve_err = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab2, &benign_req)
        .expect_err("resolving pending tab1 approval with tab2 must fail");
    assert!(matches!(wrong_tab_resolve_err, CoreError::TaintBlocked(_)));

    // 4. Cross-tab execution: a token minted for tab1 must be rejected when tab2 is active.
    app.request_terminal_approval(tab1, &benign_req)
        .expect("request_terminal_approval for tab1 should succeed");
    let tab1_token = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab1, &benign_req)
        .expect("matching tab1 approval should mint token");
    assert_eq!(tab1_token.tab_id(), tab1);
    assert_eq!(app.tabs().active_tab().expect("active tab").id, tab2);

    let cross_tab_exec_err = app
        .run_terminal_command(benign_req.clone(), Some(tab1_token))
        .expect_err("executing tab1 token while tab2 is active must fail");
    assert!(matches!(cross_tab_exec_err, CoreError::TaintBlocked(_)));

    // 5. Executing a token bound to the currently active tab (tab2) succeeds once.
    app.request_terminal_approval(tab2, &benign_req)
        .expect("request_terminal_approval for tab2 should succeed");
    let tab2_token = app
        .resolve_terminal_approval(HandoffResolution::Approved, tab2, &benign_req)
        .expect("matching tab2 approval should mint token");
    let out = app
        .run_terminal_command(benign_req, Some(tab2_token))
        .expect("executing tab2 token while tab2 is active should succeed");
    assert_eq!(out.exit_code, 0);
}

#[test]
fn vault_config_and_rights_evaluator_forward_to_orchestrator() {
    use std::sync::Arc;

    use browser_core::{
        ByokProviderRef, LlmProviderId, OfflineRightsFetcher, OriginRightsBundle, RightsDecision,
        VaultKeyHandle,
    };

    let provider = ByokProviderRef::new(
        LlmProviderId::new("openai").expect("valid provider id"),
        Some("https://api.openai.com/v1".to_owned()),
        VaultKeyHandle::new("openai-prod-key").expect("valid key handle"),
    )
    .expect("valid provider ref");
    let vault = VaultConfig {
        providers: vec![provider],
    };

    let fetcher = OfflineRightsFetcher::new().with_origin(
        "https://blocked.example",
        OriginRightsBundle {
            robots_txt: Some("User-agent: *\nDisallow: /".to_owned()),
            tdmrep_json: None,
        },
    );
    let evaluator = RightsPolicyEvaluator::new("custom-agent", Arc::new(fetcher));

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_vault_config(vault.clone())
    .with_rights_evaluator(evaluator);

    assert_eq!(app.vault_config(), &vault);
    assert_eq!(app.orchestrator().vault_config(), &vault);
    assert_eq!(app.rights_evaluator().user_agent(), "custom-agent");
    assert_eq!(
        app.orchestrator().rights_evaluator().user_agent(),
        "custom-agent"
    );
    assert!(matches!(
        app.rights_evaluator().evaluate_url(
            "https://blocked.example/private",
            ControlMode::AutonomousAgent,
            None,
        ),
        RightsDecision::BlockAutomatedIngestion { .. }
    ));
    assert!(matches!(
        app.orchestrator().rights_evaluator().evaluate_url(
            "https://blocked.example/private",
            ControlMode::AutonomousAgent,
            None,
        ),
        RightsDecision::BlockAutomatedIngestion { .. }
    ));

    // Runtime setters also forward to orchestrator.
    let empty_vault = VaultConfig::default();
    app.set_vault_config(empty_vault.clone());
    assert_eq!(app.orchestrator().vault_config(), &empty_vault);

    app.set_rights_evaluator(RightsPolicyEvaluator::new(
        "updated-agent",
        Arc::new(OfflineRightsFetcher::new()),
    ));
    assert_eq!(
        app.orchestrator().rights_evaluator().user_agent(),
        "updated-agent"
    );
    assert_eq!(
        app.orchestrator().rights_evaluator().evaluate_url(
            "https://blocked.example/private",
            ControlMode::AutonomousAgent,
            None,
        ),
        RightsDecision::Allow
    );
}

#[test]
fn normalize_document_uses_universal_normalizer_for_html_through_orchestrator() {
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );

    let html_input = NormalizationInput {
        source_uri: "https://example.org/snippet.html".to_owned(),
        mime_type: "text/html".to_owned(),
        content: "<!doctype html><html><body><h1>Title</h1><pre><code>fn demo() {\n    let x = 1;\n}</code></pre></body></html>".to_owned(),
    };
    let bundle = app
        .normalize_document(&html_input)
        .expect("UniversalNormalizer in orchestrator must normalize text/html");
    assert!(bundle.markdown.contains("Title"));
    assert!(!bundle.code_blocks.is_empty());
    assert!(bundle.code_blocks[0].content.contains("    let x = 1;"));
}

#[test]
fn clear_browsing_data_resets_orchestrator_engine_and_clears_drm_notices_preserving_tabs_unless_requested()
 {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    let _second_tab = app
        .open_tab("https://stream.example/watch")
        .expect("open second tab");
    assert_eq!(app.tabs().list_tabs().len(), 2);

    app.web_engine_mut().load_html(
        "https://stream.example/watch",
        r#"<!doctype html><html><body><h1>Stream</h1><script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script></body></html>"#,
    );
    app.sync_compatibility_notices();
    assert!(!app.ui().compatibility_notices().is_empty());
    assert_eq!(
        app.orchestrator().engine().extract_semantic_graph().url,
        "https://stream.example/watch"
    );

    // Clearing cache/cookies with open_tabs = false resets the orchestrator's engine and
    // clears stale DRM notices while preserving open tabs.
    let partial_scope = ClearBrowsingDataScope {
        history: false,
        cookies: true,
        storage: false,
        cache: true,
        open_tabs: false,
    };
    let partial_receipt = app.clear_browsing_data(partial_scope);
    assert_eq!(partial_receipt.tabs_closed, 0);
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert!(app.ui().compatibility_notices().is_empty());
    assert!(app.orchestrator().diagnostics().is_empty());
    assert_eq!(
        app.orchestrator().engine().extract_semantic_graph().url,
        "about:blank"
    );

    // Clearing with open_tabs = true closes all tabs.
    let full_receipt = app.clear_browsing_data(ClearBrowsingDataScope {
        history: true,
        cookies: true,
        storage: true,
        cache: true,
        open_tabs: true,
    });
    assert_eq!(full_receipt.tabs_closed, 2);
    assert!(app.tabs().list_tabs().is_empty());
}

#[test]
fn host_bridge_selects_graphics_stack_profile_per_host_target() {
    let desktop_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(
        desktop_app.host_bridge().preferred_stack(),
        GraphicsStackProfile::UnifiedWgpu30Egui
    );

    let android_tablet_app = BrowserApp::new(
        AppHostTarget::Android,
        BrowserConfig::default(),
        ViewportSize::new(840, 1180, 2.0),
    );
    assert_eq!(
        android_tablet_app.host_bridge().preferred_stack(),
        GraphicsStackProfile::MobileNativeHost
    );

    let ios_phone_app = BrowserApp::new(
        AppHostTarget::Ios,
        BrowserConfig::default(),
        ViewportSize::new(390, 844, 3.0),
    );
    assert_eq!(
        ios_phone_app.host_bridge().preferred_stack(),
        GraphicsStackProfile::MobileNativeHost
    );
}

#[test]
fn initial_gui_startup_enqueues_attach_surface_and_headless_starts_empty() {
    let mut gui_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 2.0),
    );
    assert_eq!(
        gui_app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );
    let initial_commands = gui_app.drain_host_commands();
    assert_eq!(
        initial_commands,
        vec![UiHostCommand::AttachSurface {
            viewport: ViewportSize::new(1440, 900, 2.0),
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }]
    );
    assert!(gui_app.drain_host_commands().is_empty());

    let mut headless_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(
        headless_app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );
    assert!(headless_app.drain_host_commands().is_empty());
}

#[test]
fn repeated_hot_swap_mode_cycles_enqueue_host_commands_and_preserve_event_loop_generation() {
    use browser_ui::{HeadlessStubUiHost, UiHost};

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 2.0),
    );
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);

    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );
    assert!(!app.ui().is_accessibility_attached());
    assert!(app.drain_host_commands().is_empty());

    for cycle in 1..=4_u64 {
        // Headless -> Gui
        app.hot_swap_mode(ExecutionMode::Gui);
        assert!(app.ui().is_accessibility_attached());

        let gui_commands = app.drain_host_commands();
        assert_eq!(
            gui_commands,
            vec![UiHostCommand::AttachSurface {
                viewport: ViewportSize::new(1440, 900, 2.0),
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            }]
        );
        for cmd in gui_commands {
            if let Some(event) = host.apply_command(cmd).expect("attach command succeeds") {
                app.process_host_event(event);
            }
        }
        assert_eq!(
            app.surface_attachment_state(),
            SurfaceAttachmentState::Attached {
                viewport: ViewportSize::new(1440, 900, 2.0),
                scale_factor: 2.0,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
            }
        );
        assert_eq!(app.host_bridge().headless_to_gui_transitions(), cycle);
        assert_eq!(host.event_loop_generation(), 1);

        // Gui -> Headless
        app.hot_swap_mode(ExecutionMode::Headless);
        assert!(!app.ui().is_accessibility_attached());

        let headless_commands = app.drain_host_commands();
        assert_eq!(headless_commands, vec![UiHostCommand::DetachSurface]);
        for cmd in headless_commands {
            if let Some(event) = host.apply_command(cmd).expect("detach command succeeds") {
                app.process_host_event(event);
            }
        }
        assert_eq!(
            app.surface_attachment_state(),
            SurfaceAttachmentState::Detached
        );
        assert_eq!(app.host_bridge().gui_to_headless_transitions(), cycle);
        assert_eq!(host.event_loop_generation(), 1);
    }

    assert_eq!(host.attach_count(), 4);
    assert_eq!(host.detach_count(), 4);
    assert_eq!(host.event_loop_generation(), 1);
    assert_eq!(host.attachment_state(), SurfaceAttachmentState::Detached);
}

#[test]
fn handle_viewport_resize_enqueues_update_viewport_with_accurate_geometry() {
    use browser_ui::{HeadlessStubUiHost, ViewportOrientation};

    let mut app = BrowserApp::new(
        AppHostTarget::Ios,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(390, 844, 3.0),
    );
    let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::MobileNativeHost);

    // Process initial AttachSurface command.
    for cmd in app.drain_host_commands() {
        if let Some(event) = host.apply_command(cmd).expect("initial attach succeeds") {
            app.process_host_event(event);
        }
    }
    assert!(app.surface_attachment_state().is_attached());

    // Rotate to landscape with safe-area insets and updated DPR.
    let resized_viewport = ViewportSize::new(844, 390, 2.0);
    let safe_area = SafeAreaInsets {
        top: 0,
        bottom: 21,
        left: 47,
        right: 47,
    };
    app.handle_viewport_resize(resized_viewport, safe_area);
    assert_eq!(app.layout().orientation, ViewportOrientation::Landscape);
    assert_eq!(app.layout().viewport, resized_viewport);

    let commands = app.drain_host_commands();
    assert_eq!(
        commands,
        vec![UiHostCommand::UpdateViewport {
            viewport: resized_viewport,
        }]
    );
    for cmd in commands {
        if let Some(event) = host
            .apply_command(cmd)
            .expect("update viewport command succeeds")
        {
            app.process_host_event(event);
        }
    }
    assert_eq!(
        app.surface_attachment_state()
            .viewport()
            .map(|vp| vp.scale_factor),
        Some(2.0)
    );
}

#[test]
fn process_host_event_synchronizes_surface_attachment_across_attach_detach_and_surface_lost() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 720, 1.0),
    );

    let attached_viewport = ViewportSize::new(1280, 720, 1.5);
    app.process_host_event(UiHostEvent::SurfaceAttached {
        viewport: attached_viewport,
        scale_factor: 1.5,
        stack: GraphicsStackProfile::UnifiedWgpu30Egui,
    });
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: attached_viewport,
            scale_factor: 1.5,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    assert_eq!(app.host_bridge().headless_to_gui_transitions(), 1);

    // Scale factor change and redraw events update bridge state cleanly.
    app.process_host_event(UiHostEvent::ScaleFactorChanged { scale_factor: 2.0 });
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Attached {
            viewport: ViewportSize::new(1280, 720, 2.0),
            scale_factor: 2.0,
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }
    );
    app.process_host_event(UiHostEvent::RedrawRequested);
    assert_eq!(app.host_bridge().redraw_requests_received(), 1);

    // Simulate window close request and unexpected surface loss (SurfaceDetached).
    app.process_host_event(UiHostEvent::WindowCloseRequested);
    assert!(app.host_bridge().window_close_requested());
    app.process_host_event(UiHostEvent::SurfaceDetached);
    assert_eq!(
        app.surface_attachment_state(),
        SurfaceAttachmentState::Detached
    );
    assert_eq!(app.host_bridge().gui_to_headless_transitions(), 1);

    // Hot-swapping back to GUI after surface loss re-enqueues AttachSurface cleanly.
    app.hot_swap_mode(ExecutionMode::Gui);
    let recovery_commands = app.drain_host_commands();
    assert_eq!(
        recovery_commands,
        vec![UiHostCommand::AttachSurface {
            viewport: ViewportSize::new(1280, 720, 1.0),
            stack: GraphicsStackProfile::UnifiedWgpu30Egui,
        }]
    );
}

#[test]
fn with_config_path_persists_all_granular_settings_fields_across_restart() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use browser_core::{AgentAutonomyLevel, CONFIG_SCHEMA_VERSION};
    use browser_ui::{GranularSettingsModel, ShortcutAction, ShortcutBinding};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = std::env::temp_dir().join(format!(
        "rust-browser-app-cfg-persist-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&root);
    let config_path = root.join("nested-profile").join("config.toml");

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_config_path(&config_path);
    assert_eq!(app.config_path(), Some(config_path.as_path()));

    let mut updated = GranularSettingsModel {
        adblock_enabled: false,
        strict_taint_firewall: true,
        zero_token_sleep_enabled: true,
        autonomy_level: AgentAutonomyLevel::ReadOnly,
        high_contrast_mode: true,
        font_scale: 2.0,
        prefers_reduced_motion: true,
        ui_language: "de-DE".to_owned(),
        ..GranularSettingsModel::default()
    };
    updated.remap_shortcut(
        ShortcutAction::FocusUrlBar,
        ShortcutBinding::new("K", true, false, false, false),
    );
    app.update_settings(updated.clone())
        .expect("valid settings update should persist config.toml");
    assert!(!web_engine::WebEngineBackend::adblock_enabled(
        app.web_engine()
    ));

    let loaded = BrowserConfig::load_or_migrate_file(&config_path)
        .expect("saved config.toml should reload cleanly");
    assert_eq!(loaded.source_schema_version, Some(CONFIG_SCHEMA_VERSION));
    assert!(!loaded.migrated);

    let restarted = BrowserApp::new(
        AppHostTarget::Desktop,
        loaded.config,
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(restarted.settings(), &updated);
    assert!(!web_engine::WebEngineBackend::adblock_enabled(
        restarted.web_engine()
    ));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn update_settings_toggles_live_adblock_and_fails_closed_on_invalid_config() {
    use web_engine::WebEngineBackend as _;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    );
    assert!(!app.web_engine().adblock_enabled());

    let mut enable_adblock = app.settings().clone();
    enable_adblock.adblock_enabled = true;
    app.update_settings(enable_adblock.clone())
        .expect("enabling adblock should succeed");
    assert!(app.web_engine().adblock_enabled());
    assert!(app.config().privacy.adblock_enabled);

    let mut invalid_sleep = app.settings().clone();
    invalid_sleep.adblock_enabled = false;
    invalid_sleep.zero_token_sleep_enabled = false;
    let err = app
        .update_settings(invalid_sleep)
        .expect_err("disabling zero_token_sleep_enabled must fail closed");
    assert!(matches!(err, CoreError::ConfigError(_)));
    // Failed validation must not mutate in-memory config, UI settings, or live engine state.
    assert!(app.web_engine().adblock_enabled());
    assert_eq!(app.settings(), &enable_adblock);
    assert!(app.config().agent.zero_token_sleep_enabled);

    let mut disable_adblock = app.settings().clone();
    disable_adblock.adblock_enabled = false;
    app.update_settings(disable_adblock)
        .expect("disabling adblock should succeed");
    assert!(!app.web_engine().adblock_enabled());
    assert!(!app.config().privacy.adblock_enabled);
}

#[test]
fn terminal_approval_prompt_formats_plain_language_preview_without_debug_dumps() {
    use crate::sandbox_terminal::format_terminal_approval_prompt;

    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Zero arguments and zero environment variables.
    let no_args = format_terminal_approval_prompt("ls", &[], 0, digest);
    assert_eq!(
        no_args,
        "Approve desktop terminal command `ls` (0 environment variables, fingerprint 0123456789ab)?"
    );
    assert!(!no_args.contains("args="));
    assert!(!no_args.contains("sha256="));
    assert!(!no_args.contains("env_vars="));
    assert!(!no_args.contains("[]"));

    // Arguments with spaces, empty argument, redacted value, and singular env var.
    let with_args = format_terminal_approval_prompt(
        "cargo",
        &[
            "test".to_owned(),
            "--message".to_owned(),
            "hello world".to_owned(),
            "".to_owned(),
            "[REDACTED]".to_owned(),
        ],
        1,
        digest,
    );
    assert_eq!(
        with_args,
        "Approve desktop terminal command `cargo test --message \"hello world\" \"\" [REDACTED]` (1 environment variable, fingerprint 0123456789ab)?"
    );
    assert!(!with_args.contains("args="));
    assert!(!with_args.contains("sha256="));
    assert!(!with_args.contains("env_vars="));

    #[cfg(feature = "desktop-profiles")]
    {
        use agent_mcp::McpServerInterface as _;

        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            ViewportSize::new(1440, 900, 1.0),
        );
        let tab_id = app.tabs().active_tab().expect("initial tab").id;
        let mut req = TerminalCommandRequest::new(
            "cargo",
            vec![
                "test".to_owned(),
                "--label".to_owned(),
                "plain language check".to_owned(),
                "Authorization: Bearer example-credential-value".to_owned(),
            ],
            TrustLevel::ExternalToolOutput,
        );
        req.env
            .insert("CUSTOM_FLAG".to_owned(), "example-env-value".to_owned());

        app.request_terminal_approval(tab_id, &req)
            .expect("desktop terminal approval request should enter WaitingForHuman");

        let prompt = &app
            .orchestrator()
            .pending_elicitation()
            .expect("pending elicitation recorded")
            .prompt;
        assert!(prompt.starts_with(
            "Approve desktop terminal command `cargo test --label \"plain language check\" "
        ));
        assert!(prompt.contains("(1 environment variable, fingerprint "));
        assert!(!prompt.contains("args="));
        assert!(!prompt.contains("sha256="));
        assert!(!prompt.contains("env_vars="));
        assert!(!prompt.contains("example-credential-value"));
        assert!(!prompt.contains("example-env-value"));

        // Structured AuditRecord remains intact for diagnostic logging.
        let records = app.audit_sink().snapshot();
        let last = records.last().expect("audit record recorded");
        assert!(last.summary.contains("terminal_approval_requested"));
        assert!(last.summary.contains("program=cargo"));
        assert!(last.summary.contains("args=["));
        assert!(!last.summary.contains("example-credential-value"));
    }
}
