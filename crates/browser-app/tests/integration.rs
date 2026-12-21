use std::future::Future;
use std::task::{Context, Poll, Waker};

use agent_mcp::{AgentError, GroundingEndpoint, GroundingRequest, SharedStateOrchestrator};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    BrowserConfig, ControlMode, CoreError, DefaultTaintFirewall, ExecutionMode, HandoffReason,
    HandoffState, NavigationPolicy, TrustLevel, ViewportSize,
};
use browser_migrator::PortableMigrationBundle;
use browser_ui::{LayoutMode, SafeAreaInsets};
use file_normalizer::NormalizationInput;
use media_describer::{MediaKind, MediaMetadata};
use web_engine::PureRustWebEngine;

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut pinned = Box::pin(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("metadata fallback media describer should resolve immediately"),
    }
}

#[test]
fn cross_device_app_embedding_hot_swap_and_subsystem_boundaries() {
    for (target, viewport, expected_layout) in [
        (
            AppHostTarget::Desktop,
            ViewportSize::new(1440, 900, 1.0),
            LayoutMode::DesktopMultiPane,
        ),
        (
            AppHostTarget::Android,
            ViewportSize::new(840, 1180, 2.0),
            LayoutMode::TabletSplitView,
        ),
        (
            AppHostTarget::Ios,
            ViewportSize::new(390, 844, 3.0),
            LayoutMode::PhoneCompactSinglePane,
        ),
    ] {
        let mut app = BrowserApp::new(
            target,
            BrowserConfig {
                execution_mode: ExecutionMode::Headless,
                ..BrowserConfig::default()
            },
            viewport,
        );
        let summary = app.status_summary();
        assert_eq!(summary.host_target, target);
        assert_eq!(summary.execution_mode, ExecutionMode::Headless);
        assert_eq!(summary.layout_mode, expected_layout);
        assert_eq!(summary.active_tab_count, 1);
        assert_eq!(
            summary.desktop_profiles_enabled,
            browser_migrator::DESKTOP_PROFILES_ENABLED
        );

        let tab_id = app
            .open_tab("https://www.rust-lang.org")
            .expect("public tab opens");
        assert_eq!(app.status_summary().active_tab_count, 2);

        app.hot_swap_mode(ExecutionMode::Gui);
        assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
        assert_eq!(app.status_summary().handoff_badge, "Human Mode");
        assert_eq!(app.status_summary().active_tab_count, 2);

        app.close_tab(tab_id).expect("tab closes");
        assert_eq!(app.status_summary().active_tab_count, 1);

        // Resize to compact phone with notch safe-area insets
        app.handle_viewport_resize(
            ViewportSize::new(375, 812, 3.0),
            SafeAreaInsets {
                top: 44,
                bottom: 34,
                left: 0,
                right: 0,
            },
        );
        assert_eq!(
            app.status_summary().layout_mode,
            LayoutMode::PhoneCompactSinglePane
        );

        // SSRF blocking through BrowserApp::open_tab
        assert!(matches!(
            app.open_tab("http://127.0.0.1:8080/internal"),
            Err(CoreError::NavigationBlocked(_))
        ));

        // Document normalization boundary
        let normalized = app
            .normalize_document(&NormalizationInput {
                source_uri: "https://example.org/notes.md".to_owned(),
                mime_type: "text/markdown".to_owned(),
                content: "# Title\n\n```rust\n    fn indented() {}\n```\n".to_owned(),
            })
            .expect("markdown normalizes");
        assert!(normalized.markdown.contains("    fn indented() {}"));
        assert_eq!(normalized.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(normalized.provenance, "https://example.org/notes.md");

        // Portable migration export boundary
        let exported = app
            .export_portable_bundle(&PortableMigrationBundle::default())
            .expect("portable bundle exports");
        assert!(exported.contains("\"schema_version\": 1"));

        // Async media describer boundary
        let media = MediaMetadata {
            uri: "https://example.org/hero.png".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(1200),
            height: Some(630),
            duration_ms: None,
            alt_text: Some("Hero banner".to_owned()),
        };
        let desc = block_on_ready(app.describe_media(&media)).expect("media described");
        assert_eq!(desc.summary, "Hero banner");
        assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(desc.provenance, "https://example.org/hero.png");
    }
}

#[test]
fn real_cross_crate_wiring_orchestrator_with_pure_rust_web_engine() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://docs.example.org/guide",
        r#"<!doctype html>
<html>
  <head><title>Integration Guide</title></head>
  <body>
    <main>
      <h1>Rust Browser</h1>
      <button id="go">Launch</button>
      <a href="https://docs.example.org/next">Next Page</a>
    </main>
  </body>
</html>"#,
    );

    let mut orchestrator = SharedStateOrchestrator::with_policies(
        engine,
        ControlMode::HeadlessGrounding,
        DefaultTaintFirewall::new(true),
        NavigationPolicy::default(),
    );

    // Ground a trusted user-direct URL with Set-of-Mark overlays
    let response = orchestrator
        .ground(GroundingRequest {
            url: "https://docs.example.org/guide".to_owned(),
            include_set_of_mark: true,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("trusted grounding should succeed");
    assert_ne!(response.semantic_diff.current_root_hash, 0);
    assert!(response.set_of_mark.is_some());

    // Untrusted navigation triggers HITL approval and suspends emissions
    let hitl_err = orchestrator
        .ground(GroundingRequest {
            url: "https://untrusted.example.org/phish".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UntrustedWebContent,
            tab_id: None,
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect_err("untrusted grounding must require human approval");
    assert!(matches!(hitl_err, AgentError::HumanApprovalRequired(_)));
    assert!(!orchestrator.handoff().can_emit_agent_updates());

    // Human resumes control to AutonomousAgent
    let resumed = orchestrator
        .resume_from_human(Some(ControlMode::AutonomousAgent))
        .expect("human resume should succeed");
    assert_eq!(resumed, ControlMode::AutonomousAgent);
    assert!(orchestrator.handoff().can_emit_agent_updates());

    // resume_from_human resets and re-seeds the current root hash, so 3 consecutive identical
    // actions trip the anti-loop circuit breaker.
    let req = || GroundingRequest {
        url: "https://docs.example.org/guide".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
        tab_id: None,
        channel_selection: None,
        include_full_bundle: false,
    };
    assert!(orchestrator.ground(req()).is_ok());
    assert!(orchestrator.ground(req()).is_ok());
    assert!(matches!(
        orchestrator.ground(req()),
        Err(AgentError::CircuitBreakerTripped)
    ));
    assert!(matches!(
        orchestrator.handoff().state(),
        HandoffState::WaitingForHuman {
            reason: HandoffReason::CircuitBreakerTripped,
            token_emissions_suspended: true,
            ..
        }
    ));
}

#[test]
fn browser_app_per_tab_isolation_tab2_breaker_and_emergency_stop_wiring() {
    use agent_mcp::{McpServerInterface, McpToolCall};
    use browser_core::{TabId, TabManager};
    use browser_ui::InputEvent;

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let tab1 = app.tabs().active_tab().expect("initial tab").id;
    let tab2 = app
        .open_tab("https://untrusted.example")
        .expect("tab 2 opens");
    assert_eq!(tab1, TabId(1));
    assert_eq!(tab2, TabId(2));

    // Distinct storage partitions per tab
    assert_ne!(
        app.tabs().get_tab(tab1).unwrap().storage_partition,
        app.tabs().get_tab(tab2).unwrap().storage_partition
    );

    // Tab 1 bank navigation never leaks root hash into Tab 2 grounding diff
    let bank_resp = app
        .orchestrator_mut()
        .handle_tool_call(
            McpToolCall::navigate("https://bank.example", TrustLevel::UserDirect).with_tab_id(tab1),
        )
        .expect("tab 1 navigate");
    let bank_hash = bank_resp.payload["root_hash"].as_u64().unwrap();

    let untrusted = app
        .orchestrator_mut()
        .ground(GroundingRequest {
            url: "https://untrusted.example/page".to_owned(),
            include_set_of_mark: false,
            viewport_width: 1280,
            viewport_height: 720,
            trust: TrustLevel::UserDirect,
            tab_id: Some(tab2),
            channel_selection: None,
            include_full_bundle: false,
        })
        .expect("tab 2 ground");
    assert_ne!(untrusted.semantic_diff.previous_root_hash, bank_hash);
    assert!(
        !untrusted.semantic_diff.added.is_empty() || !untrusted.semantic_diff.modified.is_empty()
    );
    assert!(untrusted.projected_bundle.is_some());
    assert!(untrusted.normalized_bundle.is_none());

    // Tripping breaker on Tab 2 emits elicitation targeting TabId(2)
    let probe2 = McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(tab2);
    assert!(
        app.orchestrator_mut()
            .handle_tool_call(probe2.clone())
            .is_ok()
    );
    assert!(
        app.orchestrator_mut()
            .handle_tool_call(probe2.clone())
            .is_ok()
    );
    assert_eq!(
        app.orchestrator_mut().handle_tool_call(probe2),
        Err(AgentError::CircuitBreakerTripped)
    );
    assert_eq!(
        app.orchestrator()
            .pending_elicitation()
            .map(|req| req.tab_id),
        Some(TabId(2))
    );

    // Resume and test EmergencyStopHotkey wiring through BrowserApp::handle_input
    app.orchestrator_mut()
        .resume_from_human(Some(ControlMode::HeadlessGrounding))
        .expect("resume should succeed");
    assert!(app.handle_input(InputEvent::EmergencyStopHotkey));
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
    assert_eq!(
        app.orchestrator_mut()
            .handle_tool_call(McpToolCall::noop_probe(TrustLevel::UserDirect).with_tab_id(tab1)),
        Err(AgentError::ZeroTokenSleepActive)
    );
}

#[test]
fn browser_app_ingestion_enforces_uri_validation_and_mandatory_taint_provenance() {
    use file_normalizer::NormalizerError;
    use media_describer::MediaError;

    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 800, 1.0),
    );

    // Disallowed URI schemes must be rejected on both document normalization and media description.
    for bad_uri in [
        "file:///etc/hosts",
        "javascript:alert(1)",
        "data:text/plain,INERT_PROMPT_MARKER",
        "",
    ] {
        let norm_input = NormalizationInput {
            source_uri: bad_uri.to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: "Doc body\n```text\nINERT_PROMPT_MARKER\n```\n".to_owned(),
        };
        assert!(
            matches!(
                app.normalize_document(&norm_input),
                Err(NormalizerError::InvalidSourceUri(_))
            ),
            "BrowserApp::normalize_document must reject '{bad_uri}'"
        );

        let media_meta = MediaMetadata {
            uri: bad_uri.to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(64),
            height: Some(64),
            duration_ms: None,
            alt_text: Some("INERT_PROMPT_MARKER".to_owned()),
        };
        let media_result = block_on_ready(app.describe_media(&media_meta));
        if bad_uri.trim().is_empty() {
            assert_eq!(media_result, Err(MediaError::EmptyUri));
        } else {
            assert!(
                matches!(media_result, Err(MediaError::InvalidUri(_))),
                "BrowserApp::describe_media must reject '{bad_uri}', got {media_result:?}"
            );
        }
    }

    // Valid HTTPS inputs must carry mandatory UntrustedWebContent taint provenance.
    let valid_doc = app
        .normalize_document(&NormalizationInput {
            source_uri: "https://example.org/article.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: "Doc body\n```text\nINERT_PROMPT_MARKER\n```\n".to_owned(),
        })
        .expect("valid https document should normalize");
    assert_eq!(valid_doc.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(valid_doc.provenance, "https://example.org/article.md");
    let tainted_doc = valid_doc.into_tainted();
    assert_eq!(tainted_doc.trust(), TrustLevel::UntrustedWebContent);
    assert_eq!(tainted_doc.provenance(), "https://example.org/article.md");

    let valid_media = block_on_ready(app.describe_media(&MediaMetadata {
        uri: "https://example.org/banner.png".to_owned(),
        kind: MediaKind::Image,
        mime_type: "image/png".to_owned(),
        width: Some(64),
        height: Some(64),
        duration_ms: None,
        alt_text: Some("INERT_PROMPT_MARKER".to_owned()),
    }))
    .expect("valid https media should describe");
    assert_eq!(valid_media.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(valid_media.provenance, "https://example.org/banner.png");
    let tainted_media = valid_media.into_tainted();
    assert_eq!(tainted_media.trust(), TrustLevel::UntrustedWebContent);
    assert_eq!(tainted_media.provenance(), "https://example.org/banner.png");
}

#[test]
fn browser_app_end_to_end_touch_pointer_keyboard_and_form_factor_routing() {
    use browser_core::{DeviceFormFactor, TabManager, TaintDecision};
    use browser_ui::{
        ChromeFocusTarget, ChromePlacement, InputEvent, InputOutcome, PointerButton,
        SafetyPromptActionKind, SafetyPromptModel, SwipeDirection, UiCommand,
    };

    // 1. Form-factor override forces Phone layout on a 1440x900 desktop viewport and survives resize.
    let mut phone_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            default_homepage: "https://root.example".to_owned(),
            form_factor_override: Some(DeviceFormFactor::Phone),
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    assert_eq!(phone_app.layout().mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(
        phone_app.layout().chrome_placement,
        ChromePlacement::BottomReachableBar
    );

    phone_app.handle_viewport_resize(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    let phone_layout = phone_app.layout();
    assert_eq!(phone_layout.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(phone_layout.min_touch_target_px, 48);
    assert!(
        phone_layout
            .safe_area_rect
            .contains_rect(&phone_layout.chrome_bar_rect)
    );
    assert!(
        phone_layout
            .safe_area_rect
            .contains_rect(&phone_layout.web_viewport_rect)
    );
    assert!(
        !phone_layout
            .chrome_bar_rect
            .intersects(&phone_layout.web_viewport_rect)
    );

    let root_tab = phone_app.tabs().active_tab().expect("root tab").id;
    let child_tab = phone_app
        .open_child_tab(root_tab, "https://child.example")
        .expect("child tab");
    assert_eq!(phone_app.ui().url_bar().value, "https://child.example");

    // 2. TouchSwipe Right opens phone tab drawer; TouchTap on expand chevron collapses root_tab;
    //    TouchTap on root tab row selects root_tab; TouchSwipe Left closes the drawer.
    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Right,
            distance_px: 72.0,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::TabTree,
        }
    );
    assert!(phone_app.ui().is_tab_drawer_open());

    let chevron_center = phone_app
        .ui()
        .tab_expand_toggle_rect(0)
        .expect("root tab expand chevron")
        .center();
    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchTap {
            x: chevron_center.0,
            y: chevron_center.1,
            finger_id: 1,
        }),
        InputOutcome::Command(UiCommand::ToggleTabExpanded {
            tab_id: root_tab,
            expanded: false,
        })
    );
    assert!(!phone_app.tabs().get_tab(root_tab).expect("root").expanded);
    assert!(
        !phone_app
            .ui()
            .tab_tree()
            .node(child_tab)
            .expect("child")
            .visible
    );

    let root_row = phone_app.ui().tab_row_rect(0).expect("root row");
    // Tap to the right of the expand chevron to select the tab row itself.
    let select_x = (root_row.right().saturating_sub(8)) as f32;
    let select_y = root_row.center().1;
    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchTap {
            x: select_x,
            y: select_y,
            finger_id: 1,
        }),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: root_tab })
    );
    assert_eq!(phone_app.tabs().active_tab().expect("active").id, root_tab);
    assert_eq!(phone_app.orchestrator().active_tab_id(), root_tab);
    assert_eq!(phone_app.ui().url_bar().value, "https://root.example");

    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Left,
            distance_px: 72.0,
        }),
        InputOutcome::FocusChanged {
            target: ChromeFocusTarget::WebViewport,
        }
    );
    assert!(!phone_app.ui().is_tab_drawer_open());

    // 3. TouchTap and TouchSwipe::Down on bottom-sheet SafetyPromptModel keep taint gates fail-closed.
    let decision = TaintDecision::RequireHumanApproval {
        reason: "untrusted form submission".to_owned(),
    };
    let prompt = SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
        .expect("prompt for RequireHumanApproval");
    let prompt_geom = prompt.compute_layout(&phone_app.layout());
    phone_app.ui_mut().open_safety_prompt(prompt);

    let deny_center = prompt_geom.action_rects[0].center();
    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchTap {
            x: deny_center.0,
            y: deny_center.1,
            finger_id: 1,
        }),
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt {
            action: SafetyPromptActionKind::Deny,
        })
    );
    assert!(phone_app.ui().active_safety_prompt().is_none());

    // Re-open and dismiss with downward swipe.
    let prompt2 = SafetyPromptModel::from_taint_decision(&decision, "dom:form#checkout")
        .expect("second prompt");
    phone_app.ui_mut().open_safety_prompt(prompt2);
    assert_eq!(
        phone_app.handle_input_command(InputEvent::TouchSwipe {
            direction: SwipeDirection::Down,
            distance_px: 80.0,
        }),
        InputOutcome::Command(UiCommand::DismissSafetyPrompt)
    );
    assert!(phone_app.ui().active_safety_prompt().is_none());

    // 4. Desktop PointerClick on docked tab sidebar and EmergencyStop button, plus resize focus reconciliation.
    let mut desktop_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            default_homepage: "https://first.example".to_owned(),
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    );
    let first_tab = desktop_app.tabs().active_tab().expect("first").id;
    let second_tab = desktop_app
        .open_tab("https://second.example")
        .expect("second");
    assert_eq!(desktop_app.orchestrator().active_tab_id(), second_tab);

    let first_row_center = desktop_app
        .ui()
        .tab_row_rect(0)
        .expect("first row")
        .center();
    assert_eq!(
        desktop_app.handle_input_command(InputEvent::PointerClick {
            x: first_row_center.0,
            y: first_row_center.1,
            button: PointerButton::Primary,
        }),
        InputOutcome::Command(UiCommand::SelectTab { tab_id: first_tab })
    );
    assert_eq!(
        desktop_app.tabs().active_tab().expect("active").id,
        first_tab
    );
    assert_eq!(desktop_app.orchestrator().active_tab_id(), first_tab);
    assert_eq!(desktop_app.ui().url_bar().value, "https://first.example");
    assert_eq!(
        desktop_app.ui().focus_state().active_target,
        ChromeFocusTarget::TabItem(first_tab)
    );

    // Resizing desktop (focused on TabItem) down to phone reconciles focus to WebViewport.
    desktop_app.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
    assert_eq!(
        desktop_app.layout().mode,
        LayoutMode::PhoneCompactSinglePane
    );
    assert_eq!(
        desktop_app.ui().focus_state().active_target,
        ChromeFocusTarget::WebViewport
    );

    // Clicking EmergencyStopButton via PointerClick triggers Zero-Token Sleep end-to-end.
    let stop_center = desktop_app.layout().emergency_stop_rect.center();
    assert_eq!(
        desktop_app.handle_input_command(InputEvent::PointerClick {
            x: stop_center.0,
            y: stop_center.1,
            button: PointerButton::Primary,
        }),
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert_eq!(
        desktop_app.status_summary().handoff_badge,
        "Waiting for Human (Zero-Token Sleep)"
    );
    assert!(
        !desktop_app
            .orchestrator()
            .handoff()
            .can_emit_agent_updates()
    );
}

#[test]
fn browser_app_propagates_hidpi_scale_and_200_percent_font_zoom_end_to_end() {
    use web_engine::{LayoutViewport, WebEngineBackend};

    // 1. Initial config with 200% font_scale and 2x HiDPI propagates immediately on BrowserApp::new.
    let mut cfg = BrowserConfig::default();
    cfg.accessibility.font_scale = 2.0;
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        cfg,
        ViewportSize::new(1440, 900, 2.0),
    );
    assert_eq!(app.layout().mode, LayoutMode::DesktopMultiPane);
    assert!((app.layout().scale_metrics.scale_factor - 2.0).abs() < f32::EPSILON);
    assert!((app.layout().scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
    assert_eq!(app.layout().min_touch_target_px, 64);
    assert_eq!(app.layout().scale_metrics.min_touch_target_physical_px, 128);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 2.0, 2.0)
    );

    // 2. Non-finite / out-of-range inputs are sanitized at every entry point.
    let mut bad_settings = app.settings().clone();
    bad_settings.font_scale = f32::NAN;
    app.update_settings(bad_settings)
        .expect("sanitized font_scale update should succeed");
    assert!((app.layout().scale_metrics.font_scale - 1.0).abs() < f32::EPSILON);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 2.0, 1.0)
    );

    app.handle_viewport_resize(
        ViewportSize {
            width: 1440,
            height: 900,
            scale_factor: f32::INFINITY,
        },
        SafeAreaInsets::default(),
    );
    assert!((app.layout().scale_metrics.scale_factor - 1.0).abs() < f32::EPSILON);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 1.0, 1.0)
    );

    // 3. Load an article page and verify 200% font zoom via update_settings updates both UI and engine
    //    without requiring handle_viewport_resize.
    app.web_engine_mut().load_html(
        "https://docs.rust-browser.dev/guide",
        r#"<html><body>
            <h1>Cross-Device Architecture</h1>
            <p>Modern desktop browser shells decouple rendering pipelines from host window chrome so that high-DPI scaling and 200% accessibility text zoom never clip navigation controls or distort page layout.</p>
            <button>Submit Feedback</button>
        </body></html>"#,
    );
    let baseline_som = app.web_engine().capture_set_of_mark(1440, 900);
    assert_eq!(baseline_som.items.len(), 1);
    let baseline_btn_h = baseline_som.items[0].bounds.height;
    let baseline_chrome_h = app.layout().scale_metrics.chrome_bar_height_px;
    let baseline_chrome_font = app.layout().scale_metrics.chrome_font_size_px;

    let mut zoom_settings = app.settings().clone();
    zoom_settings.font_scale = 2.0;
    app.update_settings(zoom_settings)
        .expect("valid zoom_settings update should succeed");

    assert!(app.layout().scale_metrics.chrome_bar_height_px > baseline_chrome_h);
    assert!(app.layout().scale_metrics.chrome_font_size_px > baseline_chrome_font);
    assert_eq!(
        app.engine_viewport_metrics(),
        LayoutViewport::new(1440, 900, 1.0, 2.0)
    );
    let zoomed_som = app.web_engine().capture_set_of_mark(1440, 900);
    assert_eq!(zoomed_som.items.len(), 1);
    assert!(zoomed_som.items[0].bounds.height > baseline_btn_h);

    // 4. Resize across Desktop, Tablet, and Phone at 2x and 3x DPI while preserving 200% font_scale.
    for (width, height, scale, expected_mode, expected_logical, expected_physical) in [
        (1440, 900, 2.0, LayoutMode::DesktopMultiPane, 64, 128),
        (1440, 900, 3.0, LayoutMode::DesktopMultiPane, 64, 192),
        (820, 1180, 2.0, LayoutMode::TabletSplitView, 88, 176),
        (820, 1180, 3.0, LayoutMode::TabletSplitView, 88, 264),
        (390, 844, 2.0, LayoutMode::PhoneCompactSinglePane, 96, 192),
        (390, 844, 3.0, LayoutMode::PhoneCompactSinglePane, 96, 288),
    ] {
        app.handle_viewport_resize(
            ViewportSize::new(width, height, scale),
            SafeAreaInsets::default(),
        );
        let layout = app.layout();
        assert_eq!(layout.mode, expected_mode);
        assert_eq!(layout.min_touch_target_px, expected_logical);
        assert_eq!(
            layout.scale_metrics.min_touch_target_physical_px,
            expected_physical
        );
        assert_eq!(
            app.engine_viewport_metrics(),
            LayoutViewport::new(width, height, scale, 2.0)
        );
    }
}

#[test]
fn browser_app_scoped_erasure_session_rotation_and_audit_sink_end_to_end() {
    use browser_core::{
        ActionSensitivity, AuditEventKind, AuditOutcome, ClearBrowsingDataScope, InMemoryAuditSink,
        TabManager, TaintDecision,
    };

    for target in [
        AppHostTarget::Desktop,
        AppHostTarget::Android,
        AppHostTarget::Ios,
    ] {
        let mut cfg = BrowserConfig::default();
        cfg.agent.hooks_enabled = false;
        let mut app = BrowserApp::new(target, cfg, ViewportSize::new(1280, 800, 1.0))
            .with_audit_sink(Box::new(InMemoryAuditSink::with_capacity(32)));

        let tab1 = app.tabs().active_tab().expect("initial tab").id;
        let tab2 = app
            .open_tab("https://bank.example/dashboard")
            .expect("second tab opens");
        let old_session = app.tabs().session_id().clone();

        // Sensitive action is audited and redacted even when hooks are disabled.
        let decision = app.evaluate_sensitive_action(
            "submit_payment",
            ActionSensitivity::CredentialAccess,
            TrustLevel::UntrustedWebContent,
            "https://user:supersecret@bank.example/pay?token=tok_xyz",
        );
        assert!(matches!(decision, TaintDecision::Deny { .. }));

        // Clear session data while keeping open tabs intact.
        let receipt = app.clear_browsing_data(ClearBrowsingDataScope::session_only());
        assert_eq!(receipt.tabs_closed, 0);
        assert_eq!(receipt.partitions_reset, 2);
        assert!(receipt.session_rotated);
        assert_ne!(app.tabs().session_id(), &old_session);
        assert_eq!(app.tabs().list_tabs().len(), 2);
        assert_eq!(app.tabs().active_tab().expect("active tab").id, tab2);
        assert_eq!(app.ui().url_bar().value, "https://bank.example/dashboard");

        // Explicit session rotation advances the session ID again.
        let rotated = app.rotate_session();
        assert_ne!(&rotated, receipt.new_session_id.as_ref().expect("rotated"));
        assert_eq!(app.tabs().session_id(), &rotated);

        // Full erasure closes all tabs and clears UI/orchestrator tab state.
        let full_receipt = app.clear_browsing_data(ClearBrowsingDataScope::all());
        assert_eq!(full_receipt.tabs_closed, 2);
        assert!(app.tabs().list_tabs().is_empty());
        assert!(app.ui().tab_tree().visible_nodes().is_empty());
        assert!(app.orchestrator_mut().set_active_tab(tab1).is_err());

        let records = app.audit_sink().snapshot();
        assert_eq!(records.len(), 5);
        assert_eq!(records[0].event, AuditEventKind::Navigation);
        assert_eq!(records[1].event, AuditEventKind::SensitiveAction);
        assert!(matches!(records[1].outcome, AuditOutcome::Denied { .. }));
        assert!(!records[1].summary.contains("supersecret"));
        assert!(!records[1].summary.contains("tok_xyz"));
        assert_eq!(records[2].event, AuditEventKind::DataErased);
        assert_eq!(records[3].event, AuditEventKind::DataErased);
        assert_eq!(records[4].event, AuditEventKind::DataErased);
    }
}

#[cfg(feature = "desktop-profiles")]
#[test]
fn browser_app_file_audit_sink_integration_writes_append_only_jsonl() {
    use browser_app::FileAuditSink;
    use browser_core::{ActionSensitivity, ClearBrowsingDataScope};

    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "rust-browser-integration-audit-{}-{unique}.jsonl",
        std::process::id()
    ));

    let sink = FileAuditSink::new(&path).expect("file audit sink should open");
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_audit_sink(Box::new(sink));

    let _ = app.evaluate_sensitive_action(
        "upload_key",
        ActionSensitivity::LocalFileUpload,
        TrustLevel::UntrustedWebContent,
        "https://alice:pw123@evil.example/upload?api_key=secret_api_key",
    );
    let _ = app.clear_browsing_data(ClearBrowsingDataScope::all());

    let content = std::fs::read_to_string(&path).expect("audit log should exist");
    assert_eq!(content.lines().count(), 2);
    assert!(!content.contains("pw123"));
    assert!(!content.contains("secret_api_key"));
    assert!(content.contains("\"event\":\"sensitive_action\""));
    assert!(content.contains("\"event\":\"data_erased\""));

    let _ = std::fs::remove_file(&path);
}

#[cfg(feature = "accesskit")]
#[test]
fn browser_app_headless_ui_shell_accesskit_bridge_emits_tree_updates() {
    use browser_ui::{AccessKitBridge, AccessibleRole, InputEvent, LivePoliteness};

    let mut config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    config.accessibility.prefers_reduced_motion = true;
    config.accessibility.ui_language = "es-ES".to_owned();

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    );
    let bridge = AccessKitBridge::new();
    app.ui_mut()
        .set_accessibility_bridge(Box::new(bridge.clone()));

    // Opening a tab emits a deterministic TreeUpdate carrying BCP 47 `es-ES` and the new tab node.
    let new_tab = app
        .open_tab("https://www.rust-lang.org")
        .expect("public tab opens");
    assert!(!bridge.is_empty());

    let after_open = bridge.latest().expect("tree update after open_tab");
    assert_eq!(after_open.focus, AccessKitBridge::URL_BAR_NODE_ID);
    assert_eq!(
        after_open.tree.as_ref().expect("tree info").root,
        AccessKitBridge::ROOT_NODE_ID
    );

    let root_node = after_open
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::ROOT_NODE_ID)
        .map(|(_, node)| node)
        .expect("root node");
    assert_eq!(root_node.language(), Some("es-ES"));

    let new_tab_node = after_open
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::tab_node_id(new_tab))
        .map(|(_, node)| node)
        .expect("new tab node");
    assert_eq!(
        new_tab_node.role(),
        AccessKitBridge::map_role(AccessibleRole::TreeItem)
    );
    assert_eq!(new_tab_node.language(), Some("es-ES"));

    let settings_node = after_open
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::SETTINGS_PANEL_NODE_ID)
        .map(|(_, node)| node)
        .expect("settings node");
    assert_eq!(settings_node.description(), Some("Reduced motion enabled"));

    // Keyboard focus movement updates TreeUpdate.focus deterministically.
    let _ = app.handle_input(InputEvent::FocusNext);
    let after_focus = bridge.latest().expect("tree update after FocusNext");
    assert_eq!(after_focus.focus, AccessKitBridge::TAB_TREE_NODE_ID);

    // Emergency stop emits an assertive live-region Alert with BCP 47 `es-ES`.
    let _ = app.handle_input(InputEvent::EmergencyStopHotkey);
    let after_stop = bridge.latest().expect("tree update after emergency stop");
    let live_node = after_stop
        .nodes
        .iter()
        .find(|(id, _)| *id == AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID)
        .map(|(_, node)| node)
        .expect("live announcement node");
    assert_eq!(
        live_node.role(),
        AccessKitBridge::map_role(AccessibleRole::Alert)
    );
    assert_eq!(
        live_node.live(),
        Some(AccessKitBridge::map_live(LivePoliteness::Assertive))
    );
    assert!(live_node.is_live_atomic());
    assert_eq!(live_node.language(), Some("es-ES"));
}

#[test]
fn integration_wasi_terminal_boundaries_and_tls_policy_governance() {
    use browser_app::TlsProviderProfile;
    use browser_core::{
        AuditOutcome, HandoffResolution, TabId, TabManager, TerminalApprovalToken, TerminalBackend,
        TerminalCommandRequest, TerminalCommandResult, WasiExecutionRequest,
        mint_terminal_approval_from_human,
    };

    struct CapturingTerminalBackend;

    impl TerminalBackend for CapturingTerminalBackend {
        fn execute_command(
            &self,
            tab_id: TabId,
            request: &TerminalCommandRequest,
            approval: TerminalApprovalToken,
        ) -> Result<TerminalCommandResult, CoreError> {
            approval.verify(tab_id, request)?;
            Ok(TerminalCommandResult::with_bounded_output(
                format!("executed {}", request.program),
                String::new(),
                0,
                request.max_output_bytes,
            ))
        }
    }

    // 1. Cross-device WASI execution runs on Desktop, Android, and iOS when `wasmi` is enabled
    //    and fails closed via UnavailableWasiSandbox otherwise.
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
        let mut req = WasiExecutionRequest::new("table-extractor", TrustLevel::ExternalToolOutput);
        req.module_bytes = add_42_wasm.clone();
        let result = app.run_wasi_tool(req);
        #[cfg(feature = "wasmi")]
        {
            let res = result.expect("WASI must run across all host targets with `wasmi`");
            assert_eq!(res.exit_code, 0);
            assert_eq!(res.stdout, "42");
            assert!(res.fuel_consumed > 0);
        }
        #[cfg(not(feature = "wasmi"))]
        {
            let err = result.expect_err("WASI must fail closed without `wasmi`");
            assert!(matches!(err, CoreError::ConfigError(ref msg) if msg.contains("wasmi")));
        }
        assert_eq!(
            app.tls_provider_profile(),
            TlsProviderProfile::PureRustOfflineDefault
        );
        assert!(
            app.tls_policy_diagnostic()
                .contains("pure-rust-offline-default")
        );
    }

    // 2. Desktop terminal requires explicit human approval token bound to exact command hash.
    let mut desktop = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1440, 900, 1.0),
    )
    .with_terminal_backend(Box::new(CapturingTerminalBackend));
    let tab_id = desktop.tabs().active_tab().expect("active tab").id;
    let cmd = TerminalCommandRequest::new(
        "cargo",
        vec!["check".to_owned(), "--workspace".to_owned()],
        TrustLevel::ExternalToolOutput,
    );

    #[cfg(feature = "desktop-profiles")]
    {
        desktop
            .request_terminal_approval(tab_id, &cmd)
            .expect("desktop approval request should succeed");
        assert!(matches!(
            desktop.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ));

        // Token minted for a different command must be rejected.
        let other_cmd = TerminalCommandRequest::new(
            "cargo",
            vec!["clean".to_owned()],
            TrustLevel::ExternalToolOutput,
        );
        let mismatched_token =
            mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &other_cmd)
                .expect("token minting succeeds");
        assert!(matches!(
            desktop.run_terminal_command(cmd.clone(), Some(mismatched_token)),
            Err(CoreError::TaintBlocked(_))
        ));

        // Token minted via HandoffResolution::Approved for the exact command executes cleanly.
        let valid_token = desktop
            .resolve_terminal_approval(HandoffResolution::Approved, tab_id, &cmd)
            .expect("approved resolution mints token");
        let out = desktop
            .run_terminal_command(cmd.clone(), Some(valid_token))
            .expect("approved desktop terminal command executes");
        assert_eq!(out.stdout, "executed cargo");
        assert_eq!(out.exit_code, 0);
        let desktop_records = desktop.audit_sink().snapshot();
        assert_eq!(
            desktop_records.last().map(|r| &r.outcome),
            Some(&AuditOutcome::Allowed)
        );

        // Resizing Desktop window to Phone form factor immediately denies terminal execution.
        desktop.handle_viewport_resize(ViewportSize::new(390, 844, 3.0), SafeAreaInsets::default());
        let phone_err = desktop
            .run_terminal_command(cmd, None)
            .expect_err("Phone form factor must deny terminal execution");
        assert!(
            matches!(phone_err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox"))
        );
    }

    #[cfg(not(feature = "desktop-profiles"))]
    {
        let token = mint_terminal_approval_from_human(&HandoffResolution::Approved, tab_id, &cmd)
            .expect("core token minting succeeds");
        let err = desktop
            .run_terminal_command(cmd, Some(token))
            .expect_err("--no-default-features must deny terminal execution");
        assert!(matches!(err, CoreError::TaintBlocked(ref msg) if msg.contains("WasiSandbox")));
        let records = desktop.audit_sink().snapshot();
        assert!(matches!(
            records.last().map(|r| &r.outcome),
            Some(AuditOutcome::Denied { .. })
        ));
    }

    // 3. TLS policy diagnostics across all profiles.
    let exp = desktop.with_tls_provider_profile(TlsProviderProfile::PureRustRustCryptoExperimental);
    assert!(exp.tls_provider_profile().is_pure_rust());
    assert!(!exp.tls_provider_profile().is_production_release_allowed());
    assert!(
        exp.tls_policy_diagnostic()
            .contains("pure-rust-rustcrypto-experimental")
    );

    let pq = exp.with_tls_provider_profile(TlsProviderProfile::AuditedPostQuantumExternal);
    assert!(!pq.tls_provider_profile().is_pure_rust());
    assert!(
        pq.tls_provider_profile()
            .supports_post_quantum_x25519mlkem768()
    );
    assert!(!pq.tls_provider_profile().is_production_release_allowed());
    assert!(
        pq.tls_policy_diagnostic()
            .contains("audited-post-quantum-external")
    );
}

#[test]
fn browser_app_normalize_document_projected_emits_lifecycle_hook_and_preserves_indentation() {
    use std::sync::{Arc, Mutex};

    use browser_core::{HookDecision, LifecycleEvent, LifecycleHook};
    use file_normalizer::{ChannelSelection, NormalizationInput};

    type NormalizedHookRecord = (String, String, usize, usize);

    struct RecordingHook {
        events: Arc<Mutex<Vec<NormalizedHookRecord>>>,
    }

    impl LifecycleHook for RecordingHook {
        fn name(&self) -> &'static str {
            "recording-projected-hook"
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            if let LifecycleEvent::On4ChannelNormalized {
                source_uri,
                mime_type,
                markdown_len,
                code_block_count,
            } = event
            {
                self.events.lock().unwrap().push((
                    source_uri.clone(),
                    mime_type.clone(),
                    *markdown_len,
                    *code_block_count,
                ));
            }
            HookDecision::Continue
        }
    }

    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(1280, 720, 1.0),
    );
    let events = Arc::new(Mutex::new(Vec::new()));
    app.register_hook(RecordingHook {
        events: Arc::clone(&events),
    });

    let input = NormalizationInput {
        source_uri: "https://example.org/snippet.html".to_owned(),
        mime_type: "text/html".to_owned(),
        content: "<html><body><h1>Doc</h1><pre><code class=\"language-rust\">fn f() {\n    42\n}</code></pre></body></html>".to_owned(),
    };

    let compact = app
        .normalize_document_projected(&input, ChannelSelection::llm_compact())
        .expect("compact projected normalization should succeed");
    assert_eq!(compact.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(compact.provenance, "https://example.org/snippet.html");
    assert!(compact.raw.is_none());
    assert!(compact.semantic_graph.is_none());
    assert!(compact.code_blocks.is_none());
    let md = compact
        .markdown
        .as_deref()
        .expect("markdown channel must be populated");
    assert!(md.contains("# Doc"));
    assert!(md.contains("    42"));

    let with_code = app
        .normalize_document_projected(&input, ChannelSelection::llm_compact_with_code_blocks())
        .expect("projected normalization with code_blocks should succeed");
    assert_eq!(with_code.code_blocks.as_ref().map(Vec::len), Some(1));

    let recorded = events.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].0, "https://example.org/snippet.html");
    assert_eq!(recorded[0].1, "text/html");
    assert!(recorded[0].2 > 0);
    assert_eq!(recorded[0].3, 0);
    assert_eq!(recorded[1].0, "https://example.org/snippet.html");
    assert_eq!(recorded[1].3, 1);
}
