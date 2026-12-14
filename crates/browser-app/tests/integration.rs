use std::future::Future;
use std::task::{Context, Poll, Waker};

use agent_mcp::{
    AgentError, GroundingEndpoint, GroundingRequest, SharedStateOrchestrator,
};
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
                source_uri: "notes.md".to_owned(),
                mime_type: "text/markdown".to_owned(),
                content: "# Title\n\n```rust\n    fn indented() {}\n```\n".to_owned(),
            })
            .expect("markdown normalizes");
        assert!(normalized.markdown.contains("    fn indented() {}"));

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

    // 1 initial observation + 3 consecutive identical repeats trips the anti-loop circuit breaker
    let req = || GroundingRequest {
        url: "https://docs.example.org/guide".to_owned(),
        include_set_of_mark: false,
        viewport_width: 1280,
        viewport_height: 720,
        trust: TrustLevel::UserDirect,
    };
    assert!(orchestrator.ground(req()).is_ok());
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
