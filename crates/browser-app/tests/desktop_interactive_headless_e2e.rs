#![forbid(unsafe_code)]

//! End-to-end Desktop Interactive Pointer Click, Omnibox, Multi-Tab (>10 tabs),
//! Human vs AI Agent Mode, and Headless Hot-Swap Test Harness driving real [`BrowserApp`]
//! and real [`PureRustWebEngine`] (zero mock engines).
//!
//! - Runs on both Linux and Windows under `--no-default-features`, single-feature matrices,
//!   and `--all-features`.
//! - Feature-dependent `WgpuEguiUiHost` / `desktop_host` interactive pointer-click and chrome
//!   rendering tests are gated cleanly with `#[cfg(feature = "gui-wgpu")]`.
//! - Currently-failing Priority #3 real-device bugs are encoded as
//!   `#[ignore = "Priority #3 bug: ..."]` reproducer tests.

use std::collections::BTreeMap;
use std::sync::Arc;

use browser_app::{AppHostTarget, BrowserApp, WebEngineBackend};
use browser_core::{
    BrowserConfig, ControlMode, ExecutionMode, HandoffState, TabManager, ViewportSize,
};
use browser_ui::{
    AccessibilityActionKind, BrowserControlCommand, InputEvent, InputOutcome, UiCommand, UiShell,
    ViewportBounds, ViewportNodeRole,
};
use web_engine::InMemoryHttpFetcher;

// ============================================================================
// Deterministic Local In-Process Page Fixture Router (Real PureRustWebEngine)
// ============================================================================

fn build_fixture_fetcher() -> Arc<InMemoryHttpFetcher> {
    let mut fetcher = InMemoryHttpFetcher::new()
        .with_html(
            "https://example.org/",
            r#"<!doctype html><html><head><title>Home</title></head><body>
                <main>
                  <h1>Example Home</h1>
                  <a href="https://example.org/docs">Read Docs</a>
                  <button aria-pressed="false">Toggle Feature</button>
                </main>
            </body></html>"#,
            BTreeMap::new(),
        )
        .with_html(
            "https://example.org/docs",
            r#"<!doctype html><html><head><title>Docs</title></head><body>
                <main>
                  <h1>Documentation Page</h1>
                  <p>Navigated via interactive link click.</p>
                  <a href="https://example.org/">Back Home</a>
                </main>
            </body></html>"#,
            BTreeMap::new(),
        )
        .with_html(
            "https://example.com",
            r#"<!doctype html><html><head><title>Example Com</title></head><body>
                <main><h1>Example Domain</h1><p>Bare domain resolved cleanly.</p></main>
            </body></html>"#,
            BTreeMap::new(),
        )
        .with_html(
            "https://rust-lang.org/learn",
            r#"<!doctype html><html><head><title>Learn Rust</title></head><body>
                <main><h1>Learn Rust</h1><p>Official learning resources.</p></main>
            </body></html>"#,
            BTreeMap::new(),
        );
    for idx in 1..=14 {
        fetcher = fetcher.with_html(
            format!("https://example.org/tab-{idx}"),
            format!(
                r#"<!doctype html><html><head><title>Tab {idx}</title></head><body>
                    <main><h1>Tab Page {idx}</h1><p>Unique content for tab {idx}.</p></main>
                </body></html>"#
            ),
            BTreeMap::new(),
        );
    }
    Arc::new(fetcher)
}

fn build_desktop_app_with_fixtures(viewport: ViewportSize) -> BrowserApp {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    app.with_http_fetcher(build_fixture_fetcher());
    app
}

fn bounds_center(bounds: ViewportBounds) -> (f32, f32) {
    (
        bounds.x + bounds.width * 0.5,
        bounds.y + bounds.height * 0.5,
    )
}

fn hit_test_viewport_node(
    app: &BrowserApp,
    window_x: f32,
    window_y: f32,
    expected_role: ViewportNodeRole,
) -> Option<u64> {
    let subtree = app.ui().viewport_accessibility()?;
    subtree.nodes.values().find_map(|node| {
        if node.role != expected_role {
            return None;
        }
        let b = node.window_bounds?;
        if window_x >= b.x
            && window_x <= b.x + b.width
            && window_y >= b.y
            && window_y <= b.y + b.height
        {
            Some(node.id)
        } else {
            None
        }
    })
}

// ============================================================================
// 1. Interactive Pointer Click Hit-Testing & Link/Button Navigation Activation
// ============================================================================

#[test]
fn interactive_viewport_hit_testing_activates_button_and_navigates_link() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);

    app.navigate_active_tab("https://example.org/")
        .expect("initial page should load");
    app.sync_viewport_accessibility();

    let subtree = app
        .ui()
        .viewport_accessibility()
        .expect("viewport accessibility subtree must be mounted")
        .clone();

    // 1. Locate the button's projected window bounds, hit-test its center, and activate it.
    let button_node = subtree
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Button && n.name.contains("Toggle Feature"))
        .expect("Toggle Feature button must exist in projected subtree");
    let button_bounds = button_node
        .window_bounds
        .expect("button must have window_bounds");
    let (bx, by) = bounds_center(button_bounds);
    let hit_button_id = hit_test_viewport_node(&app, bx, by, ViewportNodeRole::Button)
        .expect("hit-test at button center must find button node");
    assert_eq!(hit_button_id, button_node.id);

    assert!(
        app.execute_viewport_accessibility_action(hit_button_id, AccessibilityActionKind::Click),
        "button activation must succeed"
    );
    let graph_after_btn = app.web_engine().extract_semantic_graph();
    let updated_btn = graph_after_btn
        .nodes
        .values()
        .find(|n| n.id.0 == hit_button_id)
        .expect("button must still exist after click");
    assert_eq!(
        updated_btn
            .attributes
            .get("aria-pressed")
            .map(String::as_str),
        Some("true"),
        "clicking toggle button must flip aria-pressed to true"
    );

    // 2. Locate the link's projected window bounds, hit-test its center, and activate navigation.
    let link_node = app
        .ui()
        .viewport_accessibility()
        .expect("subtree mounted")
        .nodes
        .values()
        .find(|n| n.role == ViewportNodeRole::Link && n.name.contains("Read Docs"))
        .cloned()
        .expect("Read Docs link must exist in projected subtree");
    let link_bounds = link_node
        .window_bounds
        .expect("link must have window_bounds");
    let (lx, ly) = bounds_center(link_bounds);
    let hit_link_id = hit_test_viewport_node(&app, lx, ly, ViewportNodeRole::Link)
        .expect("hit-test at link center must find link node");
    assert_eq!(hit_link_id, link_node.id);

    assert!(
        app.execute_viewport_node_activation(hit_link_id),
        "link activation must succeed"
    );
    assert_eq!(
        app.web_engine().current_url(),
        "https://example.org/docs",
        "clicking link must navigate real PureRustWebEngine to target href"
    );
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://example.org/docs"),
        "active tab URL must synchronize to navigated href"
    );
    assert_eq!(app.ui().url_bar().value, "https://example.org/docs");
}

// ============================================================================
// 2. Omnibox URL Resolution vs Non-URL Search Queries
// ============================================================================

#[test]
fn omnibox_resolves_bare_domains_and_explicit_schemes() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);

    // Bare domain without scheme resolves to https://example.com.
    let committed = app
        .submit_omnibox_url("example.com")
        .expect("bare domain should resolve and navigate");
    assert_eq!(committed, "https://example.com");
    assert_eq!(app.ui().url_bar().value, "https://example.com");
    assert!(app.ui().url_bar().is_secure);

    // Bare domain with path resolves to https://rust-lang.org/learn.
    let committed_path = app
        .submit_omnibox_url("rust-lang.org/learn")
        .expect("bare domain with path should resolve and navigate");
    assert_eq!(committed_path, "https://rust-lang.org/learn");
    assert_eq!(
        app.web_engine().current_url(),
        "https://rust-lang.org/learn"
    );

    // Explicit about:blank stays about:blank.
    let blank = app
        .submit_omnibox_url("about:blank")
        .expect("about:blank should succeed");
    assert_eq!(blank, "about:blank");
}

#[test]
#[ignore = "Priority #3 bug: omnibox resolves non-URL search queries ('google', 'wikipedia', multi-word queries) as invalid hostnames/policy errors instead of search engine queries"]
fn priority3_repro_omnibox_non_url_search_queries_resolve_to_search_url() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);

    for query in ["google", "wikipedia", "rust browser tutorial"] {
        let resolved = app.submit_omnibox_url(query).unwrap_or_else(|err| {
            panic!(
                "non-URL search query {query:?} should resolve to a search URL, got error: {err}"
            )
        });
        assert!(
            resolved.contains("search") || resolved.contains("q="),
            "expected search engine query URL for {query:?}, got {resolved:?}"
        );
    }
}

// ============================================================================
// 3. Multi-Tab Creation (>10 Tabs), Tab Switching + Auto Sync, & Tab Closing
// ============================================================================

#[test]
fn multi_tab_over_10_tabs_creation_switching_auto_sync_and_closing() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);

    let initial_count = app.tabs().list_tabs().len();
    assert_eq!(initial_count, 1);

    // Create 12 additional tabs (>10 total tabs).
    let mut created_ids = Vec::new();
    for idx in 1..=12 {
        let url = format!("https://example.org/tab-{idx}");
        let tab_id = app
            .open_tab(&url)
            .unwrap_or_else(|err| panic!("failed to open tab {idx}: {err}"));
        created_ids.push((tab_id, url));
    }

    assert_eq!(app.tabs().list_tabs().len(), 13);
    assert_eq!(app.ui().tab_tree().nodes.len(), 13);
    assert_eq!(app.web_engine().current_url(), "https://example.org/tab-12");

    // Switch back to Tab 3 and verify automatic page load + URL bar + engine sync.
    let (tab3_id, ref tab3_url) = created_ids[2];
    app.activate_tab(tab3_id)
        .expect("activating tab 3 must succeed");
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab3_id));
    assert_eq!(app.web_engine().current_url(), tab3_url);
    assert_eq!(app.ui().url_bar().value, *tab3_url);
    let graph3 = app.web_engine().extract_semantic_graph();
    assert!(
        graph3.nodes.values().any(|n| n.text.contains("Tab Page 3")),
        "switching to tab 3 must load tab 3 DOM content"
    );

    // Switch to Tab 11 and verify automatic sync again.
    let (tab11_id, ref tab11_url) = created_ids[10];
    app.activate_tab(tab11_id)
        .expect("activating tab 11 must succeed");
    assert_eq!(app.web_engine().current_url(), tab11_url);
    assert_eq!(app.ui().url_bar().value, *tab11_url);

    // Close Tab 11 -> active tab falls back cleanly and engine syncs to the newly active tab.
    app.close_tab(tab11_id)
        .expect("closing tab 11 must succeed");
    assert_eq!(app.tabs().list_tabs().len(), 12);
    assert_eq!(app.ui().tab_tree().nodes.len(), 12);
    assert!(app.tabs().get_tab(tab11_id).is_none());
    let new_active_url = app
        .tabs()
        .active_tab()
        .map(|t| t.url.clone())
        .expect("an active tab must remain");
    assert_eq!(app.ui().url_bar().value, new_active_url);

    // Close all remaining tabs -> resets cleanly to about:blank without panicking.
    let remaining: Vec<_> = app.tabs().list_tabs().into_iter().map(|t| t.id).collect();
    for tid in remaining {
        app.close_tab(tid).expect("closing tab must succeed");
    }
    assert!(app.tabs().list_tabs().is_empty());
    assert_eq!(app.web_engine().current_url(), "about:blank");
}

// ============================================================================
// 4. Human vs AI Agent Mode State Differentiation
// ============================================================================

#[test]
fn human_vs_ai_agent_mode_differentiates_state_badges_and_agent_emissions() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);

    // Starts in HumanGui mode: agent updates are suppressed.
    assert_eq!(app.status_summary().handoff_badge, "Human Mode");
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui
        }
    );
    assert!(!app.orchestrator().handoff().can_emit_agent_updates());
    assert_eq!(app.ui().handoff_switch().active_mode, ControlMode::HumanGui);

    // Switch to AutonomousAgent mode: badge, switch state, and emission gate differentiate.
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let ai_state = app.orchestrator().handoff().state();
    app.ui_mut().sync_handoff(ai_state);
    assert_eq!(app.status_summary().handoff_badge, "AI Agent Mode");
    assert!(app.orchestrator().handoff().can_emit_agent_updates());
    assert_eq!(
        app.ui().handoff_switch().active_mode,
        ControlMode::AutonomousAgent
    );

    // Emergency stop halts AI Agent into WaitingForHuman (Zero-Token Sleep).
    let outcome = app.handle_input_command(InputEvent::EmergencyStopHotkey);
    assert_eq!(outcome, InputOutcome::Command(UiCommand::EmergencyStop));
    assert!(!app.orchestrator().handoff().can_emit_agent_updates());
    assert!(app.ui().handoff_switch().waiting_for_human);
    assert!(app.ui().handoff_switch().zero_token_sleep_active);
}

// ============================================================================
// 5. Headless Mode Hot-Swap Without Exiting / Terminating Desktop Process
// ============================================================================

#[test]
fn switching_into_and_out_of_headless_mode_preserves_tabs_and_never_emits_shutdown() {
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app_with_fixtures(vp);
    let _ = app.drain_host_commands(); // clear initial AttachSurface

    app.navigate_active_tab("https://example.org/")
        .expect("initial page should load");
    let tab2 = app
        .open_tab("https://example.org/docs")
        .expect("second tab should open");
    assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);

    // Transition GUI -> Headless.
    app.hot_swap_mode(ExecutionMode::Headless);
    assert_eq!(app.status_summary().execution_mode, ExecutionMode::Headless);
    let cmds = app.drain_host_commands();
    assert!(
        !cmds.contains(&browser_ui::UiHostCommand::Shutdown),
        "switching to Headless must NEVER emit UiHostCommand::Shutdown"
    );
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab2));
    assert_eq!(app.web_engine().current_url(), "https://example.org/docs");

    // Transition Headless -> GUI cleanly.
    app.hot_swap_mode(ExecutionMode::Gui);
    assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
    assert_eq!(app.tabs().list_tabs().len(), 2);
    assert_eq!(app.web_engine().current_url(), "https://example.org/docs");

    // Browser control command (NewTab) continues working seamlessly after round-trip.
    app.handle_browser_control_command(BrowserControlCommand::NewTab)
        .expect("NewTab should succeed after Headless round-trip");
    assert_eq!(app.tabs().list_tabs().len(), 3);
}

// ============================================================================
// 6. Real `WgpuEguiUiHost` + `desktop_host` Interactive Pointer & Headless E2E
// ============================================================================

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_interactive_e2e {
    use super::*;
    use browser_app::desktop_host::{
        drain_bridge_commands, present_active_page_frame, process_desktop_frame,
        sync_shell_from_app,
    };
    use browser_ui::{
        ChromeRenderAction, UiHost, UiHostCommand, WgpuEguiUiHost, WgpuHostConfig, WgpuHostProxy,
    };

    #[test]
    fn desktop_chrome_mode_and_headless_transitions_render_and_never_shut_down() {
        let vp = ViewportSize::new(1280, 800, 1.0);
        let mut app = build_desktop_app_with_fixtures(vp);
        app.navigate_active_tab("https://example.org/")
            .expect("initial page should load");

        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: vp,
            ..WgpuHostConfig::default()
        });
        let _ = drain_bridge_commands(&mut app, &mut host);
        assert!(host.attachment_state().is_attached());
        present_active_page_frame(&app, &mut host).expect("initial RGBA frame should present");

        let mut live_shell = app.ui().clone();
        sync_shell_from_app(&app, &mut live_shell);
        let proxy = WgpuHostProxy::recording();

        // Render initial Human mode desktop chrome.
        let (mut human_out, _) = host.render_chrome_frame(&mut live_shell, Default::default());
        human_out.textures_delta.clear();
        assert!(!human_out.shapes.is_empty());

        // 1. Dispatch RequestControlMode(AutonomousAgent) through real desktop_host pipeline.
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RequestControlMode(
                ControlMode::AutonomousAgent,
            )],
            Some(&proxy),
        );
        assert_eq!(app.status_summary().handoff_badge, "AI Agent Mode");
        assert_eq!(
            live_shell.handoff_switch().active_mode,
            ControlMode::AutonomousAgent
        );
        let (mut ai_out, _) = host.render_chrome_frame(&mut live_shell, Default::default());
        ai_out.textures_delta.clear();
        assert!(!ai_out.shapes.is_empty());

        // 2. Dispatch RequestControlMode(HumanGui) back to Human mode.
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RequestControlMode(
                ControlMode::HumanGui,
            )],
            Some(&proxy),
        );
        assert_eq!(app.status_summary().handoff_badge, "Human Mode");
        assert_eq!(
            live_shell.handoff_switch().active_mode,
            ControlMode::HumanGui
        );

        // 3. Dispatch RequestControlMode(HeadlessGrounding) (same action emitted by clicking
        //    the "Headless" button in egui chrome) -> emits DetachSurface, NEVER Shutdown.
        let _ = proxy.drain_recorded_commands();
        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RequestControlMode(
                ControlMode::HeadlessGrounding,
            )],
            Some(&proxy),
        );
        let recorded = proxy.drain_recorded_commands();
        assert!(
            recorded.contains(&UiHostCommand::DetachSurface),
            "switching to Headless must enqueue DetachSurface, got: {recorded:?}"
        );
        assert!(
            !recorded.contains(&UiHostCommand::Shutdown),
            "switching to Headless must NEVER enqueue Shutdown, got: {recorded:?}"
        );

        for cmd in recorded {
            if let Some(ev) = host
                .apply_command(cmd)
                .expect("DetachSurface command must succeed")
            {
                app.process_host_event(ev);
            }
        }
        assert!(host.attachment_state().is_detached());
        assert!(
            !host.is_shut_down(),
            "host must NOT shut down in Headless mode"
        );
        assert_eq!(host.event_loop_generation(), 1);
        assert_eq!(app.status_summary().execution_mode, ExecutionMode::Headless);
        assert_eq!(app.web_engine().current_url(), "https://example.org/");

        // 4. Hot-swap back to GUI -> re-attaches cleanly with generation == 1 and re-renders.
        app.hot_swap_mode(ExecutionMode::Gui);
        let _ = drain_bridge_commands(&mut app, &mut host);
        assert!(host.attachment_state().is_attached());
        assert!(!host.is_shut_down());
        assert_eq!(host.event_loop_generation(), 1);
        present_active_page_frame(&app, &mut host)
            .expect("re-attached GUI host must accept fresh RGBA frame");
    }

    #[test]
    #[ignore = "Priority #3 bug: Windows/desktop Headless button detaches and drops the native winit window without an in-process Return-to-GUI control"]
    fn priority3_repro_clicking_headless_should_preserve_accessible_return_to_gui_control() {
        let vp = ViewportSize::new(1280, 800, 1.0);
        let mut app = build_desktop_app_with_fixtures(vp);
        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: vp,
            ..WgpuHostConfig::default()
        });
        let _ = drain_bridge_commands(&mut app, &mut host);

        let mut live_shell = app.ui().clone();
        sync_shell_from_app(&app, &mut live_shell);
        let proxy = WgpuHostProxy::recording();

        process_desktop_frame(
            &mut app,
            &mut live_shell,
            &[ChromeRenderAction::RequestControlMode(
                ControlMode::HeadlessGrounding,
            )],
            Some(&proxy),
        );
        for cmd in proxy.drain_recorded_commands() {
            if let Some(ev) = host.apply_command(cmd).expect("command should succeed") {
                app.process_host_event(ev);
            }
        }

        // In Priority #3, desktop Headless mode should keep a visible/recoverable desktop
        // control surface (or tray/minimized window) instead of dropping the OS window entirely
        // and making the Windows app appear to have exited.
        assert!(
            host.attachment_state().is_attached(),
            "desktop Headless mode currently detaches and drops the sole native window with no visible return-to-GUI UI"
        );
    }
}
