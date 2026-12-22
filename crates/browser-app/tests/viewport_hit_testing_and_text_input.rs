//! End-to-end desktop viewport hit-testing, click activation, text input,
//! and Z-layer 1/2 overlay blocking tests for `browser-app`.

#![cfg(feature = "gui-wgpu")]
#![forbid(unsafe_code)]

use browser_app::{
    AppHostTarget, BrowserApp, PreAuthRequest, WebEngineBackend,
    desktop_host::process_desktop_frame,
    viewport_hit_test::{
        apply_focused_viewport_text_input, hit_test_viewport_interactive_node,
        resolve_href_against_base,
    },
};
use browser_core::{
    ActionSensitivity, BrowserConfig, ControlMode, ExecutionMode, HandoffState, TrustLevel,
    ViewportSize,
};
use browser_ui::{BrowserDrawerKind, ChromeFocusTarget, ChromeRenderAction, HeadlessUiShell};
use web_engine::AriaRole;

fn make_desktop_app_and_shell() -> (BrowserApp, HeadlessUiShell) {
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    );
    let mut shell = HeadlessUiShell::new(
        viewport,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    );
    process_desktop_frame(&mut app, &mut shell, &[], None);
    (app, shell)
}

fn node_center_css(
    app: &BrowserApp,
    predicate: impl Fn(&web_engine::SemanticNode) -> bool,
) -> (u64, f32, f32) {
    let graph = app
        .web_engine()
        .semantic_graph_ref()
        .expect("semantic graph should exist");
    let node = graph
        .nodes
        .values()
        .find(|n| predicate(n))
        .expect("expected semantic node to exist");
    let bounds = node
        .bounds
        .expect("semantic node should have layout bounds");
    (
        node.id.0,
        bounds.x + bounds.width / 2.0,
        bounds.y + bounds.height / 2.0,
    )
}

#[test]
fn desktop_viewport_click_activates_checkbox_button_input_and_link_at_default_scroll_and_zoom() {
    let (mut app, mut shell) = make_desktop_app_and_shell();
    let html = r#"<html><body style="margin:0;padding:0;">
        <div style="height:24px;">Top</div>
        <button id="btn">Run</button>
        <input id="chk" type="checkbox" aria-label="Accept terms">
        <input id="txt" type="text" value="hi" aria-label="Name">
        <div style="height:900px;">Spacer</div>
        <a id="lnk" href="/next-page">Next Page</a>
    </body></html>"#;
    app.web_engine_mut()
        .load_html("https://example.test/start", html);
    app.sync_viewport_accessibility();
    process_desktop_frame(&mut app, &mut shell, &[], None);

    // 1. Default state: click checkbox and verify checked state toggles.
    let (chk_id, chk_x, chk_y) = node_center_css(&app, |n| n.role == AriaRole::CheckBox);
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: chk_x,
            local_y: chk_y,
        }],
        None,
    );
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::ViewportNode(chk_id)
    );
    let chk_node = app
        .web_engine()
        .semantic_graph_ref()
        .expect("semantic graph")
        .nodes
        .values()
        .find(|n| n.id.0 == chk_id)
        .expect("checkbox node");
    assert_eq!(
        chk_node
            .attributes
            .get("aria-checked")
            .or_else(|| chk_node.attributes.get("checked"))
            .map(String::as_str),
        Some("true")
    );

    // 2. Default state: click button and verify focus moves to button.
    let (btn_id, btn_x, btn_y) = node_center_css(&app, |n| n.role == AriaRole::Button);
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: btn_x,
            local_y: btn_y,
        }],
        None,
    );
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::ViewportNode(btn_id)
    );

    // 3. Zoomed state (1.5x): click text input using viewport-space coordinates.
    app.web_engine_mut().set_viewport_zoom(1.5);
    let (txt_id, txt_doc_x, txt_doc_y) = node_center_css(&app, |n| n.role == AriaRole::TextBox);
    let txt_viewport_x = txt_doc_x * 1.5;
    let txt_viewport_y = txt_doc_y * 1.5;
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: txt_viewport_x,
            local_y: txt_viewport_y,
        }],
        None,
    );
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::ViewportNode(txt_id)
    );

    // 4. Scrolled + zoomed state: scroll down to the link and verify hit-test finds the link.
    let (lnk_id, lnk_doc_x, lnk_doc_y) = node_center_css(&app, |n| n.role == AriaRole::Link);
    let scroll_y = (lnk_doc_y * 1.5 - 120.0).max(0.0);
    let (actual_sx, actual_sy) = app.web_engine_mut().scroll_by(0.0, scroll_y);
    let lnk_vp_x = lnk_doc_x * 1.5 - actual_sx;
    let lnk_vp_y = lnk_doc_y * 1.5 - actual_sy;
    let hit = hit_test_viewport_interactive_node(&app, lnk_vp_x, lnk_vp_y)
        .expect("scrolled & zoomed link should hit-test");
    assert_eq!(hit.node_id, lnk_id);
    assert_eq!(hit.href.as_deref(), Some("/next-page"));
    assert_eq!(
        resolve_href_against_base("https://example.test/start", "/next-page"),
        Some("https://example.test/next-page".to_owned())
    );
}

#[test]
fn desktop_viewport_text_input_mutates_focused_input_and_handles_backspace() {
    let (mut app, mut shell) = make_desktop_app_and_shell();
    let html = r#"<html><body>
        <input id="q" type="text" value="ru" aria-label="Query">
    </body></html>"#;
    app.web_engine_mut()
        .load_html("https://example.test/search", html);
    app.sync_viewport_accessibility();
    process_desktop_frame(&mut app, &mut shell, &[], None);

    // Focus the text input via viewport click.
    let (txt_id, txt_x, txt_y) = node_center_css(&app, |n| n.role == AriaRole::TextBox);
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: txt_x,
            local_y: txt_y,
        }],
        None,
    );
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::ViewportNode(txt_id)
    );

    // Commit "st!" and then apply 1 backspace -> "rust".
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[
            ChromeRenderAction::ViewportTextInput {
                text: "st!".to_owned(),
                backspace_count: 0,
            },
            ChromeRenderAction::ViewportTextInput {
                text: String::new(),
                backspace_count: 1,
            },
        ],
        None,
    );
    let updated_val = app
        .web_engine()
        .semantic_graph_ref()
        .expect("semantic graph")
        .nodes
        .values()
        .find(|n| n.id.0 == txt_id)
        .and_then(|n| n.attributes.get("value").cloned());
    assert_eq!(updated_val.as_deref(), Some("rust"));
}

#[test]
fn z_layer_1_and_2_overlays_block_viewport_clicks_and_text_input_fail_closed() {
    let (mut app, mut shell) = make_desktop_app_and_shell();
    let html = r#"<html><body>
        <input id="q" type="text" value="safe" aria-label="Query">
    </body></html>"#;
    app.web_engine_mut()
        .load_html("https://example.test/form", html);
    app.sync_viewport_accessibility();
    process_desktop_frame(&mut app, &mut shell, &[], None);

    let (txt_id, txt_x, txt_y) = node_center_css(&app, |n| n.role == AriaRole::TextBox);
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: txt_x,
            local_y: txt_y,
        }],
        None,
    );
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::ViewportNode(txt_id)
    );

    // Z-layer 2: open Bookmarks overlay drawer on compact phone viewport (modal overlay).
    let phone_vp = ViewportSize::new(390, 844, 2.0);
    app.handle_viewport_resize(phone_vp, Default::default());
    app.ui_mut().open_drawer(BrowserDrawerKind::Bookmarks);
    process_desktop_frame(&mut app, &mut shell, &[], None);

    // Direct click and text input must both be blocked fail-closed.
    assert!(hit_test_viewport_interactive_node(&app, txt_x, txt_y).is_none());
    let outcome = apply_focused_viewport_text_input(&mut app, "hacked", 0);
    assert!(!outcome.consumed);

    // Close drawer, restore desktop viewport, and open Z-layer 1 Safety Prompt (PreAuth).
    app.ui_mut().close_drawer();
    app.handle_viewport_resize(ViewportSize::new(1280, 800, 1.0), Default::default());
    let _ = app
        .evaluate_agent_action_pre_auth(PreAuthRequest::new(
            "https://shop.example",
            "form.submit",
            ActionSensitivity::FormSubmission,
            TrustLevel::ExternalToolOutput,
            "Confirm purchase",
        ))
        .expect("pre-auth evaluation should succeed");
    process_desktop_frame(&mut app, &mut shell, &[], None);
    assert!(app.ui().active_safety_prompt().is_some());

    // Both hit-testing and text input are blocked by Z-layer 1 safety prompt.
    assert!(hit_test_viewport_interactive_node(&app, txt_x, txt_y).is_none());
    let prompt_outcome = apply_focused_viewport_text_input(&mut app, "blocked", 1);
    assert!(!prompt_outcome.consumed);

    // Value remained untouched throughout.
    let value_after = app
        .web_engine()
        .semantic_graph_ref()
        .expect("semantic graph")
        .nodes
        .values()
        .find(|n| n.id.0 == txt_id)
        .and_then(|n| n.attributes.get("value").cloned());
    assert_eq!(value_after.as_deref(), Some("safe"));
}

#[test]
fn desktop_viewport_click_blocks_dangerous_schemes_and_ssrf_with_plain_language_notices() {
    let (mut app, mut shell) = make_desktop_app_and_shell();
    let html = r#"<html><body>
        <a id="js" href="javascript:alert(1)">JS Link</a>
        <a id="ssrf" href="http://169.254.169.254/latest/meta-data/">Metadata</a>
    </body></html>"#;
    app.web_engine_mut()
        .load_html("https://example.test/page", html);
    app.sync_viewport_accessibility();
    process_desktop_frame(&mut app, &mut shell, &[], None);

    let (_, js_x, js_y) = node_center_css(&app, |n| {
        n.attributes.get("href").map(String::as_str) == Some("javascript:alert(1)")
    });
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: js_x,
            local_y: js_y,
        }],
        None,
    );
    let notice = shell.latest_announcement().message.as_str();
    assert!(
        notice.contains("Link navigation was blocked"),
        "expected plain-language blocked link notice, got: {notice}"
    );
    assert!(!notice.contains("{:?}"));

    let (_, ssrf_x, ssrf_y) = node_center_css(&app, |n| {
        n.attributes.get("href").map(String::as_str)
            == Some("http://169.254.169.254/latest/meta-data/")
    });
    process_desktop_frame(
        &mut app,
        &mut shell,
        &[ChromeRenderAction::ClickViewport {
            local_x: ssrf_x,
            local_y: ssrf_y,
        }],
        None,
    );
    let ssrf_notice = shell.latest_announcement().message.as_str();
    assert!(
        ssrf_notice.contains("Link navigation was blocked by browser security policy"),
        "expected plain-language SSRF block notice, got: {ssrf_notice}"
    );
    assert!(!ssrf_notice.contains("NavigationFailed("));
}
