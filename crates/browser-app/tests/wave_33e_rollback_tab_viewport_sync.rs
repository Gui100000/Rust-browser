//! Wave 33E integration tests for BrowserApp rollback tab and UI shell synchronization.

use agent_mcp::{McpServerInterface, McpToolCall};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, TabManager, TrustLevel, ViewportSize};

#[test]
fn browser_app_rollback_and_checkpoint_restore_sync_tabs_and_ui_shell() {
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Headless,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 800, 1.0),
    );
    let tab_id = app.tabs().active_tab().expect("active tab").id;

    // Agent navigates across 4 URLs to create rollback checkpoints.
    for url in [
        "https://step.example/one",
        "https://step.example/two",
        "https://step.example/three",
        "https://step.example/four",
    ] {
        app.orchestrator_mut()
            .handle_tool_call(
                McpToolCall::navigate(url, TrustLevel::UserDirect).with_tab_id(tab_id),
            )
            .expect("agent navigate");
    }
    let _ = app
        .tabs_mut()
        .update_tab_url(tab_id, "https://step.example/four".to_owned());
    let tabs_snapshot = app.tabs().list_tabs();
    app.ui_mut().sync_tabs(&tabs_snapshot);
    assert_eq!(
        app.tabs().get_tab(tab_id).map(|t| t.url.as_str()),
        Some("https://step.example/four")
    );

    // 1. Roll back 1 step -> tabs and ui shell must both sync to https://step.example/three.
    let receipt = app
        .rollback_agent_steps(tab_id, 1, "Revert step 4", TrustLevel::UserDirect)
        .expect("rollback_agent_steps");
    assert_eq!(receipt.target_url, "https://step.example/three");
    assert_eq!(
        app.tabs().get_tab(tab_id).map(|t| t.url.as_str()),
        Some("https://step.example/three")
    );
    assert_eq!(
        app.ui()
            .tab_tree()
            .nodes
            .iter()
            .find(|t| t.tab_id == tab_id)
            .map(|t| t.url.as_str()),
        Some("https://step.example/three")
    );

    // 2. Restore directly to the first checkpoint (which landed on step one) -> tabs and ui shell sync to step one.
    let checkpoints = app
        .list_action_checkpoints(tab_id)
        .expect("list_action_checkpoints");
    let target_cp = checkpoints.first().expect("first checkpoint for step one");
    let restore_receipt = app
        .restore_agent_to_checkpoint(
            tab_id,
            target_cp.id,
            "Restore to step one",
            TrustLevel::UserDirect,
        )
        .expect("restore_agent_to_checkpoint");
    assert_eq!(restore_receipt.target_url, "https://step.example/one");
    assert_eq!(
        app.tabs().get_tab(tab_id).map(|t| t.url.as_str()),
        Some("https://step.example/one")
    );
    assert_eq!(
        app.ui()
            .tab_tree()
            .nodes
            .iter()
            .find(|t| t.tab_id == tab_id)
            .map(|t| t.url.as_str()),
        Some("https://step.example/one")
    );
}
