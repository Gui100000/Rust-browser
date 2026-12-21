//! Wave 22C integration tests for transactional desktop detach rollback on loopback bridge bind
//! failure and `UiHostCommand::DetachSurface` send failure.

#![forbid(unsafe_code)]
#![cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use browser_app::desktop_hotswap::{
    ActiveLoopbackBridge, detach_to_background_in_dir, detach_to_background_in_dir_with_sender,
};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ControlMode, ExecutionMode, HandoffState, ViewportSize};
use browser_ui::{UiHostCommand, UiHostError, UiShell, WgpuHostProxy};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn unique_temp_path(label: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-wave22c-{label}-{}-{id}",
        std::process::id()
    ))
}

fn new_gui_app() -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 800, 1.0),
    )
}

#[test]
fn failed_bridge_bind_preserves_prior_control_mode_and_leaves_no_bridge_or_token() {
    let mut app = new_gui_app();
    let proxy = WgpuHostProxy::recording();
    let mut bridge_slot: Option<ActiveLoopbackBridge> = None;
    let mut errors = Vec::new();

    // Point secret_dir at an existing regular file so creating the token directory/file fails.
    let blocking_file = unique_temp_path("unwritable-secret-dir-file");
    fs::write(&blocking_file, b"not-a-directory").expect("write blocking file");

    let prior_state = app.orchestrator().handoff().state();
    assert_eq!(
        prior_state,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        }
    );

    let handled = detach_to_background_in_dir(
        &mut app,
        Some(&proxy),
        Some(&mut bridge_slot),
        &blocking_file,
        &mut errors,
    );
    assert!(!handled);
    assert!(
        !errors.is_empty(),
        "failed bridge bind must record a redacted error"
    );
    assert!(
        bridge_slot.is_none(),
        "bridge slot must remain empty when bridge bind fails"
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        prior_state,
        "orchestrator handoff state must remain in prior ControlMode after failed bridge bind"
    );
    assert_eq!(
        app.ui().handoff_switch().active_mode,
        ControlMode::HumanGui,
        "UI handoff switch must remain synced to prior ControlMode after failed bridge bind"
    );
    assert!(
        proxy.drain_recorded_commands().is_empty(),
        "DetachSurface must not be sent when bridge bind fails"
    );

    let _ = fs::remove_file(&blocking_file);
}

#[test]
fn failed_detach_surface_send_stops_bridge_removes_token_and_preserves_prior_mode() {
    let mut app = new_gui_app();
    let proxy = WgpuHostProxy::recording();
    let mut bridge_slot: Option<ActiveLoopbackBridge> = None;
    let mut errors = Vec::new();
    let secret_dir = unique_temp_path("failed-detach-send");

    let prior_state = app.orchestrator().handoff().state();
    assert_eq!(
        prior_state,
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        }
    );

    let handled = detach_to_background_in_dir_with_sender(
        &mut app,
        Some(&proxy),
        Some(&mut bridge_slot),
        &secret_dir,
        &mut errors,
        |_proxy, cmd| {
            assert_eq!(cmd, UiHostCommand::DetachSurface);
            Err(UiHostError::HostShutDown)
        },
    );
    assert!(!handled);
    assert!(
        !errors.is_empty(),
        "failed DetachSurface send must record a redacted error"
    );
    assert!(
        bridge_slot.is_none(),
        "newly bound bridge must be stopped, dropped, and cleared from bridge_slot on DetachSurface failure"
    );
    assert_eq!(
        app.orchestrator().handoff().state(),
        prior_state,
        "orchestrator handoff state must remain in prior ControlMode after DetachSurface failure"
    );
    assert_eq!(
        app.ui().handoff_switch().active_mode,
        ControlMode::HumanGui,
        "UI handoff switch must stay synced to prior ControlMode after DetachSurface failure"
    );

    if secret_dir.exists() {
        let remaining_files: Vec<_> = fs::read_dir(&secret_dir)
            .expect("read secret_dir")
            .filter_map(Result::ok)
            .collect();
        assert!(
            remaining_files.is_empty(),
            "no orphan token file may remain after DetachSurface rollback, found: {remaining_files:?}"
        );
    }

    let _ = fs::remove_dir_all(&secret_dir);
}

#[test]
fn failed_detach_surface_send_preserves_autonomous_agent_prior_mode() {
    let mut app = new_gui_app();
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let prior_state = app.orchestrator().handoff().state();
    app.ui_mut().sync_handoff(prior_state);
    assert_eq!(
        prior_state,
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        }
    );

    let proxy = WgpuHostProxy::recording();
    let mut bridge_slot: Option<ActiveLoopbackBridge> = None;
    let mut errors = Vec::new();
    let secret_dir = unique_temp_path("failed-detach-agent-mode");

    let _ = detach_to_background_in_dir_with_sender(
        &mut app,
        Some(&proxy),
        Some(&mut bridge_slot),
        &secret_dir,
        &mut errors,
        |_proxy, _cmd| Err(UiHostError::HostShutDown),
    );

    assert!(bridge_slot.is_none());
    assert!(!errors.is_empty());
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        },
        "rollback must preserve arbitrary prior ControlMode rather than hardcoding HumanGui"
    );
    assert_eq!(
        app.ui().handoff_switch().active_mode,
        ControlMode::AutonomousAgent,
    );

    let _ = fs::remove_dir_all(&secret_dir);
}
