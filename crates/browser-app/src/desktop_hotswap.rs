//! Desktop Headless <-> GUI hot-swap lifecycle helpers, authenticated per-detach
//! [`LoopbackControlBridge`] management, and main-thread headless-to-GUI attach trigger wiring.
//!
//! Extracted as a sibling module to [`crate::desktop_host`] to preserve `<1,000`-LOC module
//! discipline while ensuring `#![forbid(unsafe_code)]`, owner-only `0600` bridge secret files,
//! immediate bridge teardown and viewport repaint on [`UiHostEvent::SurfaceAttached`], and
//! main-thread-only `winit::EventLoop` creation.

use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use agent_mcp::LaunchSecret;
use browser_core::{ControlMode, ExecutionMode, HandoffState, ViewportSize};
use browser_ui::wgpu_host::loopback_bridge::LoopbackBridgeSecret;
use browser_ui::{
    GraphicsStackProfile, HeadlessUiShell, LoopbackControlBridge, SafetyPromptModel, UiHostCommand,
    UiHostError, UiHostEvent, UiShell, WgpuHostProxy,
};

use crate::desktop_host::{record_redacted_desktop_error, send_active_page_frame};
use crate::desktop_host_sync::sync_shell_from_app;
use crate::{
    BrowserApp, BrowserAppSession, RuntimeLaunchSecretFile, write_runtime_launch_secret_file,
};

/// Active detached [`LoopbackControlBridge`] paired with its RAII owner-only (`0600`) runtime
/// secret token file.
///
/// Stopping and dropping this handle closes the loopback TCP listener and deletes the token file
/// immediately.
#[derive(Debug)]
pub struct ActiveLoopbackBridge {
    bridge: LoopbackControlBridge,
    token_file: RuntimeLaunchSecretFile,
}

impl ActiveLoopbackBridge {
    /// Returns the bound loopback [`SocketAddr`] of the active recovery bridge.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.bridge.local_addr()
    }

    /// Returns the filesystem path of the owner-only (`0600`) runtime bridge token file.
    #[must_use]
    pub fn token_file_path(&self) -> &Path {
        self.token_file.path()
    }

    /// Stops the background bridge listener thread immediately.
    pub fn stop(&mut self) {
        self.bridge.stop();
    }
}

/// Returns the isolated runtime directory used to store the per-detach loopback bridge secret
/// file without colliding with `--mcp-http` or `--remote-debugging-port` launch secret files.
#[must_use]
pub fn default_bridge_secret_dir(app: &BrowserApp) -> PathBuf {
    if let Some(parent) = app.config_path().and_then(Path::parent) {
        parent.join("loopback-bridge")
    } else {
        env::temp_dir().join(format!(
            "rust-browser-loopback-bridge-{}",
            std::process::id()
        ))
    }
}

/// Generates a fresh 256-bit CSPRNG secret, writes it to an owner-only (`0600`) runtime token
/// file inside `secret_dir` via [`write_runtime_launch_secret_file`], and binds an authenticated
/// [`LoopbackControlBridge`] on `127.0.0.1:0`.
///
/// Never returns or logs the raw secret in error messages.
///
/// # Errors
/// Returns a plain-language error string if the OS CSPRNG fails, persisting the `0600` token file
/// fails, or binding the loopback TCP listener fails.
pub fn bind_authenticated_loopback_bridge_in_dir(
    proxy: WgpuHostProxy,
    viewport: ViewportSize,
    stack: GraphicsStackProfile,
    secret_dir: &Path,
) -> Result<ActiveLoopbackBridge, String> {
    let launch_secret = LaunchSecret::generate().map_err(|err| {
        format!(
            "failed to generate a cryptographic loopback bridge secret from the operating system CSPRNG: {err}"
        )
    })?;
    let bridge_secret = LoopbackBridgeSecret::from_token(launch_secret.as_str())
        .ok_or_else(|| "generated loopback bridge secret failed token validation".to_owned())?;
    let token_file =
        write_runtime_launch_secret_file(secret_dir, &launch_secret).map_err(|err| {
            format!(
                "failed to write owner-only loopback bridge token file in '{}': {err}",
                secret_dir.display()
            )
        })?;
    let bridge = LoopbackControlBridge::bind_ephemeral(proxy, viewport, stack, bridge_secret)
        .map_err(|err| format!("failed to bind loopback recovery bridge: {err}"))?;
    Ok(ActiveLoopbackBridge { bridge, token_file })
}

/// Handles [`browser_ui::ChromeRenderAction::DetachToBackground`]:
/// 1. Refuses detach while [`HandoffState::WaitingForHuman`] is active (opening the safety prompt).
/// 2. Binds a fresh per-detach authenticated [`ActiveLoopbackBridge`] (writing its `0600` token
///    file) and dispatches [`UiHostCommand::DetachSurface`] to the desktop host proxy first.
/// 3. Commits [`ControlMode::HeadlessGrounding`], persists the bridge handle, and prints only the
///    bound address and token file path to stderr — never raw secrets — only after both succeed.
/// 4. On any error, stops and drops any newly bound bridge (removing its token file), leaves
///    `loopback_bridge` cleared, keeps the prior [`ControlMode`] synced to `app.ui_mut()`, and
///    records a redacted error.
pub(crate) fn detach_to_background(
    app: &mut BrowserApp,
    host_proxy: Option<&WgpuHostProxy>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    errors: &mut Vec<String>,
) -> bool {
    detach_to_background_in_dir(
        app,
        host_proxy,
        loopback_bridge,
        &default_bridge_secret_dir(app),
        errors,
    )
}

/// Transactionally detaches the desktop window to background mode using `secret_dir` for the
/// owner-only (`0600`) loopback bridge token file.
///
/// Captures the prior [`ControlMode`], binds the loopback bridge and sends
/// [`UiHostCommand::DetachSurface`] before committing [`ControlMode::HeadlessGrounding`], and
/// rolls back any newly bound bridge and token file on error.
pub fn detach_to_background_in_dir(
    app: &mut BrowserApp,
    host_proxy: Option<&WgpuHostProxy>,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    secret_dir: &Path,
    errors: &mut Vec<String>,
) -> bool {
    detach_to_background_in_dir_with_sender(
        app,
        host_proxy,
        loopback_bridge,
        secret_dir,
        errors,
        |proxy, cmd| proxy.send_command(cmd),
    )
}

/// Transactional detach implementation accepting a custom `send_command` closure so integration
/// tests can deterministically exercise [`UiHostCommand::DetachSurface`] send failures and verify
/// full rollback of bridge, token file, and [`ControlMode`].
pub fn detach_to_background_in_dir_with_sender<F>(
    app: &mut BrowserApp,
    host_proxy: Option<&WgpuHostProxy>,
    mut loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
    secret_dir: &Path,
    errors: &mut Vec<String>,
    send_command: F,
) -> bool
where
    F: FnOnce(&WgpuHostProxy, UiHostCommand) -> Result<(), UiHostError>,
{
    let prior_state = app.orchestrator().handoff().state();
    if let HandoffState::WaitingForHuman { reason, .. } = prior_state {
        app.ui_mut()
            .open_safety_prompt(SafetyPromptModel::from_handoff_reason(reason));
        app.ui_mut().sync_handoff(prior_state);
        return false;
    }

    if let Some(proxy) = host_proxy {
        let mut newly_bound_bridge: Option<ActiveLoopbackBridge> = None;
        if let Some(bridge_slot) = loopback_bridge.as_deref()
            && bridge_slot.is_none()
        {
            match bind_authenticated_loopback_bridge_in_dir(
                proxy.clone(),
                app.ui().layout().viewport,
                GraphicsStackProfile::UnifiedWgpu30Egui,
                secret_dir,
            ) {
                Ok(active) => {
                    newly_bound_bridge = Some(active);
                }
                Err(err) => {
                    app.ui_mut().sync_handoff(prior_state);
                    errors.push(record_redacted_desktop_error(
                        app,
                        "desktop.detach_background_bridge",
                        &err,
                    ));
                    return false;
                }
            }
        }

        if let Err(err) = send_command(proxy, UiHostCommand::DetachSurface) {
            if let Some(mut active) = newly_bound_bridge.take() {
                active.stop();
                drop(active);
            }
            app.ui_mut().sync_handoff(prior_state);
            errors.push(record_redacted_desktop_error(
                app,
                "desktop.detach_to_background",
                &err.to_string(),
            ));
            return false;
        }

        if let Some(active) = newly_bound_bridge {
            let addr = active.local_addr();
            let token_path = active.token_file_path().to_path_buf();
            eprintln!(
                "Rust-browser detached to background mode. Authenticated local recovery bridge listening on {addr}; token file written to '{}' (send 'ATTACH <token>' to re-open window or 'SHUTDOWN <token>' to exit).",
                token_path.display()
            );
            if let Some(bridge_slot) = loopback_bridge.as_deref_mut() {
                *bridge_slot = Some(active);
            }
        }
    }

    app.orchestrator_mut()
        .switch_control_mode(ControlMode::HeadlessGrounding);
    let handoff_state = app.orchestrator().handoff().state();
    app.ui_mut().sync_handoff(handoff_state);
    false
}

/// Handles [`browser_ui::DesktopLoopCallbackEvent::HostEvent`] lifecycle transitions.
///
/// On [`UiHostEvent::SurfaceAttached`]:
/// - Stops and drops any active [`ActiveLoopbackBridge`] so the loopback TCP listener and its
///   `0600` token file close immediately.
/// - Restores [`ControlMode::HumanGui`] unless [`HandoffState::WaitingForHuman`] is active, and
///   synchronizes both `app.ui_mut()` and `shell` via [`sync_shell_from_app`] and
///   [`UiShell::sync_handoff`].
/// - Unconditionally invokes [`send_active_page_frame`] so cleared textures repopulate even when
///   `system_prefers_dark()` is `None`.
pub(crate) fn handle_host_event(
    app: &mut BrowserApp,
    shell: &mut HeadlessUiShell,
    host_event: UiHostEvent,
    proxy: &WgpuHostProxy,
    loopback_bridge: Option<&mut Option<ActiveLoopbackBridge>>,
) {
    let is_surface_attached = matches!(host_event, UiHostEvent::SurfaceAttached { .. });
    app.process_host_event(host_event);

    if !is_surface_attached {
        return;
    }

    if let Some(bridge_slot) = loopback_bridge
        && let Some(mut active) = bridge_slot.take()
    {
        active.stop();
        drop(active);
    }

    if !matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ) {
        app.orchestrator_mut()
            .switch_control_mode(ControlMode::HumanGui);
    }
    let handoff_state = app.orchestrator().handoff().state();
    app.ui_mut().sync_handoff(handoff_state);
    sync_shell_from_app(app, shell);
    shell.sync_handoff(handoff_state);

    if let Err(err) = send_active_page_frame(app, proxy) {
        eprintln!("Rust-browser surface-attached viewport frame skipped: {err}");
    }
}

/// Main-thread wake trigger for headless desktop launches compiled with `gui-wgpu`.
///
/// Registering this trigger on a headless [`BrowserAppSession`] allows loopback
/// `POST /control/attach` (`BrowserAppSession::request_surface_attach`) to return `Ok(true)` and
/// wake the main thread out of [`crate::LiveTransportHandles::wait_until_shutdown_or_attach`] so
/// `run_desktop_gui_session` runs strictly on the process main thread without stopping active
/// HTTP or CDP transports.
#[derive(Debug, Clone, Default)]
pub struct HeadlessGuiAttachTrigger {
    requested_viewport: Arc<Mutex<Option<ViewportSize>>>,
}

impl HeadlessGuiAttachTrigger {
    /// Creates a new unarmed headless-to-GUI attach trigger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers this trigger as `session`'s attach callback.
    pub fn register_on_session(&self, session: &BrowserAppSession) {
        let slot = Arc::clone(&self.requested_viewport);
        session.set_attach_callback(Some(Arc::new(move |viewport| {
            let mut guard = slot
                .lock()
                .map_err(|_| "headless attach trigger lock poisoned".to_owned())?;
            *guard = Some(viewport);
            Ok(())
        })));
    }

    /// Consumes and returns the pending attach [`ViewportSize`], if requested.
    #[must_use]
    pub fn take_requested_viewport(&self) -> Option<ViewportSize> {
        self.requested_viewport
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    /// Returns `true` if a headless-to-GUI attach request is currently pending.
    #[must_use]
    pub fn is_requested(&self) -> bool {
        self.requested_viewport
            .lock()
            .ok()
            .is_some_and(|guard| guard.is_some())
    }
}

/// Prepares a headless [`BrowserAppSession`] on the main thread for entering
/// [`crate::desktop_host::run_desktop_gui_session`] without dropping open tabs or active
/// transports, preserving [`HandoffState::WaitingForHuman`] if active.
pub fn prepare_session_for_gui_attach(session: &BrowserAppSession) {
    if let Ok(mut app) = session.app().lock()
        && app.status_summary().execution_mode != ExecutionMode::Gui
    {
        app.hot_swap_mode(ExecutionMode::Gui);
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicU64, Ordering};

    use browser_core::{
        BrowserConfig, ControlMode, ExecutionMode, HandoffReason, HandoffState, TabManager,
        ViewportSize,
    };
    use browser_ui::{
        GraphicsStackProfile, SurfaceAttachmentState, UiHostEvent, UiShell, WgpuHostProxy,
    };

    use super::{ActiveLoopbackBridge, detach_to_background_in_dir, handle_host_event};
    use crate::desktop_host_sync::prepare_desktop_live_shell;
    use crate::{AppHostTarget, BrowserApp};

    static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn unique_test_dir(label: &str) -> std::path::PathBuf {
        let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "rust-browser-wave20u-{label}-{}-{id}",
            std::process::id()
        ))
    }

    #[test]
    fn detach_generates_authenticated_bridge_and_surface_attached_tears_down_repaints_and_restores_human_gui()
     {
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Gui,
                ..BrowserConfig::default()
            },
            viewport,
        );
        let mut shell = prepare_desktop_live_shell(&mut app);
        assert_eq!(shell.system_prefers_dark(), None);

        let proxy = WgpuHostProxy::recording();
        let mut bridge_slot: Option<ActiveLoopbackBridge> = None;
        let mut errors = Vec::new();
        let secret_dir = unique_test_dir("normal-attach");

        // Detach to background: generates 256-bit CSPRNG secret, writes 0600 token file, binds bridge.
        let _ = detach_to_background_in_dir(
            &mut app,
            Some(&proxy),
            Some(&mut bridge_slot),
            &secret_dir,
            &mut errors,
        );
        assert!(errors.is_empty(), "detach errors: {errors:?}");
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::HeadlessGrounding
            }
        );
        let active = bridge_slot
            .as_ref()
            .expect("detach must bind authenticated loopback bridge");
        let addr = active.local_addr();
        let token_path = active.token_file_path().to_path_buf();
        assert!(token_path.exists(), "0600 bridge token file must exist");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&token_path)
                .expect("token metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "bridge token file must be owner-only 0600");
        }

        let token = fs::read_to_string(&token_path)
            .expect("read bridge token")
            .trim()
            .to_owned();
        assert_eq!(token.len(), 64, "256-bit hex CSPRNG token must be 64 chars");

        // Unauthenticated PING is rejected; authenticated PING succeeds.
        {
            let mut stream = TcpStream::connect(addr).expect("connect unauth");
            stream.write_all(b"PING\n").expect("write unauth PING");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("read unauth");
            assert_eq!(reply, "ERR unauthorized\n");
        }
        {
            let mut stream = TcpStream::connect(addr).expect("connect auth");
            stream
                .write_all(format!("PING {token}\n").as_bytes())
                .expect("write auth PING");
            let mut reply = String::new();
            stream.read_to_string(&mut reply).expect("read auth");
            assert!(reply.starts_with("OK pong"));
        }

        let _ = proxy.drain_recorded_commands();
        let _ = proxy.drain_recorded_frames();

        // SurfaceAttached with system_prefers_dark() == None must:
        // 1. Stop & clear the bridge and delete the token file.
        // 2. Unconditionally enqueue a CPU RGBA frame via send_active_page_frame.
        // 3. Restore ControlMode::HumanGui and synchronize HeadlessUiShell.
        handle_host_event(
            &mut app,
            &mut shell,
            UiHostEvent::SurfaceAttached {
                viewport,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
                scale_factor: viewport.scale_factor,
            },
            &proxy,
            Some(&mut bridge_slot),
        );

        assert!(bridge_slot.is_none(), "bridge slot must be cleared");
        assert!(
            !token_path.exists(),
            "token file must be removed when bridge drops on SurfaceAttached"
        );
        assert!(
            TcpStream::connect(addr).is_err(),
            "stopped loopback bridge socket must close immediately"
        );
        assert_eq!(
            app.surface_attachment_state(),
            SurfaceAttachmentState::Attached {
                viewport,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
                scale_factor: viewport.scale_factor,
            }
        );
        assert_eq!(
            app.orchestrator().handoff().state(),
            HandoffState::Active {
                mode: ControlMode::HumanGui
            }
        );
        assert_eq!(shell.handoff_switch().active_mode, ControlMode::HumanGui);
        assert!(!shell.handoff_switch().waiting_for_human);

        let frames = proxy.drain_recorded_frames();
        assert!(
            !frames.is_empty(),
            "SurfaceAttached must enqueue a CPU RGBA frame even when system_prefers_dark() is None"
        );

        let _ = fs::remove_dir_all(&secret_dir);
    }

    #[test]
    fn surface_attached_preserves_waiting_for_human_during_escalation_attach() {
        let viewport = ViewportSize::new(1280, 800, 1.0);
        let mut app = BrowserApp::new(
            AppHostTarget::Desktop,
            BrowserConfig {
                execution_mode: ExecutionMode::Gui,
                ..BrowserConfig::default()
            },
            viewport,
        );
        let mut shell = prepare_desktop_live_shell(&mut app);
        let proxy = WgpuHostProxy::recording();
        let mut bridge_slot: Option<ActiveLoopbackBridge> = None;
        let mut errors = Vec::new();
        let secret_dir = unique_test_dir("escalation-attach");

        let _ = detach_to_background_in_dir(
            &mut app,
            Some(&proxy),
            Some(&mut bridge_slot),
            &secret_dir,
            &mut errors,
        );
        assert!(bridge_slot.is_some());

        let active_tab = app.tabs().active_tab().expect("active tab").id;
        app.orchestrator_mut().trigger_human_handoff(
            active_tab,
            HandoffReason::ManualEmergencyStop,
            "approval required",
        );
        assert!(matches!(
            app.orchestrator().handoff().state(),
            HandoffState::WaitingForHuman { .. }
        ));

        let _ = proxy.drain_recorded_commands();
        let _ = proxy.drain_recorded_frames();
        handle_host_event(
            &mut app,
            &mut shell,
            UiHostEvent::SurfaceAttached {
                viewport,
                stack: GraphicsStackProfile::UnifiedWgpu30Egui,
                scale_factor: viewport.scale_factor,
            },
            &proxy,
            Some(&mut bridge_slot),
        );

        assert!(bridge_slot.is_none());
        assert!(
            matches!(
                app.orchestrator().handoff().state(),
                HandoffState::WaitingForHuman { .. }
            ),
            "SurfaceAttached must preserve WaitingForHuman during escalation attach"
        );
        assert!(shell.handoff_switch().waiting_for_human);
        let frames = proxy.drain_recorded_frames();
        assert!(
            !frames.is_empty(),
            "escalation SurfaceAttached must still repaint viewport frame"
        );

        let _ = fs::remove_dir_all(&secret_dir);
    }
}
