//! Desktop viewport click and keyboard text-input dispatch helpers for [`crate::desktop_host`].
//!
//! Extracted into a focused sibling module to keep `desktop_host.rs` strictly under the
//! 1,000-line module-size limit while sharing [`crate::viewport_hit_test`] with `browser-app-ffi`.

use browser_core::CoreError;
use browser_ui::{ChromeFocusTarget, WgpuHostProxy};
use web_engine::WebEngineBackend;

use crate::BrowserApp;
use crate::accessibility_bridge::ViewportActivationOutcome;
use crate::desktop_background_nav::{
    BackgroundNavigationCoordinator, dispatch_viewport_activation_with_coordinator,
};
use crate::desktop_host::{record_desktop_core_error, record_redacted_desktop_error};
use crate::viewport_hit_test::{
    apply_focused_viewport_text_input, has_active_blocking_overlay,
    hit_test_viewport_interactive_node, resolve_href_against_base,
};

const BLOCKED_LINK_SCHEME_NOTICE: &str =
    "Link navigation was blocked because this URL scheme is not allowed.";
const BLOCKED_LINK_POLICY_NOTICE: &str = "Link navigation was blocked by browser security policy.";

/// Handles a desktop `ChromeRenderAction::ClickViewport { local_x, local_y }` action.
///
/// Returns `true` when the active page frame should be re-rasterized and presented.
pub(crate) fn handle_desktop_viewport_click(
    app: &mut BrowserApp,
    local_x: f32,
    local_y: f32,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    errors: &mut Vec<String>,
) -> bool {
    // Defense in depth: Z-layer 1 safety prompts and Z-layer 2 overlay drawers always block
    // webpage clicks fail-closed.
    if has_active_blocking_overlay(app) {
        return false;
    }

    let Some(target) = hit_test_viewport_interactive_node(app, local_x, local_y) else {
        if matches!(
            app.ui().focus_state().active_target,
            ChromeFocusTarget::ViewportNode(_)
        ) {
            app.ui_mut().set_focus(ChromeFocusTarget::WebViewport);
        }
        return false;
    };

    app.ui_mut()
        .set_focus(ChromeFocusTarget::ViewportNode(target.node_id));

    if let Some(raw_href) = target.href.as_deref() {
        let base_url = app.web_engine().current_url().to_owned();
        let Some(resolved_url) = resolve_href_against_base(&base_url, raw_href) else {
            errors.push(record_redacted_desktop_error(
                app,
                "desktop.viewport_link",
                BLOCKED_LINK_SCHEME_NOTICE,
            ));
            return false;
        };

        let validated = match app.config().navigation.validate_url(&resolved_url) {
            Ok(valid) => valid.into_inner(),
            Err(CoreError::NavigationBlocked(_)) => {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.viewport_link",
                    BLOCKED_LINK_POLICY_NOTICE,
                ));
                return false;
            }
            Err(err) => {
                errors.push(record_desktop_core_error(
                    app,
                    "desktop.viewport_link",
                    &err,
                ));
                return false;
            }
        };

        if let Some(coord) = nav_coordinator {
            return dispatch_viewport_activation_with_coordinator(
                app,
                ViewportActivationOutcome::PendingLinkNavigation { url: validated },
                host_proxy,
                coord,
                errors,
            );
        }

        return match app.navigate_active_tab(&validated) {
            Ok(_) => {
                app.sync_viewport_accessibility();
                true
            }
            Err(CoreError::NavigationBlocked(_)) => {
                errors.push(record_redacted_desktop_error(
                    app,
                    "desktop.viewport_link",
                    BLOCKED_LINK_POLICY_NOTICE,
                ));
                false
            }
            Err(err) => {
                let should_repaint = matches!(err, CoreError::NavigationFailed(_));
                errors.push(record_desktop_core_error(
                    app,
                    "desktop.viewport_link",
                    &err,
                ));
                app.sync_viewport_accessibility();
                should_repaint
            }
        };
    }

    if target.is_editable {
        app.sync_viewport_accessibility();
        return true;
    }

    if let Some(coord) = nav_coordinator {
        let outcome = app.activate_viewport_node_deferring_navigation(target.node_id);
        dispatch_viewport_activation_with_coordinator(app, outcome, host_proxy, coord, errors)
    } else {
        app.execute_viewport_node_activation(target.node_id)
    }
}

/// Handles a desktop `ChromeRenderAction::ViewportTextInput { text, backspace_count }` action.
///
/// Returns `true` when the focused webpage input was mutated and the viewport should repaint.
pub(crate) fn handle_desktop_viewport_text_input(
    app: &mut BrowserApp,
    text: &str,
    backspace_count: u32,
) -> bool {
    apply_focused_viewport_text_input(app, text, backspace_count).consumed
}

/// Handles a desktop `ChromeRenderAction::ZoomViewport { delta }` action.
///
/// Returns `true` when the clamped viewport zoom changed and the viewport should repaint.
pub(crate) fn handle_desktop_viewport_zoom(app: &mut BrowserApp, delta: f32) -> bool {
    app.zoom_viewport_by(delta)
}

/// Handles a desktop `ChromeRenderAction::ResetViewportZoom` action.
///
/// Returns `true` when the viewport zoom changed back to 100% and the viewport should repaint.
pub(crate) fn handle_desktop_viewport_zoom_reset(app: &mut BrowserApp) -> bool {
    app.reset_viewport_zoom()
}
