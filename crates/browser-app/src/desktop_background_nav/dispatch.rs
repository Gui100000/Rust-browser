//! Split-phase desktop navigation, browser control, tab selection, and viewport link dispatchers
//! backed by [`BackgroundNavigationCoordinator`].

use browser_core::{CoreError, TabId, TabManager, redact_sensitive_text};
use browser_ui::{BrowserControlCommand, WgpuHostProxy};

use crate::BrowserApp;
use crate::accessibility_bridge::ViewportActivationOutcome;
use crate::browsing::normalize_omnibox_url;
use crate::desktop_host::record_desktop_core_error;

use super::coordinator::BackgroundNavigationCoordinator;
use super::worker_pool::BackgroundNavigationKind;

pub(crate) fn cancel_all_in_flight_tabs(
    app: &mut BrowserApp,
    coordinator: &mut BackgroundNavigationCoordinator,
) {
    for cancelled_id in coordinator.cancel_all_returning_tabs() {
        app.clear_tab_loading(cancelled_id);
    }
}

/// Attempts to offload a validated remote HTTP/HTTPS navigation onto `coordinator`.
///
/// Returns `Ok(true)` if the navigation was queued asynchronously, `Ok(false)` if it should run
/// synchronously (e.g., `about:blank`, `file://`, or no `HttpFetcher` attached), or `Err(err)` if
/// policy/adblock pre-checks rejected the target URL.
pub(crate) fn try_dispatch_background_navigation(
    app: &mut BrowserApp,
    coordinator: &mut BackgroundNavigationCoordinator,
    tab_id: TabId,
    kind: BackgroundNavigationKind,
    url: &str,
    host_proxy: Option<&WgpuHostProxy>,
) -> Result<bool, CoreError> {
    if !app.can_offload_network_url(url) {
        if kind != BackgroundNavigationKind::SelectTab {
            cancel_all_in_flight_tabs(app, coordinator);
        }
        return Ok(false);
    }
    let validated_url = app
        .web_engine()
        .check_remote_document_url(url)
        .map_err(|err| {
            let redacted = redact_sensitive_text(&err.to_string());
            if err.is_policy_block() {
                CoreError::NavigationBlocked(redacted)
            } else {
                CoreError::NavigationFailed(redacted)
            }
        })?;
    let Some(fetcher) = app.http_fetcher() else {
        return Ok(false);
    };
    let navigation_policy = app.web_engine().navigation_policy().clone();
    let content_blocker = app.web_engine().active_content_blocker();
    let subresource_budget = app.web_engine().subresource_budget();
    match coordinator.enqueue(
        tab_id,
        kind,
        validated_url,
        fetcher,
        navigation_policy,
        content_blocker,
        subresource_budget,
        host_proxy.cloned(),
    ) {
        Ok(cancelled_tabs) => {
            for cancelled_id in cancelled_tabs {
                if cancelled_id != tab_id {
                    app.clear_tab_loading(cancelled_id);
                }
            }
            app.begin_tab_loading(tab_id);
            Ok(true)
        }
        Err(err) => Err(CoreError::NavigationFailed(err.to_string())),
    }
}

fn sync_tabs_and_record_nav_error(
    app: &mut BrowserApp,
    action_kind: &str,
    err: &CoreError,
    errors: &mut Vec<String>,
) {
    let tabs = app.tabs().list_tabs();
    app.ui_mut().sync_tabs(&tabs);
    app.sync_active_tab_navigation_state();
    errors.push(record_desktop_core_error(app, action_kind, err));
}

pub(crate) fn handle_desktop_browser_control_with_coordinator(
    app: &mut BrowserApp,
    command: BrowserControlCommand,
    host_proxy: Option<&WgpuHostProxy>,
    coordinator: &mut BackgroundNavigationCoordinator,
    needs_viewport_frame_refresh: &mut bool,
    errors: &mut Vec<String>,
) -> bool {
    match command {
        BrowserControlCommand::NavigateToUrl { url } => {
            let normalized = normalize_omnibox_url(&url);
            let validated = match app.config().navigation.validate_url(&normalized) {
                Ok(v) => v.into_inner(),
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    return true;
                }
            };
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateToUrl,
                &validated,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::NavigateBack => {
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            let Some(snapshot) = app.tabs().tab_history_snapshot(active_id) else {
                return false;
            };
            if !snapshot.can_go_back || snapshot.current_index == 0 {
                return true;
            }
            let Some(target_url) = snapshot
                .entries
                .get(snapshot.current_index - 1)
                .map(|entry| entry.url.clone())
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateBack,
                &target_url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::NavigateForward => {
            let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) else {
                return false;
            };
            let Some(snapshot) = app.tabs().tab_history_snapshot(active_id) else {
                return false;
            };
            if !snapshot.can_go_forward {
                return true;
            }
            let Some(target_url) = snapshot
                .entries
                .get(snapshot.current_index + 1)
                .map(|entry| entry.url.clone())
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::NavigateForward,
                &target_url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::ReloadPage => {
            let Some((active_id, url)) =
                app.tabs().active_tab().map(|tab| (tab.id, tab.url.clone()))
            else {
                return true;
            };
            match try_dispatch_background_navigation(
                app,
                coordinator,
                active_id,
                BackgroundNavigationKind::ReloadPage,
                &url,
                host_proxy,
            ) {
                Ok(true) => true,
                Ok(false) => false,
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.browser_control", &err, errors);
                    true
                }
            }
        }
        BrowserControlCommand::StopLoading => {
            let _ = coordinator.cancel_all();
            app.clear_all_tabs_loading();
            if let Err(err) = app.stop_loading_active_tab() {
                errors.push(record_desktop_core_error(
                    app,
                    "desktop.browser_control",
                    &err,
                ));
            }
            true
        }
        BrowserControlCommand::NewTab => {
            cancel_all_in_flight_tabs(app, coordinator);
            coordinator.advance_selection_generation();
            false
        }
        BrowserControlCommand::CloseTab(raw_id) => {
            let target_id = TabId(raw_id);
            let closing_active = app.tabs().active_tab().map(|tab| tab.id) == Some(target_id);
            if closing_active {
                cancel_all_in_flight_tabs(app, coordinator);
            } else if coordinator.cancel_tab(target_id) {
                app.clear_tab_loading(target_id);
            }
            match app.close_tab_deferring_network_sync(target_id) {
                Ok(Some((fallback_id, fallback_url))) => {
                    coordinator.advance_selection_generation();
                    match try_dispatch_background_navigation(
                        app,
                        coordinator,
                        fallback_id,
                        BackgroundNavigationKind::SelectTab,
                        &fallback_url,
                        host_proxy,
                    ) {
                        Ok(true) => {}
                        Ok(false) => {
                            app.sync_closed_tab_fallback_locally(fallback_id, &fallback_url);
                            *needs_viewport_frame_refresh = true;
                        }
                        Err(err) => {
                            sync_tabs_and_record_nav_error(
                                app,
                                "desktop.browser_control",
                                &err,
                                errors,
                            );
                        }
                    }
                }
                Ok(None) => {
                    if closing_active {
                        coordinator.advance_selection_generation();
                        *needs_viewport_frame_refresh = true;
                    }
                }
                Err(err) => {
                    errors.push(record_desktop_core_error(
                        app,
                        "desktop.browser_control",
                        &err,
                    ));
                }
            }
            true
        }
        _ => false,
    }
}

pub(crate) fn dispatch_select_tab(
    app: &mut BrowserApp,
    tab_id: TabId,
    host_proxy: Option<&WgpuHostProxy>,
    nav_coordinator: Option<&mut BackgroundNavigationCoordinator>,
    errors: &mut Vec<String>,
) -> bool {
    let mut pending_sync_coord = None;
    if let Some(coord) = nav_coordinator {
        let Some(url) = app.tabs().get_tab(tab_id).map(|tab| tab.url.clone()) else {
            errors.push(record_desktop_core_error(
                app,
                "desktop.select_tab",
                &CoreError::TabNotFound(tab_id),
            ));
            return false;
        };
        match try_dispatch_background_navigation(
            app,
            coord,
            tab_id,
            BackgroundNavigationKind::SelectTab,
            &url,
            host_proxy,
        ) {
            Ok(true) => return false,
            Ok(false) => {
                pending_sync_coord = Some(coord);
            }
            Err(err) => {
                sync_tabs_and_record_nav_error(app, "desktop.select_tab", &err, errors);
                return false;
            }
        }
    }
    if let Err(err) = app.activate_tab(tab_id) {
        let should_repaint = matches!(err, CoreError::NavigationFailed(_));
        if should_repaint && let Some(coord) = pending_sync_coord {
            cancel_all_in_flight_tabs(app, coord);
            coord.advance_selection_generation();
        }
        errors.push(record_desktop_core_error(app, "desktop.select_tab", &err));
        should_repaint
    } else {
        if let Some(coord) = pending_sync_coord {
            cancel_all_in_flight_tabs(app, coord);
            coord.advance_selection_generation();
        }
        true
    }
}

/// Dispatches the result of a split-phase viewport node activation or accessibility action on the
/// desktop GUI thread, offloading validated `http://`/`https://` link targets onto `coordinator`
/// while keeping local DOM updates and `about:` links synchronous.
pub(crate) fn dispatch_viewport_activation_with_coordinator(
    app: &mut BrowserApp,
    outcome: ViewportActivationOutcome,
    host_proxy: Option<&WgpuHostProxy>,
    coordinator: &mut BackgroundNavigationCoordinator,
    errors: &mut Vec<String>,
) -> bool {
    match outcome {
        ViewportActivationOutcome::NoOp => false,
        ViewportActivationOutcome::LocalUpdate => true,
        ViewportActivationOutcome::PendingLinkNavigation { url } => {
            let validated = match app.config().navigation.validate_url(&url) {
                Ok(v) => v.into_inner(),
                Err(err) => {
                    sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                    return false;
                }
            };
            if let Some(active_id) = app.tabs().active_tab().map(|tab| tab.id) {
                match try_dispatch_background_navigation(
                    app,
                    coordinator,
                    active_id,
                    BackgroundNavigationKind::NavigateToUrl,
                    &validated,
                    host_proxy,
                ) {
                    Ok(true) => return false,
                    Ok(false) => {}
                    Err(err) => {
                        sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                        return false;
                    }
                }
            }
            match app.navigate_active_tab(&validated) {
                Ok(_) => {
                    app.sync_viewport_accessibility();
                    true
                }
                Err(err) => {
                    let should_repaint = matches!(err, CoreError::NavigationFailed(_));
                    sync_tabs_and_record_nav_error(app, "desktop.viewport_link", &err, errors);
                    should_repaint
                }
            }
        }
    }
}
