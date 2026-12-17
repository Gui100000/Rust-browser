//! Tab lifecycle and URL navigation C-ABI entrypoints.

use std::ffi::c_char;
use std::ptr;

use browser_app::{AgentError, build_navigation_error_html};
use browser_core::{CoreError, TabId, TabManager};
use serde_json::json;

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{BrowserAppHandle, FfiStatus, map_core_error, run_ffi_boundary};

fn is_policy_block_agent_error(err: &AgentError) -> bool {
    match err {
        AgentError::NavigationBlocked(_)
        | AgentError::TaintDenied(_)
        | AgentError::HookBlocked(_)
        | AgentError::RightsOptOutBlocked { .. }
        | AgentError::Core(CoreError::NavigationBlocked(_)) => true,
        AgentError::Engine(engine_err) => engine_err.is_policy_block(),
        _ => false,
    }
}

/// Opens a new tab after validating `url_utf8` against the active navigation/SSRF policy.
///
/// On success, writes the newly created tab ID into `out_tab_id` and returns [`FfiStatus::Ok`].
/// On failure, writes `0` into `out_tab_id` (when non-null) and returns an error code such as
/// [`FfiStatus::InvalidUtf8`] or [`FfiStatus::NavigationBlocked`].
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
/// - `out_tab_id` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_open_tab(
    handle: *mut BrowserAppHandle,
    url_utf8: *const c_char,
    out_tab_id: *mut u64,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_tab_id.is_null() {
            // SAFETY: `out_tab_id` was verified non-null and is writable per the safety contract.
            unsafe {
                *out_tab_id = 0;
            }
        }
        if handle.is_null() || url_utf8.is_null() || out_tab_id.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let url = match unsafe { read_c_str_utf8(url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.open_tab_without_engine_sync(url) {
            Ok(tab_id @ TabId(id)) => {
                match handle_ref
                    .app
                    .orchestrator_mut()
                    .navigate_human(url, Some(tab_id))
                {
                    Ok(final_url) => {
                        if !final_url.is_empty()
                            && final_url != url
                            && let Err(ref err) =
                                handle_ref.app.update_tab_url_and_sync(tab_id, &final_url)
                        {
                            let _ = handle_ref.app.close_tab(tab_id);
                            handle_ref.app.sync_viewport_accessibility();
                            handle_ref.bump_accessibility_revision();
                            return map_core_error(err);
                        }
                    }
                    Err(err) => {
                        if is_policy_block_agent_error(&err) {
                            let _ = handle_ref.app.close_tab(tab_id);
                            handle_ref.app.sync_viewport_accessibility();
                            handle_ref.bump_accessibility_revision();
                            return FfiStatus::NavigationBlocked;
                        }
                        let err_msg = err.to_string();
                        let fallback_html = build_navigation_error_html(url, &err_msg);
                        handle_ref
                            .app
                            .web_engine_mut()
                            .load_html("about:error", &fallback_html);
                    }
                }
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                // SAFETY: `out_tab_id` was verified non-null and writable.
                unsafe {
                    *out_tab_id = id;
                }
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Navigates an existing tab (`tab_id`) to `url_utf8` after fail-closed null, UTF-8, and
/// [`browser_core::NavigationPolicy`] validation.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not exist, [`FfiStatus::InvalidUtf8`] if
/// `url_utf8` is not valid UTF-8, or [`FfiStatus::NavigationBlocked`] if the URL violates the
/// active SSRF/scheme policy.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_navigate_tab(
    handle: *mut BrowserAppHandle,
    tab_id: u64,
    url_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() || url_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let url = match unsafe { read_c_str_utf8(url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let target_id = TabId(tab_id);
        if handle_ref.app.tabs().get_tab(target_id).is_none() {
            return FfiStatus::TabNotFound;
        }

        let validated = match handle_ref.app.config().navigation.validate_url(url) {
            Ok(validated) => validated,
            Err(ref err) => return map_core_error(err),
        };

        let is_active_tab = handle_ref
            .app
            .tabs()
            .active_tab()
            .is_some_and(|tab| tab.id == target_id);
        if !is_active_tab {
            return match handle_ref
                .app
                .navigate_tab(target_id, validated.into_inner())
            {
                Ok(_) => {
                    handle_ref.bump_accessibility_revision();
                    FfiStatus::Ok
                }
                Err(ref err) => map_core_error(err),
            };
        }

        let committed_url = match handle_ref
            .app
            .orchestrator_mut()
            .navigate_human(validated.as_str(), Some(target_id))
        {
            Ok(final_url) => {
                if final_url.is_empty() {
                    validated.into_inner()
                } else {
                    final_url
                }
            }
            Err(err) => {
                if is_policy_block_agent_error(&err) {
                    return FfiStatus::NavigationBlocked;
                }
                let err_msg = err.to_string();
                let error_html = build_navigation_error_html(validated.as_str(), &err_msg);
                handle_ref
                    .app
                    .web_engine_mut()
                    .load_html("about:error", &error_html);
                validated.into_inner()
            }
        };

        if let Err(ref err) = handle_ref.app.navigate_tab(target_id, committed_url) {
            return map_core_error(err);
        }
        handle_ref.app.sync_viewport_accessibility();
        handle_ref.bump_accessibility_revision();
        FfiStatus::Ok
    })
}

/// Switches the active tab to `tab_id` across the tab manager, orchestrator, and UI shell.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_switch_tab(handle: *mut BrowserAppHandle, tab_id: u64) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        let target_id = TabId(tab_id);
        match handle_ref.app.activate_tab_with_engine_result(target_id) {
            Ok(engine_result) => {
                if let Err(err) = engine_result {
                    if err.is_policy_block() {
                        return FfiStatus::NavigationBlocked;
                    }
                    if let Some(url) = handle_ref
                        .app
                        .tabs()
                        .get_tab(target_id)
                        .map(|tab| tab.url.clone())
                    {
                        let err_msg = err.to_string();
                        let error_html = build_navigation_error_html(&url, &err_msg);
                        handle_ref
                            .app
                            .web_engine_mut()
                            .load_html("about:error", &error_html);
                    }
                }
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Closes an existing tab by its numeric `tab_id`.
///
/// Returns [`FfiStatus::TabNotFound`] if `tab_id` does not match an open tab.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_close_tab(handle: *mut BrowserAppHandle, tab_id: u64) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.close_tab(TabId(tab_id)) {
            Ok(()) => {
                handle_ref.tab_translation_overrides.remove(&TabId(tab_id));
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(ref err) => map_core_error(err),
        }
    })
}

/// Queries the current number of open tabs in the active session.
///
/// On success, writes the open tab count into `out_count` and returns [`FfiStatus::Ok`].
/// On failure, writes `0` into `out_count` (when non-null).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_count` must be null or a valid, writable pointer to a `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_tab_count(
    handle: *const BrowserAppHandle,
    out_count: *mut u64,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_count.is_null() {
            // SAFETY: `out_count` was verified non-null and writable per the safety contract.
            unsafe {
                *out_count = 0;
            }
        }
        if handle.is_null() || out_count.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let count = handle_ref.app.tabs().list_tabs().len() as u64;
        // SAFETY: `out_count` was verified non-null and writable.
        unsafe {
            *out_count = count;
        }
        FfiStatus::Ok
    })
}

/// Submits raw omnibox / address-bar input on the active tab, normalizing bare domains/hosts to
/// HTTPS while preserving explicit schemes (such as `about:blank`) and enforcing
/// [`browser_core::NavigationPolicy`] SSRF and scheme rules.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` or `raw_url_utf8` is null,
/// [`FfiStatus::InvalidUtf8`] if `raw_url_utf8` is not valid UTF-8, or
/// [`FfiStatus::NavigationBlocked`] if the resolved URL is rejected by policy.
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `raw_url_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_submit_omnibox_url(
    handle: *mut BrowserAppHandle,
    raw_url_utf8: *const c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() || raw_url_utf8.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `raw_url_utf8` is non-null and points to a NUL-terminated C string per the safety contract.
        let raw_url = match unsafe { read_c_str_utf8(raw_url_utf8) } {
            Ok(url) => url,
            Err(status) => return status,
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.submit_omnibox_url(raw_url) {
            Ok(_validated) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Navigates the active tab one step backward in its per-tab history stack.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success
/// (including when the active tab is already at the start of its history stack).
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_go_back(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.go_back() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Navigates the active tab one step forward in its per-tab history stack.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success
/// (including when the active tab is already at the end of its history stack).
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_go_forward(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.go_forward() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Reloads the currently active tab, transitioning it to loading state and re-synchronizing the
/// web engine and UI shell.
///
/// Returns [`FfiStatus::NullPointer`] if `handle` is null, or [`FfiStatus::Ok`] on success.
///
/// # Safety
///
/// `handle` must be either null (rejected with [`FfiStatus::NullPointer`]) or a valid,
/// exclusively borrowed pointer returned by [`browser_app_create`](crate::browser_app_create).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_reload_active_tab(handle: *mut BrowserAppHandle) -> i32 {
    run_ffi_boundary(|| {
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.reload_active_tab() {
            Ok(Some(_url)) => {
                handle_ref.app.sync_viewport_accessibility();
                handle_ref.bump_accessibility_revision();
                FfiStatus::Ok
            }
            Ok(None) => FfiStatus::Ok,
            Err(ref err) => {
                if matches!(err, CoreError::NavigationFailed(_)) {
                    handle_ref.app.sync_viewport_accessibility();
                    handle_ref.bump_accessibility_revision();
                }
                map_core_error(err)
            }
        }
    })
}

/// Serializes the active tab metadata, navigation state (`can_go_back`, `can_go_forward`,
/// `is_loading`), total tab count, and full open tab list as a UTF-8 JSON C string.
///
/// On success, writes a heap-allocated C string pointer into `out_json` that the caller must free
/// with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid shared pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_active_tab_json(
    handle: *const BrowserAppHandle,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if out_json.is_null() {
            return FfiStatus::NullPointer;
        }
        // SAFETY: `out_json` was verified non-null and writable per the safety contract.
        unsafe {
            *out_json = ptr::null_mut();
        }
        if handle.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `handle` is non-null and valid for shared reads per the safety contract.
        let handle_ref = unsafe { &*handle };
        let tabs = handle_ref.app.tabs().list_tabs();
        let active_tab = tabs.iter().find(|tab| tab.active).cloned();
        let (can_go_back, can_go_forward, is_loading) =
            active_tab.as_ref().map_or((false, false, false), |tab| {
                (
                    handle_ref.app.tabs().can_go_back(tab.id),
                    handle_ref.app.tabs().can_go_forward(tab.id),
                    handle_ref.app.tabs().is_tab_loading(tab.id),
                )
            });
        let payload = json!({
            "tab_count": tabs.len(),
            "active_tab": active_tab,
            "can_go_back": can_go_back,
            "can_go_forward": can_go_forward,
            "is_loading": is_loading,
            "tabs": tabs,
        });

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&payload), out_json) }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::ptr;
    use std::sync::{Arc, Mutex};

    use browser_app::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
        WebEngineBackend,
    };
    use browser_core::{BrowserConfig, TabManager, ViewportSize};

    use super::*;
    use crate::types::BrowserAppHandle;
    use crate::{
        BROWSER_APP_ORIENTATION_PORTRAIT, browser_app_accessibility_snapshot_json,
        browser_app_destroy, browser_app_string_free,
    };

    #[derive(Clone)]
    enum RouteOutcome {
        Html { final_url: String, body: String },
        Err(HttpFetchError),
    }

    struct MockFfiFetcher {
        routes: Mutex<BTreeMap<String, RouteOutcome>>,
    }

    impl MockFfiFetcher {
        fn new() -> Self {
            Self {
                routes: Mutex::new(BTreeMap::new()),
            }
        }

        fn set_html(&self, url: &str, final_url: &str, body: &str) {
            self.routes.lock().expect("routes").insert(
                url.to_owned(),
                RouteOutcome::Html {
                    final_url: final_url.to_owned(),
                    body: body.to_owned(),
                },
            );
        }

        fn set_error(&self, url: &str, err: HttpFetchError) {
            self.routes
                .lock()
                .expect("routes")
                .insert(url.to_owned(), RouteOutcome::Err(err));
        }
    }

    impl HttpFetcher for MockFfiFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            let outcome = self
                .routes
                .lock()
                .expect("routes")
                .get(&request.url)
                .cloned()
                .unwrap_or_else(|| {
                    RouteOutcome::Err(HttpFetchError::DnsResolutionFailed {
                        redacted_url: request.url.clone(),
                        reason: "unmapped route".to_owned(),
                    })
                });
            match outcome {
                RouteOutcome::Html { final_url, body } => Ok(HttpResponse {
                    metadata: HttpResponseMetadata {
                        final_url,
                        status_code: 200,
                        content_type: Some("text/html; charset=utf-8".to_owned()),
                        content_language: None,
                        x_robots_tag: None,
                        tdm_reservation: None,
                        tdm_policy: None,
                        headers: BTreeMap::new(),
                        raw_headers: Vec::new(),
                    },
                    body: body.into_bytes(),
                }),
                RouteOutcome::Err(err) => Err(err),
            }
        }
    }

    fn make_handle_with_fetcher(
        config: BrowserConfig,
        fetcher: Arc<dyn HttpFetcher>,
    ) -> *mut BrowserAppHandle {
        let mut app = browser_app::BrowserApp::new(
            browser_app::AppHostTarget::Android,
            config,
            ViewportSize::new(412, 915, 2.5),
        );
        app.with_http_fetcher(fetcher);
        Box::into_raw(Box::new(BrowserAppHandle {
            app,
            tab_translation_overrides: BTreeMap::new(),
            orientation: BROWSER_APP_ORIENTATION_PORTRAIT,
            accessibility_snapshot_revision: 0,
        }))
    }

    fn read_active_tab_json(handle: *const BrowserAppHandle) -> serde_json::Value {
        let mut out_json: *mut c_char = ptr::null_mut();
        let status = unsafe { browser_app_active_tab_json(handle, &mut out_json) };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert!(!out_json.is_null());
        let text = unsafe { CStr::from_ptr(out_json) }
            .to_str()
            .expect("utf-8 json")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(out_json) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid json")
    }

    fn read_accessibility_snapshot_json(handle: *const BrowserAppHandle) -> serde_json::Value {
        let mut out_json: *mut c_char = ptr::null_mut();
        let status = unsafe { browser_app_accessibility_snapshot_json(handle, &mut out_json) };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert!(!out_json.is_null());
        let text = unsafe { CStr::from_ptr(out_json) }
            .to_str()
            .expect("utf-8 json")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(out_json) },
            FfiStatus::Ok as i32
        );
        serde_json::from_str(&text).expect("valid json")
    }

    #[test]
    fn inactive_tab_navigation_preserves_active_viewport_until_switch() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        fetcher.set_html(
            "https://example.com",
            "https://example.com",
            "<html><head><title>Safe Active</title></head><body><h1>Safe Active</h1></body></html>",
        );
        fetcher.set_html(
            "https://other.example",
            "https://other.example",
            "<html><head><title>Other Tab</title></head><body><h1>Other Tab</h1></body></html>",
        );
        fetcher.set_html(
            "http://attacker.example",
            "http://attacker.example",
            "<html><head><title>Attacker Page</title></head><body><h1>Attacker Page</h1></body></html>",
        );

        let handle = make_handle_with_fetcher(
            BrowserConfig::default(),
            Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        );

        let url1 = CString::new("https://example.com").expect("cstr");
        let mut tab1_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url1.as_ptr(), &mut tab1_id) },
            FfiStatus::Ok as i32
        );

        let url2 = CString::new("https://other.example").expect("cstr");
        let mut tab2_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url2.as_ptr(), &mut tab2_id) },
            FfiStatus::Ok as i32
        );

        assert_eq!(
            unsafe { browser_app_switch_tab(handle, tab1_id) },
            FfiStatus::Ok as i32
        );

        // Navigate the inactive background tab (tab2).
        let attacker_url = CString::new("http://attacker.example").expect("cstr");
        assert_eq!(
            unsafe { browser_app_navigate_tab(handle, tab2_id, attacker_url.as_ptr()) },
            FfiStatus::Ok as i32
        );

        // Active tab, URL bar, shared web engine, and accessibility snapshot must remain on tab1.
        let active_after_bg_nav = read_active_tab_json(handle);
        assert_eq!(active_after_bg_nav["active_tab"]["id"], tab1_id);
        assert_eq!(
            active_after_bg_nav["active_tab"]["url"],
            "https://example.com"
        );
        assert_eq!(
            unsafe { (&*handle).app.ui().url_bar().value.as_str() },
            "https://example.com"
        );
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "https://example.com"
        );
        let snap_after_bg_nav = read_accessibility_snapshot_json(handle);
        assert_eq!(
            snap_after_bg_nav["viewport_subtree"]["url"],
            "https://example.com"
        );
        let viewport_subtree_str = snap_after_bg_nav["viewport_subtree"].to_string();
        assert!(
            !viewport_subtree_str.contains("http://attacker.example")
                && !viewport_subtree_str.contains("Attacker Page"),
            "inactive tab navigation must not overwrite active viewport accessibility snapshot"
        );

        // Inactive tab's stored URL must be updated in TabManager.
        assert_eq!(
            unsafe {
                (&*handle)
                    .app
                    .tabs()
                    .get_tab(TabId(tab2_id))
                    .map(|tab| tab.url.as_str())
            },
            Some("http://attacker.example")
        );

        // Switching to tab2 later loads its updated URL into the engine and viewport snapshot.
        assert_eq!(
            unsafe { browser_app_switch_tab(handle, tab2_id) },
            FfiStatus::Ok as i32
        );
        let active_after_switch = read_active_tab_json(handle);
        assert_eq!(active_after_switch["active_tab"]["id"], tab2_id);
        assert_eq!(
            active_after_switch["active_tab"]["url"],
            "http://attacker.example"
        );
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "http://attacker.example"
        );
        let snap_after_switch = read_accessibility_snapshot_json(handle);
        assert_eq!(
            snap_after_switch["viewport_subtree"]["url"],
            "http://attacker.example"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn policy_blocked_switch_tab_returns_navigation_blocked_and_preserves_previous_tab() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        fetcher.set_html(
            "https://example.com/account",
            "https://example.com/account",
            "<html><head><title>Account</title></head><body><h1>Account</h1></body></html>",
        );
        fetcher.set_html(
            "https://attacker.example/login",
            "https://attacker.example/login",
            "<html><head><title>Login</title></head><body><h1>Login</h1></body></html>",
        );

        let handle = make_handle_with_fetcher(
            BrowserConfig::default(),
            Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        );

        let url1 = CString::new("https://example.com/account").expect("cstr");
        let mut tab1_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url1.as_ptr(), &mut tab1_id) },
            FfiStatus::Ok as i32
        );

        let url2 = CString::new("https://attacker.example/login").expect("cstr");
        let mut tab2_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url2.as_ptr(), &mut tab2_id) },
            FfiStatus::Ok as i32
        );

        // Now tab1's route starts returning an HTTPS-to-HTTP downgrade redirect.
        fetcher.set_html(
            "https://example.com/account",
            "http://example.com/insecure",
            "<html><head><title>Insecure</title></head><body><h1>Insecure</h1></body></html>",
        );

        let status = unsafe { browser_app_switch_tab(handle, tab1_id) };
        assert_eq!(status, FfiStatus::NavigationBlocked as i32);

        // Active tab, URL bar, web engine, and accessibility snapshot must all stay on tab2.
        let active_json = read_active_tab_json(handle);
        assert_eq!(active_json["active_tab"]["id"], tab2_id);
        assert_eq!(
            active_json["active_tab"]["url"],
            "https://attacker.example/login"
        );
        assert_eq!(
            unsafe { (&*handle).app.ui().url_bar().value.as_str() },
            "https://attacker.example/login"
        );
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "https://attacker.example/login"
        );
        let snap = read_accessibility_snapshot_json(handle);
        assert_eq!(
            snap["viewport_subtree"]["url"],
            "https://attacker.example/login"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn open_tab_rolls_back_and_returns_navigation_blocked_on_runtime_policy_block() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        // Runtime HTTPS-to-HTTP downgrade redirect is blocked by EngineNavigationPolicy.
        fetcher.set_html(
            "https://downgrade.example/start",
            "http://downgrade.example/insecure",
            "<html><head><title>Insecure</title></head><body><h1>Insecure</h1></body></html>",
        );

        let handle = make_handle_with_fetcher(
            BrowserConfig::default(),
            Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        );
        let initial_count = unsafe { (&*handle).app.tabs().list_tabs().len() };

        let url = CString::new("https://downgrade.example/start").expect("cstr");
        let mut out_tab_id: u64 = 999;
        let status = unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut out_tab_id) };
        assert_eq!(status, FfiStatus::NavigationBlocked as i32);
        assert_eq!(out_tab_id, 0);
        assert_eq!(
            unsafe { (&*handle).app.tabs().list_tabs().len() },
            initial_count,
            "policy-blocked open_tab must roll back the newly created tab"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn open_tab_and_navigate_tab_commit_post_redirect_final_url_and_sync_ui() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        fetcher.set_html(
            "https://open-src.example/start",
            "http://open-dest.example/final",
            "<html><head><title>Open Dest</title></head><body><h1>Open Dest</h1></body></html>",
        );
        fetcher.set_html(
            "https://nav-src.example/start",
            "http://nav-dest.example/final",
            "<html><head><title>Nav Dest</title></head><body><h1>Nav Dest</h1></body></html>",
        );

        let mut config = BrowserConfig::default();
        config.navigation.block_https_downgrades = false;
        let handle = make_handle_with_fetcher(config, Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

        let open_url = CString::new("https://open-src.example/start").expect("cstr");
        let mut tab_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, open_url.as_ptr(), &mut tab_id) },
            FfiStatus::Ok as i32
        );
        assert_ne!(tab_id, 0);

        let after_open = read_active_tab_json(handle);
        assert_eq!(
            after_open["active_tab"]["url"],
            "http://open-dest.example/final"
        );
        assert_eq!(
            unsafe { (&*handle).app.ui().url_bar().value.as_str() },
            "http://open-dest.example/final"
        );
        assert!(unsafe { !(&*handle).app.ui().url_bar().is_secure });

        let nav_url = CString::new("https://nav-src.example/start").expect("cstr");
        assert_eq!(
            unsafe { browser_app_navigate_tab(handle, tab_id, nav_url.as_ptr()) },
            FfiStatus::Ok as i32
        );
        let after_nav = read_active_tab_json(handle);
        assert_eq!(
            after_nav["active_tab"]["url"],
            "http://nav-dest.example/final"
        );
        assert_eq!(
            unsafe { (&*handle).app.ui().url_bar().value.as_str() },
            "http://nav-dest.example/final"
        );
        assert!(unsafe { !(&*handle).app.ui().url_bar().is_secure });

        // Close all tabs -> engine resets cleanly to about:blank.
        let tab_ids: Vec<u64> = unsafe {
            (&*handle)
                .app
                .tabs()
                .list_tabs()
                .into_iter()
                .map(|t| t.id.0)
                .collect()
        };
        for id in tab_ids {
            assert_eq!(
                unsafe { browser_app_close_tab(handle, id) },
                FfiStatus::Ok as i32
            );
        }
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "about:blank"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn transport_failure_renders_escaped_redacted_error_page_at_about_error() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        fetcher.set_error(
            "https://offline.example/page?access_token=top_secret_xyz",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://offline.example/page".to_owned(),
                reason: "connection reset <script>alert(1)</script>".to_owned(),
            },
        );

        let handle = make_handle_with_fetcher(
            BrowserConfig::default(),
            Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        );
        let url =
            CString::new("https://offline.example/page?access_token=top_secret_xyz").expect("cstr");
        let mut tab_id: u64 = 0;
        assert_eq!(
            unsafe { browser_app_open_tab(handle, url.as_ptr(), &mut tab_id) },
            FfiStatus::Ok as i32
        );
        assert_ne!(tab_id, 0);
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "about:error"
        );
        let graph = unsafe { (&*handle).app.web_engine().extract_semantic_graph() };
        assert_eq!(graph.title, "Unable to load page");
        let text: String = graph
            .nodes
            .values()
            .map(|n| n.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!text.contains("top_secret_xyz"));
        assert!(!text.contains("<script>"));
        assert!(text.contains("Check your internet connection"));

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    #[test]
    fn map_core_error_maps_navigation_failed_to_dedicated_ffi_status_8() {
        assert_eq!(FfiStatus::NavigationFailed as i32, 8);
        assert_eq!(
            map_core_error(&CoreError::NavigationFailed("dns lookup failed".to_owned())),
            FfiStatus::NavigationFailed
        );
        assert_eq!(
            map_core_error(&CoreError::NavigationBlocked("ssrf".to_owned())),
            FfiStatus::NavigationBlocked
        );
    }

    #[test]
    fn omnibox_history_and_reload_return_navigation_failed_and_sync_about_error_accessibility() {
        let fetcher = Arc::new(MockFfiFetcher::new());
        fetcher.set_html(
            "https://site.example/one",
            "https://site.example/one",
            "<html><head><title>Page One</title></head><body><h1>Page One</h1></body></html>",
        );
        fetcher.set_html(
            "https://site.example/two",
            "https://site.example/two",
            "<html><head><title>Page Two</title></head><body><h1>Page Two</h1></body></html>",
        );

        let handle = make_handle_with_fetcher(
            BrowserConfig::default(),
            Arc::clone(&fetcher) as Arc<dyn HttpFetcher>,
        );

        // Seed history: one -> two.
        let one_url = CString::new("https://site.example/one").expect("cstr");
        let two_url = CString::new("https://site.example/two").expect("cstr");
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, one_url.as_ptr()) },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, two_url.as_ptr()) },
            FfiStatus::Ok as i32
        );

        // 1. Omnibox transport failure -> FfiStatus::NavigationFailed (8) + about:error accessibility synced.
        fetcher.set_error(
            "https://offline.example/fail?api_key=secret_token_abc",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://offline.example/fail".to_owned(),
                reason: "NXDOMAIN".to_owned(),
            },
        );
        let offline_url =
            CString::new("https://offline.example/fail?api_key=secret_token_abc").expect("cstr");
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, offline_url.as_ptr()) },
            FfiStatus::NavigationFailed as i32
        );
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "about:error"
        );
        let snap_omnibox = read_accessibility_snapshot_json(handle);
        assert_eq!(snap_omnibox["viewport_subtree"]["url"], "about:error");
        let snap_text = snap_omnibox["viewport_subtree"].to_string();
        assert!(snap_text.contains("Unable to load page"));
        assert!(!snap_text.contains("secret_token_abc"));
        assert!(!snap_text.contains("NXDOMAIN"));

        // 2. Reload transport failure -> FfiStatus::NavigationFailed (8) + about:error accessibility synced.
        fetcher.set_error(
            "https://site.example/two",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://site.example/two".to_owned(),
                reason: "offline".to_owned(),
            },
        );
        assert_eq!(
            unsafe { browser_app_reload_active_tab(handle) },
            FfiStatus::NavigationFailed as i32
        );
        assert_eq!(
            read_accessibility_snapshot_json(handle)["viewport_subtree"]["url"],
            "about:error"
        );

        // 3. Go back transport failure -> FfiStatus::NavigationFailed (8) + about:error accessibility synced.
        fetcher.set_error(
            "https://site.example/one",
            HttpFetchError::DnsResolutionFailed {
                redacted_url: "https://site.example/one".to_owned(),
                reason: "offline".to_owned(),
            },
        );
        assert_eq!(
            unsafe { browser_app_go_back(handle) },
            FfiStatus::NavigationFailed as i32
        );
        assert_eq!(
            read_accessibility_snapshot_json(handle)["viewport_subtree"]["url"],
            "about:error"
        );

        // 4. Restore page one, go back successfully, then break page two and verify go_forward failure.
        fetcher.set_html(
            "https://site.example/one",
            "https://site.example/one",
            "<html><head><title>Page One</title></head><body><h1>Page One</h1></body></html>",
        );
        assert_eq!(unsafe { browser_app_go_back(handle) }, FfiStatus::Ok as i32);
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "https://site.example/one"
        );
        assert_eq!(
            unsafe { browser_app_go_forward(handle) },
            FfiStatus::NavigationFailed as i32
        );
        assert_eq!(
            read_accessibility_snapshot_json(handle)["viewport_subtree"]["url"],
            "about:error"
        );

        // 5. Policy block returns FfiStatus::NavigationBlocked (4) and does NOT overwrite viewport with about:error.
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, one_url.as_ptr()) },
            FfiStatus::Ok as i32
        );
        let ssrf_url = CString::new("http://127.0.0.1/admin").expect("cstr");
        assert_eq!(
            unsafe { browser_app_submit_omnibox_url(handle, ssrf_url.as_ptr()) },
            FfiStatus::NavigationBlocked as i32
        );
        assert_eq!(
            unsafe { (&*handle).app.web_engine().current_url() },
            "https://site.example/one"
        );
        assert_eq!(
            read_accessibility_snapshot_json(handle)["viewport_subtree"]["url"],
            "https://site.example/one"
        );

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }
}
