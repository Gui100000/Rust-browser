use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char};
use std::ptr;
use std::sync::{Arc, Mutex};

use browser_app::{
    HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata, WebEngineBackend,
};
use browser_core::{BrowserConfig, TabId, TabManager, ViewportSize};

use super::*;
use crate::types::{BrowserAppHandle, FfiStatus};
use crate::{
    BROWSER_APP_ORIENTATION_PORTRAIT, browser_app_accessibility_snapshot_json, browser_app_destroy,
    browser_app_string_free,
};

#[derive(Clone)]
enum RouteOutcome {
    Html { final_url: String, body: String },
    Err(HttpFetchError),
}

pub(super) struct MockFfiFetcher {
    routes: Mutex<BTreeMap<String, RouteOutcome>>,
}

impl MockFfiFetcher {
    pub(super) fn new() -> Self {
        Self {
            routes: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn set_html(&self, url: &str, final_url: &str, body: &str) {
        self.routes.lock().expect("routes").insert(
            url.to_owned(),
            RouteOutcome::Html {
                final_url: final_url.to_owned(),
                body: body.to_owned(),
            },
        );
    }

    pub(super) fn set_error(&self, url: &str, err: HttpFetchError) {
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

pub(super) fn make_handle_with_fetcher(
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

pub(super) fn read_accessibility_snapshot_json(
    handle: *const BrowserAppHandle,
) -> serde_json::Value {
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
