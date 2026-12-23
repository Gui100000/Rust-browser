use std::ffi::CString;
use std::sync::Arc;

use browser_app::{HttpFetchError, HttpFetcher, WebEngineBackend};
use browser_core::{BrowserConfig, CoreError};

use super::tests::{MockFfiFetcher, make_handle_with_fetcher, read_accessibility_snapshot_json};
use super::*;
use crate::browser_app_destroy;
use crate::types::{FfiStatus, map_core_error};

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
