//! Wave 23I regression tests verifying that desktop navigation, tab lifecycle, reload, and
//! history transitions automatically synchronize `ProprietaryDrm` diagnostics into
//! `HeadlessUiShell::compatibility_notices` with `DRM_NON_CIRCUMVENTION_DISCLOSURE`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use browser_app::{AppHostTarget, BrowserApp, DRM_NON_CIRCUMVENTION_DISCLOSURE};
use browser_core::{BrowserConfig, CoreError, ExecutionMode, TabManager, ViewportSize};
use web_engine::{HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata};

const DRM_PAGE_HTML: &str = r#"<!doctype html>
<html>
  <head>
    <title>Protected Stream</title>
    <style>.player { display: -webkit-box; }</style>
  </head>
  <body>
    <main><h1>Protected Stream</h1></main>
    <script>navigator.requestMediaKeySystemAccess("com.widevine.alpha", []);</script>
  </body>
</html>"#;

const CLEAN_PAGE_HTML: &str = r#"<!doctype html>
<html>
  <head><title>Clean Article</title></head>
  <body><main><h1>Clean Article</h1><p>No DRM required.</p></main></body>
</html>"#;

#[derive(Clone)]
enum RouteOutcome {
    Html { final_url: String, body: String },
    Err(HttpFetchError),
}

struct MockDrmNavFetcher {
    routes: Mutex<BTreeMap<String, RouteOutcome>>,
}

impl MockDrmNavFetcher {
    fn new() -> Self {
        Self {
            routes: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_html(&self, url: &str, body: &str) {
        self.routes.lock().expect("routes").insert(
            url.to_owned(),
            RouteOutcome::Html {
                final_url: url.to_owned(),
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

impl HttpFetcher for MockDrmNavFetcher {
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

fn desktop_app_with_fetcher(fetcher: &Arc<MockDrmNavFetcher>) -> BrowserApp {
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let mut app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    );
    app.with_http_fetcher(Arc::clone(fetcher) as Arc<dyn HttpFetcher>);
    app
}

fn assert_drm_notice_present(app: &BrowserApp) {
    let notices = app.ui().compatibility_notices();
    assert!(
        !notices.is_empty(),
        "expected DRM compatibility notice to be populated"
    );
    assert!(
        notices.iter().all(|notice| {
            notice.non_circumvention_disclosure == DRM_NON_CIRCUMVENTION_DISCLOSURE
                && !notice.feature.contains("-webkit-box")
        }),
        "all compatibility notices must carry DRM_NON_CIRCUMVENTION_DISCLOSURE and exclude non-DRM CSS warnings; got {notices:?}"
    );
    assert!(
        notices.iter().any(|notice| {
            notice.feature.to_ascii_lowercase().contains("widevine")
                || notice.feature.to_ascii_lowercase().contains("eme")
                || notice.message.to_ascii_lowercase().contains("drm")
        }),
        "expected Widevine/EME DRM notice, got {notices:?}"
    );
}

#[test]
fn navigating_to_drm_page_populates_notice_without_blocking_or_stealing_focus_and_navigating_away_clears_it()
 {
    let fetcher = Arc::new(MockDrmNavFetcher::new());
    fetcher.set_html("https://stream.example/watch", DRM_PAGE_HTML);
    fetcher.set_html("https://clean.example/article", CLEAN_PAGE_HTML);

    let mut app = desktop_app_with_fetcher(&fetcher);
    assert!(app.ui().compatibility_notices().is_empty());

    let focus_before = app.ui().focus_state().active_target;

    // Navigating active tab to a DRM page must succeed without blocking or stealing focus.
    let final_url = app
        .navigate_active_tab("https://stream.example/watch")
        .expect("navigation to DRM page must not be blocked");
    assert_eq!(final_url, "https://stream.example/watch");
    assert_drm_notice_present(&app);
    assert_eq!(app.ui().focus_state().active_target, focus_before);
    assert!(!app.ui().focus_state().overlay_active);

    // Navigating away to a non-DRM page must clear stale DRM notices.
    let clean_url = app
        .navigate_active_tab("https://clean.example/article")
        .expect("navigation to clean page should succeed");
    assert_eq!(clean_url, "https://clean.example/article");
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "navigating away to a non-DRM page must clear stale DRM notices"
    );

    // Going back to the DRM page restores the notice; going forward clears it again.
    let back_url = app.go_back().expect("go_back should succeed");
    assert_eq!(back_url.as_deref(), Some("https://stream.example/watch"));
    assert_drm_notice_present(&app);

    let forward_url = app.go_forward().expect("go_forward should succeed");
    assert_eq!(
        forward_url.as_deref(),
        Some("https://clean.example/article")
    );
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "going forward to a clean page must clear stale DRM notices"
    );
}

#[test]
fn switching_tabs_and_closing_drm_tab_clears_stale_notices() {
    let fetcher = Arc::new(MockDrmNavFetcher::new());
    fetcher.set_html("https://clean.example/home", CLEAN_PAGE_HTML);
    fetcher.set_html("https://stream.example/watch", DRM_PAGE_HTML);
    fetcher.set_html("https://stream.example/child", DRM_PAGE_HTML);

    let mut app = desktop_app_with_fetcher(&fetcher);
    let initial_tab = app.tabs().active_tab().map(|tab| tab.id);

    let clean_tab = app
        .open_tab("https://clean.example/home")
        .expect("open clean tab");
    if let Some(id) = initial_tab {
        app.close_tab(id).expect("close initial tab");
    }
    assert!(app.ui().compatibility_notices().is_empty());

    // Opening a DRM tab populates the notice.
    let drm_tab = app
        .open_tab("https://stream.example/watch")
        .expect("open DRM tab");
    assert_drm_notice_present(&app);

    // Switching back to the clean tab clears the DRM notice.
    app.activate_tab(clean_tab)
        .expect("activate clean tab should succeed");
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "switching to a clean tab must clear stale DRM notices"
    );

    // Opening a child DRM tab populates the notice again.
    let child_drm_tab = app
        .open_child_tab(clean_tab, "https://stream.example/child")
        .expect("open child DRM tab");
    assert_drm_notice_present(&app);

    // Closing the active child DRM tab returns to its clean parent tab and clears stale notices.
    app.close_tab(child_drm_tab)
        .expect("close child DRM tab should succeed");
    assert_eq!(app.tabs().active_tab().map(|tab| tab.id), Some(clean_tab));
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "closing child DRM tab to fall back to clean parent tab must clear stale DRM notices"
    );

    // Switching to the remaining DRM tab restores the notice; closing it falls back to clean_tab.
    app.activate_tab(drm_tab)
        .expect("activate DRM tab should succeed");
    assert_drm_notice_present(&app);

    app.close_tab(drm_tab)
        .expect("close DRM tab should succeed");
    assert_eq!(app.tabs().active_tab().map(|tab| tab.id), Some(clean_tab));
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "closing DRM tab to fall back to clean tab must clear stale DRM notices"
    );

    // Re-open a DRM tab, close clean tab, then close the last remaining DRM tab -> about:blank.
    let last_drm_tab = app
        .open_tab("https://stream.example/watch")
        .expect("open final DRM tab");
    assert_drm_notice_present(&app);
    app.close_tab(clean_tab)
        .expect("close non-active clean tab");
    assert_drm_notice_present(&app);

    app.close_tab(last_drm_tab)
        .expect("close last remaining DRM tab");
    assert!(app.tabs().active_tab().is_none());
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "closing the last DRM tab to about:blank must clear stale DRM notices"
    );
}

#[test]
fn reloading_drm_page_does_not_duplicate_notices_and_navigation_error_clears_stale_notice() {
    let fetcher = Arc::new(MockDrmNavFetcher::new());
    fetcher.set_html("https://stream.example/watch", DRM_PAGE_HTML);
    fetcher.set_error(
        "https://offline.example/down",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://offline.example/down".to_owned(),
            reason: "NXDOMAIN".to_owned(),
        },
    );

    let mut app = desktop_app_with_fetcher(&fetcher);

    app.open_tab("https://stream.example/watch")
        .expect("open DRM tab");
    assert_drm_notice_present(&app);
    let notice_count_before = app.ui().compatibility_notices().len();
    let seq_before = app.ui().announcement_sequence();

    // Reloading the DRM page twice must not duplicate notices or spuriously re-announce.
    for _ in 0..2 {
        let reloaded = app
            .reload_active_tab()
            .expect("reload of DRM tab should succeed");
        assert_eq!(reloaded.as_deref(), Some("https://stream.example/watch"));
        assert_eq!(
            app.ui().compatibility_notices().len(),
            notice_count_before,
            "reloading a DRM page must not accumulate duplicate notices"
        );
        assert_eq!(
            app.ui().announcement_sequence(),
            seq_before,
            "reloading an unchanged DRM page must not spuriously bump announcement_sequence"
        );
    }

    // Navigating to a failing URL renders about:error and clears stale DRM notices.
    let err = app
        .navigate_active_tab("https://offline.example/down")
        .expect_err("offline route should fail");
    assert!(matches!(err, CoreError::NavigationFailed(_)));
    assert!(
        app.ui().compatibility_notices().is_empty(),
        "rendering about:error after a DRM page must clear stale DRM notices"
    );
}
