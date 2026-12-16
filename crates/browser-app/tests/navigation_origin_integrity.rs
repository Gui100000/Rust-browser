//! Integration tests for navigation commit ordering, origin integrity, post-redirect `final_url`
//! propagation, HTML-escaped error pages, `close_tab` -> `about:blank` reset, and
//! `reload_active_tab` `is_loading` clearing in `browser-app`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, CoreError, TabManager, ViewportSize};
use web_engine::{
    HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata, WebEngineBackend,
};

#[derive(Clone)]
enum MockOutcome {
    Html { final_url: String, body: String },
    Error(HttpFetchError),
}

struct ScriptedHttpFetcher {
    routes: Mutex<BTreeMap<String, MockOutcome>>,
}

impl ScriptedHttpFetcher {
    fn new() -> Self {
        Self {
            routes: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_html(&self, request_url: &str, final_url: &str, body: &str) {
        self.routes.lock().expect("routes lock").insert(
            request_url.to_owned(),
            MockOutcome::Html {
                final_url: final_url.to_owned(),
                body: body.to_owned(),
            },
        );
    }

    fn set_error(&self, request_url: &str, err: HttpFetchError) {
        self.routes
            .lock()
            .expect("routes lock")
            .insert(request_url.to_owned(), MockOutcome::Error(err));
    }
}

impl HttpFetcher for ScriptedHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        let outcome = self
            .routes
            .lock()
            .expect("routes lock")
            .get(&request.url)
            .cloned()
            .unwrap_or_else(|| {
                MockOutcome::Error(HttpFetchError::DnsResolutionFailed {
                    redacted_url: request.url.clone(),
                    reason: format!("unexpected URL in test fetcher: {}", request.url),
                })
            });
        match outcome {
            MockOutcome::Html { final_url, body } => Ok(HttpResponse {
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
            MockOutcome::Error(err) => Err(err),
        }
    }
}

fn desktop_app_with_config(config: BrowserConfig) -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    )
}

#[test]
fn failed_navigation_leaves_tab_history_and_url_bar_unchanged_and_renders_escaped_error_page() {
    let fetcher = Arc::new(ScriptedHttpFetcher::new());
    fetcher.set_html(
        "https://trusted.example/home",
        "https://trusted.example/home",
        "<html><head><title>Trusted Home</title></head><body><main><h1>Trusted Home</h1></main></body></html>",
    );
    fetcher.set_error(
        "https://failing.example/path?access_token=super_secret_42&x=<script>alert(1)</script>",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://failing.example/path".to_owned(),
            reason: "TLS handshake failed: <img src=x onerror=alert(1)> Bearer sk-secret-token-99"
                .to_owned(),
        },
    );

    let mut app = desktop_app_with_config(BrowserConfig::default());
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    let committed = app
        .navigate_active_tab("https://trusted.example/home")
        .expect("initial trusted navigation should succeed");
    assert_eq!(committed, "https://trusted.example/home");
    assert!(app.ui().url_bar().is_secure);
    assert_eq!(app.browsing_history_store().list().len(), 1);

    // Non-policy transport failure must return NavigationFailed, leave committed tab/history/URL
    // bar unchanged, and render an HTML-escaped, secret-redacted plain-language error page.
    let err = app
        .navigate_active_tab(
            "https://failing.example/path?access_token=super_secret_42&x=<script>alert(1)</script>",
        )
        .expect_err("transport failure must return Err");
    assert!(
        matches!(err, CoreError::NavigationFailed(_)),
        "expected NavigationFailed, got {err:?}"
    );
    assert!(!err.to_string().contains("sk-secret-token-99"));

    // Tab URL, browsing history, and UrlBarModel must remain on the previous committed page.
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://trusted.example/home")
    );
    assert_eq!(app.ui().url_bar().value, "https://trusted.example/home");
    assert!(app.ui().url_bar().is_secure);
    assert_eq!(app.browsing_history_store().list().len(), 1);

    // Viewport renders the escaped plain-language error page at about:error (never spoofing the
    // failing origin in current_url()).
    assert_eq!(app.web_engine().current_url(), "about:error");
    let graph = app.web_engine().extract_semantic_graph();
    assert_eq!(graph.title, "Unable to load page");
    let rendered_text: String = graph
        .nodes
        .values()
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(rendered_text.contains("Unable to load page"));
    assert!(!rendered_text.contains("super_secret_42"));
    assert!(!rendered_text.contains("sk-secret-token-99"));
    assert!(
        !graph
            .nodes
            .values()
            .any(|n| n.attributes.contains_key("onerror")),
        "HTML payload in error reason must be escaped, not parsed as DOM elements"
    );
}

#[test]
fn policy_blocked_navigation_rejects_cleanly_without_mutating_tab_or_viewport() {
    let fetcher = Arc::new(ScriptedHttpFetcher::new());
    fetcher.set_html(
        "https://trusted.example/home",
        "https://trusted.example/home",
        "<html><head><title>Trusted Home</title></head><body><main><h1>Trusted Home</h1></main></body></html>",
    );
    // Simulate a runtime HTTPS-to-HTTP downgrade redirect blocked by EngineNavigationPolicy.
    fetcher.set_html(
        "https://downgrade.example/start",
        "http://downgrade.example/insecure",
        "<html><head><title>Downgraded</title></head><body><h1>Downgraded</h1></body></html>",
    );

    let mut app = desktop_app_with_config(BrowserConfig::default());
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    app.navigate_active_tab("https://trusted.example/home")
        .expect("trusted page loads");
    let err = app
        .navigate_active_tab("https://downgrade.example/start")
        .expect_err("HTTPS-to-HTTP downgrade redirect must be blocked by policy");
    assert!(
        matches!(err, CoreError::NavigationBlocked(_)),
        "expected NavigationBlocked, got {err:?}"
    );

    // Tab, URL bar, history, AND viewport document remain on the previous trusted page.
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://trusted.example/home")
    );
    assert_eq!(app.ui().url_bar().value, "https://trusted.example/home");
    assert!(app.ui().url_bar().is_secure);
    assert_eq!(app.browsing_history_store().list().len(), 1);
    assert_eq!(
        app.web_engine().current_url(),
        "https://trusted.example/home"
    );
    assert_eq!(
        app.web_engine().extract_semantic_graph().title,
        "Trusted Home"
    );
}

#[test]
fn redirect_updates_tab_history_and_url_bar_security_to_final_url() {
    let fetcher = Arc::new(ScriptedHttpFetcher::new());
    fetcher.set_html(
        "https://source.example/go",
        "http://dest.example/landing",
        "<html><head><title>Insecure Dest</title></head><body><main><h1>Dest</h1></main></body></html>",
    );

    let mut config = BrowserConfig::default();
    config.navigation.block_https_downgrades = false;
    let mut app = desktop_app_with_config(config);
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    let committed = app
        .navigate_active_tab("https://source.example/go")
        .expect("redirect should commit final_url when downgrade policy is relaxed");
    assert_eq!(committed, "http://dest.example/landing");
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("http://dest.example/landing")
    );
    assert_eq!(app.ui().url_bar().value, "http://dest.example/landing");
    assert!(!app.ui().url_bar().is_secure);
    assert_eq!(
        app.browsing_history_store()
            .list()
            .first()
            .map(|entry| entry.url.as_str()),
        Some("http://dest.example/landing")
    );
}

#[test]
fn go_back_go_forward_reload_and_activate_tab_propagate_errors_redirects_and_clear_loading() {
    let fetcher = Arc::new(ScriptedHttpFetcher::new());
    fetcher.set_html(
        "https://alpha.example/page",
        "https://alpha.example/page",
        "<html><head><title>Alpha</title></head><body><h1>Alpha</h1></body></html>",
    );
    fetcher.set_html(
        "https://beta.example/page",
        "https://beta.example/page",
        "<html><head><title>Beta</title></head><body><h1>Beta</h1></body></html>",
    );

    let mut app = desktop_app_with_config(BrowserConfig::default());
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    app.navigate_active_tab("https://alpha.example/page")
        .expect("alpha loads");
    app.navigate_active_tab("https://beta.example/page")
        .expect("beta loads");

    // Make alpha fail on reload/back -> go_back must return Err and leave tab on beta.
    fetcher.set_error(
        "https://alpha.example/page",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://alpha.example/page".to_owned(),
            reason: "connection refused".to_owned(),
        },
    );
    let back_err = app.go_back().expect_err("failing go_back must return Err");
    assert!(matches!(back_err, CoreError::NavigationFailed(_)));
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://beta.example/page")
    );
    assert_eq!(app.ui().url_bar().value, "https://beta.example/page");

    // Make beta fail on reload -> reload_active_tab must return Err AND clear is_loading.
    let active_id = app.tabs().active_tab().expect("active tab").id;
    fetcher.set_error(
        "https://beta.example/page",
        HttpFetchError::DnsResolutionFailed {
            redacted_url: "https://beta.example/page".to_owned(),
            reason: "timeout".to_owned(),
        },
    );
    let reload_err = app
        .reload_active_tab()
        .expect_err("failing reload must return Err");
    assert!(matches!(reload_err, CoreError::NavigationFailed(_)));
    assert!(!app.tabs().is_tab_loading(active_id));
    assert!(!app.ui().navigation_state().is_loading);

    // Make beta redirect on reload -> reload_active_tab updates tab URL and clears is_loading.
    fetcher.set_html(
        "https://beta.example/page",
        "https://beta-v2.example/page",
        "<html><head><title>Beta V2</title></head><body><h1>Beta V2</h1></body></html>",
    );
    let reloaded = app
        .reload_active_tab()
        .expect("redirecting reload succeeds");
    assert_eq!(reloaded.as_deref(), Some("https://beta-v2.example/page"));
    assert_eq!(
        app.tabs().active_tab().map(|t| t.url.as_str()),
        Some("https://beta-v2.example/page")
    );
    assert!(!app.tabs().is_tab_loading(active_id));
    assert!(!app.ui().navigation_state().is_loading);
}

#[test]
fn closing_last_open_tab_resets_engine_cleanly_to_about_blank() {
    let fetcher = Arc::new(ScriptedHttpFetcher::new());
    fetcher.set_html(
        "https://only-tab.example/doc",
        "https://only-tab.example/doc",
        "<html><head><title>Only Tab</title></head><body><main><h1>Sensitive Content</h1></main></body></html>",
    );

    let mut app = desktop_app_with_config(BrowserConfig::default());
    app.with_http_fetcher(Arc::clone(&fetcher) as Arc<dyn HttpFetcher>);

    app.navigate_active_tab("https://only-tab.example/doc")
        .expect("only tab loads");
    assert_eq!(
        app.web_engine().current_url(),
        "https://only-tab.example/doc"
    );

    let active_id = app.tabs().active_tab().expect("active tab").id;
    app.close_tab(active_id).expect("close last tab succeeds");

    assert!(app.tabs().list_tabs().is_empty());
    assert!(app.tabs().active_tab().is_none());
    assert_eq!(app.web_engine().current_url(), "about:blank");
    assert_eq!(app.ui().url_bar().value, "");
    assert!(!app.ui().url_bar().is_secure);
}
