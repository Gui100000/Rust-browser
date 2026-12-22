//! Shared desktop E2E harness modules for `browser-app` integration tests.

pub mod artifacts;
pub mod http_fixture_server;
pub mod overlap;
pub mod zoom;

use std::sync::Arc;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, NavigationPolicy, ViewportSize};
use web_engine::{EngineNavigationPolicy, PureRustHttpFetcher};

/// Constructs a real [`BrowserApp`] configured to fetch from our local `127.0.0.1` HTTP fixture
/// server using the real [`PureRustHttpFetcher`] (zero mocks).
pub fn loopback_desktop_app(mode: ExecutionMode, viewport: ViewportSize) -> BrowserApp {
    let nav = NavigationPolicy {
        block_private_networks: false,
        ..NavigationPolicy::default()
    };

    let config = BrowserConfig {
        execution_mode: mode,
        navigation: nav,
        ..BrowserConfig::default()
    };

    let engine_policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let fetcher = Arc::new(PureRustHttpFetcher::new().with_navigation_policy(engine_policy));

    let mut app = BrowserApp::new(AppHostTarget::Desktop, config, viewport);
    app.with_http_fetcher(fetcher);
    app
}
