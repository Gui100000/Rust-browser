//! Web engine construction, navigation policy translation, and HTTP origin rights fetching.

use std::path::Path;
#[cfg(feature = "js")]
use std::path::PathBuf;
use std::sync::Arc;

use browser_core::{BrowserConfig, CoreError, OriginRightsBundle, RightsOriginFetcher, TrustLevel};
use browser_ui::ResponsiveLayout;
use web_engine::{
    EngineNavigationPolicy, HttpFetcher, MediaQueryContext, PureRustWebEngine, SharedPrivacySignals,
};

use crate::AppHostTarget;

/// Live [`RightsOriginFetcher`] over [`HttpFetcher`] (`200` -> `Some`, `404`/`410` -> `None`,
/// `5xx`/other/transport errors -> `Err` fail-closed).
pub(crate) struct HttpRightsOriginFetcher {
    fetcher: Arc<dyn HttpFetcher>,
}

impl HttpRightsOriginFetcher {
    #[must_use]
    pub(crate) fn new(fetcher: Arc<dyn HttpFetcher>) -> Self {
        Self { fetcher }
    }

    fn fetch_optional(&self, url: &str) -> Result<Option<String>, CoreError> {
        let resp = match self.fetcher.get(url) {
            Ok(resp) => resp,
            Err(web_engine::HttpFetchError::Io { reason, .. })
                if reason == "no canned in-memory response registered for URL" =>
            {
                return Ok(None);
            }
            Err(err) => {
                return Err(CoreError::NavigationFailed(format!(
                    "failed to fetch origin rights document: {err}"
                )));
            }
        };
        match resp.metadata.status_code {
            200 => Ok(Some(resp.decode_body_text())),
            404 | 410 => Ok(None),
            status => Err(CoreError::NavigationFailed(format!(
                "origin rights endpoint returned unexpected HTTP {status}"
            ))),
        }
    }
}

impl RightsOriginFetcher for HttpRightsOriginFetcher {
    fn fetch_origin_rights(&self, origin: &str) -> Result<OriginRightsBundle, CoreError> {
        let base = origin.trim_end_matches('/');
        Ok(OriginRightsBundle {
            robots_txt: self.fetch_optional(&format!("{base}/robots.txt"))?,
            tdmrep_json: self.fetch_optional(&format!("{base}/.well-known/tdmrep.json"))?,
        })
    }
}

/// Translates a [`browser_core::NavigationPolicy`] into the decoupled [`EngineNavigationPolicy`].
#[must_use]
pub(crate) fn to_engine_navigation_policy(
    policy: &browser_core::NavigationPolicy,
) -> EngineNavigationPolicy {
    EngineNavigationPolicy {
        allowed_schemes: policy.allowed_schemes.clone(),
        allow_about_blank: policy.allow_about_blank,
        block_private_networks: policy.block_private_networks,
        block_https_downgrades: policy.block_https_downgrades,
        https_only: false,
        allowed_file_roots: policy.allowed_file_roots.clone(),
    }
}

/// Resolves the default desktop JS worker executable when running as the `browser-app` binary.
#[cfg(feature = "js")]
fn resolve_default_desktop_js_worker_executable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let stem = exe.file_stem()?.to_str()?;
    (stem.eq_ignore_ascii_case("browser-app") && exe.is_file()).then_some(exe)
}

/// Builds a configured [`PureRustWebEngine`] aligned across startup and browsing-data erasure.
#[must_use]
pub(crate) fn build_web_engine(
    host_target: AppHostTarget,
    config: &BrowserConfig,
    layout: &ResponsiveLayout,
    media_preferences: &MediaQueryContext,
    http_fetcher: Option<&Arc<dyn HttpFetcher>>,
    js_worker_executable: Option<&Path>,
    privacy_signals: &SharedPrivacySignals,
) -> PureRustWebEngine {
    let webauthn_host: Arc<dyn web_engine::js::JsWebAuthnHost> =
        Arc::new(crate::BrowserWebAuthnHost::new(
            crate::default_webauthn_provider(),
            TrustLevel::UntrustedWebContent,
        ));
    let mut engine = PureRustWebEngine::new()
        .with_webauthn_host(webauthn_host)
        .with_adblock(config.privacy.adblock_enabled)
        .with_navigation_policy(to_engine_navigation_policy(&config.navigation))
        .with_privacy_signals(privacy_signals.clone());

    #[cfg(feature = "adblock")]
    {
        engine = engine.with_content_blocker(Box::new(
            web_engine::AdblockContentBlocker::shared_baseline(),
        ));
    }

    #[cfg(feature = "js")]
    if host_target == AppHostTarget::Desktop {
        let worker_exe = js_worker_executable
            .map(Path::to_path_buf)
            .or_else(resolve_default_desktop_js_worker_executable);
        let webauthn_handle = engine.webauthn_host_handle();
        engine = engine.with_js_runtime(
            web_engine::SubprocessJsRuntime::new_or_fallback_with_webauthn(
                worker_exe,
                web_engine::JsExecutionLimits::default(),
                Some(webauthn_handle),
            ),
        );
    }
    #[cfg(not(feature = "js"))]
    let _ = (host_target, js_worker_executable);

    engine.set_viewport_metrics(
        layout.viewport.width,
        layout.viewport.height,
        layout.scale_metrics.scale_factor,
        layout.scale_metrics.font_scale,
    );
    engine.set_media_preferences(
        media_preferences.prefers_color_scheme,
        media_preferences.prefers_contrast,
        media_preferences.prefers_reduced_motion,
    );
    if let Some(fetcher) = http_fetcher {
        let boxed: Box<dyn HttpFetcher> = Box::new(Arc::clone(fetcher));
        engine.set_http_fetcher(Some(boxed));
    }
    engine
}
