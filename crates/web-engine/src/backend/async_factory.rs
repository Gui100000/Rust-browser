//! Factory for isolated per-tab [`AsyncPureRustWebEngine`] instances.

use std::fmt;
use std::sync::Arc;

use crate::adblock::ContentBlocker;
use crate::dom::{PreferredColorScheme, PreferredContrast, PreferredReducedMotion};
use crate::layout::LayoutViewport;
use crate::net::{FetchCancellation, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse};
use crate::wasm::WasmExecutionLimits;

use super::async_adapter::{SyncToAsyncEngine, WebEngineFactory};
use super::offload_pool::BlockingSpawner;
use super::{EngineNavigationPolicy, PureRustWebEngine};

struct SharedHttpFetcher(Arc<dyn HttpFetcher>);

impl HttpFetcher for SharedHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.0.fetch(request)
    }

    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.0.fetch_cancellable(request, cancellation)
    }
}

/// Asynchronous per-tab Pure-Rust web engine wrapping [`PureRustWebEngine`] via
/// [`SyncToAsyncEngine`].
///
/// Each instance owns an independent DOM tree, layout cache, mutation journal, and (when the `js`
/// feature is enabled) its own lazily spawned `BoaJsRuntime` worker thread with zero shared global
/// lock.
pub type AsyncPureRustWebEngine = SyncToAsyncEngine<PureRustWebEngine>;

/// [`WebEngineFactory`] that produces isolated [`AsyncPureRustWebEngine`] instances for each tab.
#[derive(Clone)]
pub struct AsyncPureRustWebEngineFactory {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    viewport: LayoutViewport,
    http_fetcher: Option<Arc<dyn HttpFetcher>>,
    content_blocker: Option<Arc<dyn ContentBlocker>>,
    wasm_limits: WasmExecutionLimits,
    preferred_color_scheme: PreferredColorScheme,
    preferred_contrast: PreferredContrast,
    preferred_reduced_motion: PreferredReducedMotion,
    blocking_spawner: Option<Arc<dyn BlockingSpawner>>,
}

impl fmt::Debug for AsyncPureRustWebEngineFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsyncPureRustWebEngineFactory")
            .field("navigation_policy", &self.navigation_policy)
            .field("adblock_enabled", &self.adblock_enabled)
            .field("viewport", &self.viewport)
            .field("has_http_fetcher", &self.http_fetcher.is_some())
            .field("has_content_blocker", &self.content_blocker.is_some())
            .field("wasm_limits", &self.wasm_limits)
            .field("preferred_color_scheme", &self.preferred_color_scheme)
            .field("preferred_contrast", &self.preferred_contrast)
            .field("preferred_reduced_motion", &self.preferred_reduced_motion)
            .field("has_custom_spawner", &self.blocking_spawner.is_some())
            .finish()
    }
}

impl Default for AsyncPureRustWebEngineFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncPureRustWebEngineFactory {
    /// Creates an [`AsyncPureRustWebEngineFactory`] with default policy, adblock enabled, and a
    /// 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self {
            navigation_policy: EngineNavigationPolicy::default(),
            adblock_enabled: true,
            viewport: LayoutViewport::default(),
            http_fetcher: None,
            content_blocker: None,
            wasm_limits: WasmExecutionLimits::default(),
            preferred_color_scheme: PreferredColorScheme::default(),
            preferred_contrast: PreferredContrast::default(),
            preferred_reduced_motion: PreferredReducedMotion::default(),
            blocking_spawner: None,
        }
    }

    /// Configures the [`EngineNavigationPolicy`] applied to every created tab engine.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures whether adblock request filtering is enabled on created tab engines.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Attaches a shared [`HttpFetcher`] forwarded to every created tab engine.
    #[must_use]
    pub fn with_http_fetcher(mut self, fetcher: Arc<dyn HttpFetcher>) -> Self {
        self.http_fetcher = Some(fetcher);
        self
    }

    /// Attaches a shared [`ContentBlocker`] forwarded to every created tab engine.
    #[must_use]
    pub fn with_content_blocker(mut self, blocker: Arc<dyn ContentBlocker>) -> Self {
        self.content_blocker = Some(blocker);
        self
    }

    /// Configures deterministic [`WasmExecutionLimits`] applied to every created tab engine.
    #[must_use]
    pub fn with_wasm_limits(mut self, limits: WasmExecutionLimits) -> Self {
        self.wasm_limits = limits;
        self
    }

    /// Configures the logical viewport dimensions applied to every created tab engine while
    /// preserving any configured display `scale_factor` and `font_scale`.
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::new(
            width,
            height,
            self.viewport.scale_factor,
            self.viewport.font_scale,
        );
        self
    }

    /// Configures full [`LayoutViewport`] metrics (logical dimensions, display `scale_factor`, and
    /// accessibility `font_scale`) applied to every created tab engine.
    #[must_use]
    pub fn with_viewport_metrics(
        mut self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) -> Self {
        self.viewport = LayoutViewport::new(width, height, scale_factor, font_scale);
        self
    }

    /// Configures a sanitized [`LayoutViewport`] applied to every created tab engine.
    #[must_use]
    pub fn with_layout_viewport(mut self, viewport: LayoutViewport) -> Self {
        self.viewport = viewport.sanitized();
        self
    }

    /// Configures WCAG 2.2 user media preferences (`prefers-color-scheme`, `prefers-contrast`,
    /// `prefers-reduced-motion`) applied to every created tab engine.
    #[must_use]
    pub fn with_media_preferences(
        mut self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) -> Self {
        self.preferred_color_scheme = color_scheme;
        self.preferred_contrast = contrast;
        self.preferred_reduced_motion = reduced_motion;
        self
    }

    /// Configures a custom [`BlockingSpawner`] used by every created tab engine for offloaded
    /// blocking work.
    #[must_use]
    pub fn with_blocking_spawner(mut self, spawner: Arc<dyn BlockingSpawner>) -> Self {
        self.blocking_spawner = Some(spawner);
        self
    }
}

impl WebEngineFactory for AsyncPureRustWebEngineFactory {
    type Engine = AsyncPureRustWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let mut engine = PureRustWebEngine::new()
            .with_navigation_policy(self.navigation_policy.clone())
            .with_adblock(self.adblock_enabled)
            .with_wasm_limits(self.wasm_limits);
        if let Some(ref fetcher) = self.http_fetcher {
            engine = engine.with_http_fetcher(Box::new(SharedHttpFetcher(Arc::clone(fetcher))));
        }
        if let Some(ref blocker) = self.content_blocker {
            engine = engine.with_content_blocker(Box::new(Arc::clone(blocker)));
        } else {
            #[cfg(feature = "adblock")]
            {
                engine = engine.with_content_blocker(Box::new(
                    crate::adblock::AdblockContentBlocker::shared_baseline(),
                ));
            }
        }
        engine.set_viewport_metrics(
            self.viewport.width,
            self.viewport.height,
            self.viewport.scale_factor,
            self.viewport.font_scale,
        );
        engine.set_media_preferences(
            self.preferred_color_scheme,
            self.preferred_contrast,
            self.preferred_reduced_motion,
        );
        match &self.blocking_spawner {
            Some(spawner) => SyncToAsyncEngine::with_blocking_spawner(engine, Arc::clone(spawner)),
            None => SyncToAsyncEngine::new(engine),
        }
    }
}
