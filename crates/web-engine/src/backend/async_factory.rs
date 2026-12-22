//! Factory for isolated per-tab [`AsyncPureRustWebEngine`] instances.

use std::fmt;
#[cfg(feature = "js")]
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError, RwLock};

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
/// feature is enabled) its own lazily spawned `BoaJsRuntime` worker thread (or desktop
/// `SubprocessJsRuntime` worker when configured) with zero shared global lock.
pub type AsyncPureRustWebEngine = SyncToAsyncEngine<PureRustWebEngine>;

#[derive(Debug, Clone)]
struct FactoryRuntimeSettings {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    viewport: LayoutViewport,
    preferred_color_scheme: PreferredColorScheme,
    preferred_contrast: PreferredContrast,
    preferred_reduced_motion: PreferredReducedMotion,
}

impl Default for FactoryRuntimeSettings {
    fn default() -> Self {
        Self {
            navigation_policy: EngineNavigationPolicy::default(),
            adblock_enabled: true,
            viewport: LayoutViewport::default(),
            preferred_color_scheme: PreferredColorScheme::default(),
            preferred_contrast: PreferredContrast::default(),
            preferred_reduced_motion: PreferredReducedMotion::default(),
        }
    }
}

/// [`WebEngineFactory`] that produces isolated [`AsyncPureRustWebEngine`] instances for each tab.
pub struct AsyncPureRustWebEngineFactory {
    runtime: RwLock<FactoryRuntimeSettings>,
    http_fetcher: Option<Arc<dyn HttpFetcher>>,
    content_blocker: Option<Arc<dyn ContentBlocker>>,
    wasm_limits: WasmExecutionLimits,
    blocking_spawner: Option<Arc<dyn BlockingSpawner>>,
    #[cfg(feature = "js")]
    js_worker_executable: Option<PathBuf>,
}

impl Clone for AsyncPureRustWebEngineFactory {
    fn clone(&self) -> Self {
        let runtime = self
            .runtime
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Self {
            runtime: RwLock::new(runtime),
            http_fetcher: self.http_fetcher.clone(),
            content_blocker: self.content_blocker.clone(),
            wasm_limits: self.wasm_limits,
            blocking_spawner: self.blocking_spawner.clone(),
            #[cfg(feature = "js")]
            js_worker_executable: self.js_worker_executable.clone(),
        }
    }
}

impl fmt::Debug for AsyncPureRustWebEngineFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let runtime = self.runtime.read().unwrap_or_else(PoisonError::into_inner);
        let mut dbg = f.debug_struct("AsyncPureRustWebEngineFactory");
        dbg.field("navigation_policy", &runtime.navigation_policy)
            .field("adblock_enabled", &runtime.adblock_enabled)
            .field("viewport", &runtime.viewport)
            .field("has_http_fetcher", &self.http_fetcher.is_some())
            .field("has_content_blocker", &self.content_blocker.is_some())
            .field("wasm_limits", &self.wasm_limits)
            .field("preferred_color_scheme", &runtime.preferred_color_scheme)
            .field("preferred_contrast", &runtime.preferred_contrast)
            .field(
                "preferred_reduced_motion",
                &runtime.preferred_reduced_motion,
            )
            .field("has_custom_spawner", &self.blocking_spawner.is_some());
        #[cfg(feature = "js")]
        dbg.field(
            "has_js_worker_executable",
            &self.js_worker_executable.is_some(),
        );
        dbg.finish()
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
            runtime: RwLock::new(FactoryRuntimeSettings::default()),
            http_fetcher: None,
            content_blocker: None,
            wasm_limits: WasmExecutionLimits::default(),
            blocking_spawner: None,
            #[cfg(feature = "js")]
            js_worker_executable: None,
        }
    }

    /// Configures the [`EngineNavigationPolicy`] applied to every created tab engine.
    #[must_use]
    pub fn with_navigation_policy(self, policy: EngineNavigationPolicy) -> Self {
        self.set_navigation_policy(policy);
        self
    }

    /// Updates the [`EngineNavigationPolicy`] applied to subsequently created tab engines.
    pub fn set_navigation_policy(&self, policy: EngineNavigationPolicy) {
        self.runtime
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .navigation_policy = policy;
    }

    /// Configures whether adblock request filtering is enabled on created tab engines.
    #[must_use]
    pub fn with_adblock(self, enabled: bool) -> Self {
        self.set_adblock(enabled);
        self
    }

    /// Updates whether adblock request filtering is enabled on subsequently created tab engines.
    pub fn set_adblock(&self, enabled: bool) {
        self.runtime
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .adblock_enabled = enabled;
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
    pub fn with_viewport(self, width: u32, height: u32) -> Self {
        let mut runtime = self.runtime.write().unwrap_or_else(PoisonError::into_inner);
        runtime.viewport = LayoutViewport::new(
            width,
            height,
            runtime.viewport.scale_factor,
            runtime.viewport.font_scale,
        );
        drop(runtime);
        self
    }

    /// Configures full [`LayoutViewport`] metrics (logical dimensions, display `scale_factor`, and
    /// accessibility `font_scale`) applied to every created tab engine.
    #[must_use]
    pub fn with_viewport_metrics(
        self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) -> Self {
        self.set_viewport_metrics(width, height, scale_factor, font_scale);
        self
    }

    /// Updates full [`LayoutViewport`] metrics applied to subsequently created tab engines.
    pub fn set_viewport_metrics(
        &self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) {
        self.runtime
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .viewport = LayoutViewport::new(width, height, scale_factor, font_scale);
    }

    /// Configures a sanitized [`LayoutViewport`] applied to every created tab engine.
    #[must_use]
    pub fn with_layout_viewport(self, viewport: LayoutViewport) -> Self {
        self.runtime
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .viewport = viewport.sanitized();
        self
    }

    /// Configures WCAG 2.2 user media preferences (`prefers-color-scheme`, `prefers-contrast`,
    /// `prefers-reduced-motion`) applied to every created tab engine.
    #[must_use]
    pub fn with_media_preferences(
        self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) -> Self {
        self.set_media_preferences(color_scheme, contrast, reduced_motion);
        self
    }

    /// Updates WCAG 2.2 user media preferences applied to subsequently created tab engines.
    pub fn set_media_preferences(
        &self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) {
        let mut runtime = self.runtime.write().unwrap_or_else(PoisonError::into_inner);
        runtime.preferred_color_scheme = color_scheme;
        runtime.preferred_contrast = contrast;
        runtime.preferred_reduced_motion = reduced_motion;
    }

    /// Configures a custom [`BlockingSpawner`] used by every created tab engine for offloaded
    /// blocking work.
    #[must_use]
    pub fn with_blocking_spawner(mut self, spawner: Arc<dyn BlockingSpawner>) -> Self {
        self.blocking_spawner = Some(spawner);
        self
    }

    /// Configures an optional desktop JavaScript worker executable used to construct a
    /// process-isolated [`crate::SubprocessJsRuntime`] (via
    /// [`crate::SubprocessJsRuntime::new_or_fallback`]) for every created tab engine.
    #[cfg(feature = "js")]
    #[must_use]
    pub fn with_js_worker_executable(mut self, worker_executable: Option<PathBuf>) -> Self {
        self.js_worker_executable = worker_executable;
        self
    }

    /// Returns the configured desktop JavaScript worker executable, if any.
    #[cfg(feature = "js")]
    #[must_use]
    pub fn js_worker_executable(&self) -> Option<&Path> {
        self.js_worker_executable.as_deref()
    }
}

impl WebEngineFactory for AsyncPureRustWebEngineFactory {
    type Engine = AsyncPureRustWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let runtime = self
            .runtime
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut engine = PureRustWebEngine::new()
            .with_navigation_policy(runtime.navigation_policy)
            .with_adblock(runtime.adblock_enabled)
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
        #[cfg(feature = "js")]
        if let Some(ref worker_exe) = self.js_worker_executable {
            engine = engine.with_js_runtime(crate::js::SubprocessJsRuntime::new_or_fallback(
                Some(worker_exe.clone()),
                crate::js::JsExecutionLimits::default(),
            ));
        }
        engine.set_viewport_metrics(
            runtime.viewport.width,
            runtime.viewport.height,
            runtime.viewport.scale_factor,
            runtime.viewport.font_scale,
        );
        engine.set_media_preferences(
            runtime.preferred_color_scheme,
            runtime.preferred_contrast,
            runtime.preferred_reduced_motion,
        );
        match &self.blocking_spawner {
            Some(spawner) => SyncToAsyncEngine::with_blocking_spawner(engine, Arc::clone(spawner)),
            None => SyncToAsyncEngine::new(engine),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WebEngineBackend;

    #[test]
    fn runtime_setters_update_subsequently_created_engines() {
        let factory = AsyncPureRustWebEngineFactory::new();
        factory.set_adblock(false);
        factory.set_viewport_metrics(900, 600, 2.0, 1.5);
        factory.set_media_preferences(
            PreferredColorScheme::Dark,
            PreferredContrast::More,
            PreferredReducedMotion::Reduce,
        );

        let engine = factory.create_engine(1);
        engine.with_inner(|inner| {
            assert!(!inner.adblock_enabled());
            let metrics = inner.viewport_metrics();
            assert_eq!(metrics.width, 900);
            assert_eq!(metrics.height, 600);
            assert!((metrics.scale_factor - 2.0).abs() < f32::EPSILON);
            assert!((metrics.font_scale - 1.5).abs() < f32::EPSILON);
            let media = inner.media_query_context();
            assert_eq!(media.prefers_color_scheme, PreferredColorScheme::Dark);
            assert_eq!(media.prefers_contrast, PreferredContrast::More);
            assert_eq!(media.prefers_reduced_motion, PreferredReducedMotion::Reduce);
        });
    }

    #[cfg(feature = "js")]
    #[test]
    fn with_js_worker_executable_attaches_subprocess_runtime_on_desktop() {
        let temp_dir = std::env::temp_dir().join(format!(
            "rust-browser-async-factory-js-worker-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let fake_worker = temp_dir.join("not-a-real-js-worker.txt");
        std::fs::write(&fake_worker, b"not executable").expect("write fake worker file");

        let factory = AsyncPureRustWebEngineFactory::new()
            .with_js_worker_executable(Some(fake_worker.clone()));
        assert_eq!(factory.js_worker_executable(), Some(fake_worker.as_path()));

        let engine = factory.create_engine(1);
        let eval_result = engine.with_inner(|inner| inner.evaluate_script("1 + 1"));
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        assert!(
            eval_result.is_err(),
            "desktop factory with valid file path must attach SubprocessJsRuntime rather than in-process BoaJsRuntime"
        );

        // When None is provided, SubprocessJsRuntime::new_or_fallback falls back to BoaJsRuntime.
        let fallback_factory = AsyncPureRustWebEngineFactory::new().with_js_worker_executable(None);
        assert_eq!(fallback_factory.js_worker_executable(), None);
        let fallback_engine = fallback_factory.create_engine(2);
        let fallback_result = fallback_engine
            .with_inner(|inner| inner.evaluate_script("1 + 1"))
            .expect("fallback BoaJsRuntime should evaluate arithmetic");
        assert_eq!(fallback_result, "2");

        let _ = std::fs::remove_file(&fake_worker);
        let _ = std::fs::remove_dir(&temp_dir);
    }
}
