use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::diagnostics::CompatibilityDiagnostic;
use crate::layout::LayoutViewport;
use crate::render::{AutoFallbackRenderer, RenderMode, RenderedFrame, ScreenshotRenderer};
use crate::semantic::SemanticGraph;

use super::{
    DomMutation, EngineError, EngineNavigationPolicy, MockWebEngine, PureRustWebEngine,
    SetOfMarkOverlay, WebEngineBackend,
};

/// Boxed `Send` future alias keeping [`AsyncWebEngineBackend`] object-safe with zero external
/// async runtime dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Acquires a [`Mutex`] guard, recovering cleanly from poisoned locks without panicking.
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runtime-agnostic, object-safe asynchronous web engine backend trait.
///
/// All operations take `&self` and return a [`BoxFuture`] so each tab can own an isolated engine
/// instance and be polled concurrently by any Pure-Rust executor without coupling `web-engine` to
/// a specific async runtime.
///
/// # Examples
///
/// ```rust
/// use std::task::{Context, Poll, Waker};
/// use web_engine::{
///     AsyncMockWebEngineFactory, AsyncWebEngineBackend, WebEngineFactory,
/// };
///
/// let factory = AsyncMockWebEngineFactory::new();
/// let engine = factory.create_engine(1);
/// let mut cx = Context::from_waker(Waker::noop());
///
/// let mut nav = engine.navigate("https://example.org/tab-1");
/// match nav.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(())) => {}
///     other => panic!("expected immediate navigation success, got {other:?}"),
/// }
///
/// let mut url_fut = engine.current_url();
/// match url_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(url) => assert_eq!(url.as_deref(), Some("https://example.org/tab-1")),
///     Poll::Pending => panic!("expected immediate current_url resolution"),
/// }
/// ```
pub trait AsyncWebEngineBackend: Send + Sync {
    /// Navigates this engine instance to `url`.
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>>;

    /// Returns the currently loaded URL, or `None` when no URL is loaded.
    fn current_url(&self) -> BoxFuture<'_, Option<String>>;

    /// Extracts the current DOM/ARIA [`SemanticGraph`].
    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph>;

    /// Evaluates a JavaScript snippet and returns its stringified result.
    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>>;

    /// Generates a viewport-clipped [`SetOfMarkOverlay`] for interactive elements.
    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay>;

    /// Returns structured compatibility diagnostics collected for the current page.
    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>>;

    /// Applies a batch of [`DomMutation`] entries to the engine and returns the number of
    /// mutations processed.
    ///
    /// The default implementation is a no-op returning `Ok(0)` for backends that do not accept
    /// externally injected DOM mutations.
    fn sync_mutations(
        &self,
        _mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        Box::pin(async move { Ok(0) })
    }

    /// Renders the current viewport to a PNG [`RenderedFrame`] using [`AutoFallbackRenderer`] for
    /// the requested [`RenderMode`], optionally overlaying Set-of-Mark visual grounding badges.
    fn render_viewport_png(
        &self,
        mode: RenderMode,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        Box::pin(async move {
            let graph = self.extract_semantic_graph().await;
            let som = if include_som {
                Some(self.capture_set_of_mark().await)
            } else {
                None
            };
            let viewport = som
                .as_ref()
                .map_or_else(LayoutViewport::default, |overlay| {
                    LayoutViewport::from_dimensions(overlay.viewport_width, overlay.viewport_height)
                });
            AutoFallbackRenderer::new(mode).render_png(&graph, som.as_ref(), viewport)
        })
    }
}

/// Factory trait constructing an isolated [`AsyncWebEngineBackend`] instance per tab.
///
/// Accepts a numeric `tab_key: u64` so `web-engine` remains a leaf crate with zero dependency on
/// `browser-core`.
pub trait WebEngineFactory: Send + Sync {
    /// Concrete [`AsyncWebEngineBackend`] created for each tab.
    type Engine: AsyncWebEngineBackend;

    /// Creates a fresh, isolated engine instance for the tab identified by `tab_key`.
    fn create_engine(&self, tab_key: u64) -> Self::Engine;
}

/// Isolated, per-tab asynchronous mock engine backed by a per-instance `std::sync::Mutex<MockWebEngine>`.
///
/// The internal lock is acquired only briefly during synchronous state access, is never held
/// across an `.await` point, and recovers cleanly from poisoned locks without panicking.
#[derive(Debug)]
pub struct AsyncMockWebEngine {
    pub(super) inner: Mutex<MockWebEngine>,
    viewport: LayoutViewport,
}

impl Default for AsyncMockWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncMockWebEngine {
    /// Creates a new [`AsyncMockWebEngine`] positioned at `about:blank` with a 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self::from_engine(MockWebEngine::new())
    }

    /// Wraps an existing [`MockWebEngine`] in an isolated [`AsyncMockWebEngine`].
    #[must_use]
    pub fn from_engine(engine: MockWebEngine) -> Self {
        Self {
            inner: Mutex::new(engine),
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the logical viewport dimensions used by [`AsyncWebEngineBackend::capture_set_of_mark`].
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(self, policy: EngineNavigationPolicy) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_navigation_policy(policy);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Configures whether adblock request filtering is enabled.
    #[must_use]
    pub fn with_adblock(self, enabled: bool) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_adblock(enabled);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Configures substring URL block rules evaluated when adblock is enabled.
    #[must_use]
    pub fn with_adblock_rules(self, rules: Vec<String>) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_adblock_rules(rules);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Executes a short synchronous closure against the underlying [`MockWebEngine`].
    pub fn with_inner<R>(&self, f: impl FnOnce(&mut MockWebEngine) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.inner);
        f(&mut guard)
    }
}

impl AsyncWebEngineBackend for AsyncMockWebEngine {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.navigate(&url)
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            let url = guard.current_url();
            (!url.is_empty()).then(|| url.to_owned())
        })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.extract_semantic_graph()
        })
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let script = script.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.evaluate_script(&script)
        })
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        let viewport = self.viewport;
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_set_of_mark(viewport.width, viewport.height)
        })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.diagnostics()
        })
    }

    fn sync_mutations(
        &self,
        mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        let mutations = mutations.to_vec();
        Box::pin(async move {
            if mutations.is_empty() {
                return Ok(0);
            }
            let mut guard = lock_unpoisoned(&self.inner);
            for mutation in mutations {
                guard.record_mutation(mutation);
            }
            Ok(guard.flush_mutations())
        })
    }
}

/// [`WebEngineFactory`] that produces isolated [`AsyncMockWebEngine`] instances for each tab.
#[derive(Debug, Clone)]
pub struct AsyncMockWebEngineFactory {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    adblock_rules: Vec<String>,
    viewport: LayoutViewport,
}

impl Default for AsyncMockWebEngineFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncMockWebEngineFactory {
    /// Creates an [`AsyncMockWebEngineFactory`] with default policy, adblock enabled, and a
    /// 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self {
            navigation_policy: EngineNavigationPolicy::default(),
            adblock_enabled: true,
            adblock_rules: Vec::new(),
            viewport: LayoutViewport::default(),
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

    /// Configures substring URL block rules applied to every created tab engine.
    #[must_use]
    pub fn with_adblock_rules(mut self, rules: Vec<String>) -> Self {
        self.adblock_rules = rules;
        self
    }

    /// Configures the logical viewport dimensions applied to every created tab engine.
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }
}

impl WebEngineFactory for AsyncMockWebEngineFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        AsyncMockWebEngine::new()
            .with_navigation_policy(self.navigation_policy.clone())
            .with_adblock(self.adblock_enabled)
            .with_adblock_rules(self.adblock_rules.clone())
            .with_viewport(self.viewport.width, self.viewport.height)
    }
}

/// Generic adapter wrapping any synchronous [`WebEngineBackend`] in a per-instance
/// `std::sync::Mutex<E>` so it implements [`AsyncWebEngineBackend`] with zero shared global lock.
///
/// The internal lock is acquired only for brief synchronous operations, is never held across an
/// `.await` boundary, and recovers cleanly from poisoned locks without panicking.
pub struct SyncToAsyncEngine<E: WebEngineBackend> {
    pub(super) inner: Mutex<E>,
    viewport: LayoutViewport,
}

impl<E: WebEngineBackend> fmt::Debug for SyncToAsyncEngine<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncToAsyncEngine")
            .field("backend", &std::any::type_name::<E>())
            .field("viewport", &self.viewport)
            .finish()
    }
}

impl<E: WebEngineBackend + Default> Default for SyncToAsyncEngine<E> {
    fn default() -> Self {
        Self::new(E::default())
    }
}

impl<E: WebEngineBackend> SyncToAsyncEngine<E> {
    /// Wraps a synchronous [`WebEngineBackend`] instance in a [`SyncToAsyncEngine`].
    #[must_use]
    pub fn new(engine: E) -> Self {
        Self {
            inner: Mutex::new(engine),
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the logical viewport dimensions used by [`AsyncWebEngineBackend::capture_set_of_mark`].
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }

    /// Executes a short synchronous closure against the wrapped [`WebEngineBackend`].
    pub fn with_inner<R>(&self, f: impl FnOnce(&mut E) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.inner);
        f(&mut guard)
    }
}

impl<E: WebEngineBackend> AsyncWebEngineBackend for SyncToAsyncEngine<E> {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.navigate(&url)
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            let url = guard.current_url();
            (!url.is_empty()).then(|| url.to_owned())
        })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.extract_semantic_graph()
        })
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let script = script.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.evaluate_script(&script)
        })
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        let viewport = self.viewport;
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_set_of_mark(viewport.width, viewport.height)
        })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.diagnostics()
        })
    }

    fn sync_mutations(
        &self,
        mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        let mutations = mutations.to_vec();
        Box::pin(async move {
            let count = mutations.len();
            if count == 0 {
                return Ok(0);
            }
            let mut guard = lock_unpoisoned(&self.inner);
            let _ = guard.apply_mutations(mutations);
            Ok(count)
        })
    }
}

/// Asynchronous per-tab Pure-Rust web engine wrapping [`PureRustWebEngine`] via
/// [`SyncToAsyncEngine`].
///
/// Each instance owns an independent DOM tree, layout cache, mutation journal, and (when the `js`
/// feature is enabled) its own persistent `BoaJsRuntime` worker thread with zero shared global
/// lock.
pub type AsyncPureRustWebEngine = SyncToAsyncEngine<PureRustWebEngine>;

/// [`WebEngineFactory`] that produces isolated [`AsyncPureRustWebEngine`] instances for each tab.
#[derive(Debug, Clone)]
pub struct AsyncPureRustWebEngineFactory {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    viewport: LayoutViewport,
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

    /// Configures the logical viewport dimensions applied to every created tab engine.
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }
}

impl WebEngineFactory for AsyncPureRustWebEngineFactory {
    type Engine = AsyncPureRustWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let mut engine = PureRustWebEngine::new()
            .with_navigation_policy(self.navigation_policy.clone())
            .with_adblock(self.adblock_enabled);
        engine.set_viewport(self.viewport.width, self.viewport.height);
        SyncToAsyncEngine::new(engine).with_viewport(self.viewport.width, self.viewport.height)
    }
}
