use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::task::{Context, Poll, Waker};
use std::thread;

use crate::adblock::ContentBlocker;
use crate::diagnostics::CompatibilityDiagnostic;
use crate::dom::{PreferredColorScheme, PreferredContrast, PreferredReducedMotion};
use crate::layout::LayoutViewport;
use crate::net::{FetchCancellation, HttpFetchError, HttpFetcher, HttpRequest, HttpResponse};
use crate::render::{AutoFallbackRenderer, RenderMode, RenderedFrame, ScreenshotRenderer};
use crate::semantic::SemanticGraph;
use crate::wasm::WasmExecutionLimits;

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

/// Attempts a non-blocking [`Mutex`] lock, recovering from poison and returning `None` on contention.
fn try_lock_unpoisoned<T>(mutex: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    match mutex.try_lock() {
        Ok(guard) => Some(guard),
        Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
        Err(TryLockError::WouldBlock) => None,
    }
}

/// Pluggable executor hook for offloading blocking engine operations (network HTTP fetches,
/// local file reads, or JavaScript worker waits) off an async executor thread.
pub trait BlockingSpawner: Send + Sync {
    /// Schedules `job` to execute on a blocking worker thread.
    fn spawn_blocking(&self, job: Box<dyn FnOnce() + Send + 'static>);
}

type BlockingJob = Box<dyn FnOnce() + Send + 'static>;

struct PoolState {
    queue: VecDeque<BlockingJob>,
    idle_workers: usize,
    active_workers: usize,
    closed: bool,
}

struct PoolInner {
    state: Mutex<PoolState>,
    condvar: Condvar,
    max_workers: usize,
}

impl PoolInner {
    fn worker_loop(inner: Arc<Self>) {
        loop {
            let job = {
                let mut guard = lock_unpoisoned(&inner.state);
                loop {
                    if let Some(job) = guard.queue.pop_front() {
                        break Some(job);
                    }
                    if guard.closed {
                        guard.active_workers = guard.active_workers.saturating_sub(1);
                        break None;
                    }
                    guard.idle_workers = guard.idle_workers.saturating_add(1);
                    guard = inner
                        .condvar
                        .wait(guard)
                        .unwrap_or_else(PoisonError::into_inner);
                    guard.idle_workers = guard.idle_workers.saturating_sub(1);
                }
            };

            let Some(job) = job else {
                break;
            };
            let _ = catch_unwind(AssertUnwindSafe(job));
        }
    }
}

/// Bounded, `std`-only worker thread pool that offloads blocking operations off async executor
/// threads and notifies waiting futures via [`Waker`].
///
/// Worker threads are spawned lazily up to `max_workers` and shut down cleanly when the pool is
/// dropped.
pub struct BlockingOffloadPool {
    inner: Arc<PoolInner>,
}

impl fmt::Debug for BlockingOffloadPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = lock_unpoisoned(&self.inner.state);
        f.debug_struct("BlockingOffloadPool")
            .field("max_workers", &self.inner.max_workers)
            .field("active_workers", &state.active_workers)
            .field("queued_jobs", &state.queue.len())
            .finish()
    }
}

impl BlockingOffloadPool {
    /// Creates a new [`BlockingOffloadPool`] bounded to at most `max_workers` (clamped to `>= 1`)
    /// lazily spawned OS worker threads.
    #[must_use]
    pub fn new(max_workers: usize) -> Self {
        Self {
            inner: Arc::new(PoolInner {
                state: Mutex::new(PoolState {
                    queue: VecDeque::new(),
                    idle_workers: 0,
                    active_workers: 0,
                    closed: false,
                }),
                condvar: Condvar::new(),
                max_workers: max_workers.max(1),
            }),
        }
    }

    /// Creates a [`BlockingOffloadPool`] sized for the host's available parallelism (clamped to
    /// `2..=16`, defaulting to `4` if unavailable).
    #[must_use]
    pub fn with_default_concurrency() -> Self {
        let workers = thread::available_parallelism()
            .map(|n| n.get().clamp(2, 16))
            .unwrap_or(4);
        Self::new(workers)
    }

    /// Returns the configured upper bound on concurrent worker threads.
    #[must_use]
    pub fn max_workers(&self) -> usize {
        self.inner.max_workers
    }
}

impl Default for BlockingOffloadPool {
    fn default() -> Self {
        Self::with_default_concurrency()
    }
}

impl Drop for BlockingOffloadPool {
    fn drop(&mut self) {
        let mut guard = lock_unpoisoned(&self.inner.state);
        guard.closed = true;
        self.inner.condvar.notify_all();
    }
}

impl BlockingSpawner for BlockingOffloadPool {
    fn spawn_blocking(&self, job: BlockingJob) {
        let mut should_spawn = false;
        {
            let mut guard = lock_unpoisoned(&self.inner.state);
            guard.queue.push_back(job);
            if guard.idle_workers > 0 {
                self.inner.condvar.notify_one();
                return;
            }
            if guard.active_workers < self.inner.max_workers {
                guard.active_workers = guard.active_workers.saturating_add(1);
                should_spawn = true;
            }
        }

        if should_spawn {
            let inner = Arc::clone(&self.inner);
            let spawned = thread::Builder::new()
                .name("web-engine-offload".to_owned())
                .spawn(move || PoolInner::worker_loop(inner));
            if spawned.is_err() {
                let fallback_job = {
                    let mut guard = lock_unpoisoned(&self.inner.state);
                    guard.active_workers = guard.active_workers.saturating_sub(1);
                    if guard.active_workers == 0 {
                        guard.queue.pop_front()
                    } else {
                        None
                    }
                };
                if let Some(inline_job) = fallback_job {
                    let _ = catch_unwind(AssertUnwindSafe(inline_job));
                }
            }
        }
    }
}

/// Returns the shared process-wide bounded [`BlockingOffloadPool`] used by default by
/// [`SyncToAsyncEngine`].
#[must_use]
pub fn default_blocking_pool() -> Arc<BlockingOffloadPool> {
    static DEFAULT_POOL: OnceLock<Arc<BlockingOffloadPool>> = OnceLock::new();
    Arc::clone(
        DEFAULT_POOL.get_or_init(|| Arc::new(BlockingOffloadPool::with_default_concurrency())),
    )
}

struct OffloadState<T> {
    result: Option<T>,
    waker: Option<Waker>,
}

type OffloadWork<T> = Box<dyn FnOnce() -> T + Send + 'static>;
type PendingOffload<T> = (Arc<dyn BlockingSpawner>, OffloadWork<T>);

struct OffloadFuture<T: Send + 'static> {
    state: Arc<Mutex<OffloadState<T>>>,
    pending_job: Option<PendingOffload<T>>,
}

impl<T: Send + 'static> OffloadFuture<T> {
    fn new(spawner: Arc<dyn BlockingSpawner>, job: impl FnOnce() -> T + Send + 'static) -> Self {
        Self {
            state: Arc::new(Mutex::new(OffloadState {
                result: None,
                waker: None,
            })),
            pending_job: Some((spawner, Box::new(job))),
        }
    }
}

impl<T: Send + 'static> Future for OffloadFuture<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        {
            let mut guard = lock_unpoisoned(&self.state);
            if let Some(output) = guard.result.take() {
                return Poll::Ready(output);
            }
            guard.waker = Some(cx.waker().clone());
        }

        if let Some((spawner, job)) = self.pending_job.take() {
            let state = Arc::clone(&self.state);
            spawner.spawn_blocking(Box::new(move || {
                let output = job();
                let waker = {
                    let mut guard = lock_unpoisoned(&state);
                    guard.result = Some(output);
                    guard.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            }));
        }

        Poll::Pending
    }
}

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

    fn render_viewport_png(
        &self,
        mode: RenderMode,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        let viewport = self.viewport;
        Box::pin(async move {
            let (graph, som) = {
                let guard = lock_unpoisoned(&self.inner);
                let graph = guard.extract_semantic_graph();
                let som =
                    include_som.then(|| guard.capture_set_of_mark(viewport.width, viewport.height));
                (graph, som)
            };
            AutoFallbackRenderer::new(mode).render_png(&graph, som.as_ref(), viewport)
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
/// `Arc<Mutex<E>>` so it implements [`AsyncWebEngineBackend`] with zero shared global lock.
///
/// Blocking navigation (HTTP fetches and local filesystem reads), JavaScript evaluations, viewport
/// PNG rendering, and contended engine reads/mutations are offloaded onto a bounded
/// [`BlockingSpawner`] (defaulting to [`default_blocking_pool`]) so async executor threads never
/// block holding or waiting on `std::sync::Mutex`.
pub struct SyncToAsyncEngine<E: WebEngineBackend + 'static> {
    pub(super) inner: Arc<Mutex<E>>,
    spawner: Arc<dyn BlockingSpawner>,
}

impl<E: WebEngineBackend + 'static> fmt::Debug for SyncToAsyncEngine<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncToAsyncEngine")
            .field("backend", &std::any::type_name::<E>())
            .finish()
    }
}

impl<E: WebEngineBackend + Default + 'static> Default for SyncToAsyncEngine<E> {
    fn default() -> Self {
        Self::new(E::default())
    }
}

impl<E: WebEngineBackend + 'static> SyncToAsyncEngine<E> {
    /// Wraps a synchronous [`WebEngineBackend`] instance in a [`SyncToAsyncEngine`] backed by the
    /// shared [`default_blocking_pool`].
    #[must_use]
    pub fn new(engine: E) -> Self {
        Self::with_blocking_spawner(engine, default_blocking_pool())
    }

    /// Wraps a synchronous [`WebEngineBackend`] instance in a [`SyncToAsyncEngine`] using a custom
    /// [`BlockingSpawner`] for offloaded blocking work.
    #[must_use]
    pub fn with_blocking_spawner(engine: E, spawner: Arc<dyn BlockingSpawner>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(engine)),
            spawner,
        }
    }

    /// Executes a short synchronous closure against the wrapped [`WebEngineBackend`].
    pub fn with_inner<R>(&self, f: impl FnOnce(&mut E) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.inner);
        f(&mut guard)
    }

    fn run_or_offload<R: Send + 'static>(
        &self,
        op: impl FnOnce(&mut E) -> R + Send + 'static,
    ) -> BoxFuture<'_, R> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        Box::pin(async move {
            if let Some(mut guard) = try_lock_unpoisoned(&inner) {
                return op(&mut guard);
            }
            OffloadFuture::new(spawner, move || op(&mut lock_unpoisoned(&inner))).await
        })
    }
}

impl SyncToAsyncEngine<PureRustWebEngine> {
    /// Updates the inner [`PureRustWebEngine`]'s logical viewport dimensions while preserving its
    /// active display scale factor and accessibility font scale.
    #[must_use]
    pub fn with_viewport(self, width: u32, height: u32) -> Self {
        self.with_inner(|engine| engine.set_viewport(width, height));
        self
    }

    /// Updates the inner [`PureRustWebEngine`]'s full [`LayoutViewport`] metrics (dimensions,
    /// `scale_factor`, and `font_scale`).
    #[must_use]
    pub fn with_viewport_metrics(
        self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) -> Self {
        self.with_inner(|engine| {
            engine.set_viewport_metrics(width, height, scale_factor, font_scale);
        });
        self
    }
}

impl<E: WebEngineBackend + 'static> AsyncWebEngineBackend for SyncToAsyncEngine<E> {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        let url = url.to_owned();
        Box::pin(async move {
            if let Some(mut guard) = try_lock_unpoisoned(&inner)
                && !guard.may_block_on_navigate(&url)
            {
                return guard.navigate(&url);
            }
            OffloadFuture::new(spawner, move || lock_unpoisoned(&inner).navigate(&url)).await
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        self.run_or_offload(|guard| {
            let url = guard.current_url();
            (!url.is_empty()).then(|| url.to_owned())
        })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        self.run_or_offload(|guard| guard.extract_semantic_graph())
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        let script = script.to_owned();
        Box::pin(OffloadFuture::new(spawner, move || {
            lock_unpoisoned(&inner).evaluate_script(&script)
        }))
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        self.run_or_offload(|guard| {
            let viewport = guard.viewport_metrics();
            guard.capture_set_of_mark(viewport.width, viewport.height)
        })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        self.run_or_offload(|guard| guard.diagnostics())
    }

    fn sync_mutations(
        &self,
        mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        if mutations.is_empty() {
            return Box::pin(async { Ok(0) });
        }
        let mutations = mutations.to_vec();
        self.run_or_offload(move |guard| {
            let count = mutations.len();
            let _ = guard.apply_mutations(mutations);
            Ok(count)
        })
    }

    fn render_viewport_png(
        &self,
        mode: RenderMode,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        Box::pin(OffloadFuture::new(spawner, move || {
            let (graph, viewport, som, scroll_x, scroll_y, viewport_zoom) = {
                let guard = lock_unpoisoned(&inner);
                let viewport = guard.viewport_metrics();
                let graph = guard.extract_semantic_graph();
                let som =
                    include_som.then(|| guard.capture_set_of_mark(viewport.width, viewport.height));
                let (scroll_x, scroll_y, viewport_zoom) = guard.viewport_scroll_and_zoom();
                (graph, viewport, som, scroll_x, scroll_y, viewport_zoom)
            };
            AutoFallbackRenderer::new(mode).render_png_with_scroll(
                &graph,
                som.as_ref(),
                viewport,
                scroll_x,
                scroll_y,
                viewport_zoom,
            )
        }))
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
