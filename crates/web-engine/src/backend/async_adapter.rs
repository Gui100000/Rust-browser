use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::task::{Context, Poll, Waker};
use std::thread;

use crate::capture::{CaptureError, PixelCropRect};
use crate::diagnostics::CompatibilityDiagnostic;
use crate::layout::LayoutViewport;
use crate::render::{AutoFallbackRenderer, RenderMode, RenderedFrame, ScreenshotRenderer};
use crate::semantic::SemanticGraph;

use super::capture_helpers::{compute_full_page_height, render_region_png_with_scroll};
use super::{
    DomMutation, EngineError, EngineNavigationPolicy, LoadedDocumentSnapshot, MockWebEngine,
    PureRustWebEngine, SetOfMarkOverlay, WebEngineBackend, build_set_of_mark_overlay,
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

    /// Generates a viewport-clipped [`SetOfMarkOverlay`] for interactive elements at an explicit
    /// `(viewport_width, viewport_height)` size.
    fn capture_set_of_mark_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> BoxFuture<'_, SetOfMarkOverlay> {
        Box::pin(async move {
            let graph = self.extract_semantic_graph().await;
            build_set_of_mark_overlay(&graph, viewport_width, viewport_height)
        })
    }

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

    /// Renders the page at an explicit `(viewport_width, viewport_height)` size to a PNG
    /// [`RenderedFrame`] using [`AutoFallbackRenderer`], optionally overlaying Set-of-Mark badges.
    fn render_viewport_png_for_size(
        &self,
        mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        Box::pin(async move {
            let viewport = LayoutViewport::from_dimensions(viewport_width, viewport_height);
            let graph = self.extract_semantic_graph().await;
            let som = if include_som {
                Some(
                    self.capture_set_of_mark_for_size(viewport.width, viewport.height)
                        .await,
                )
            } else {
                None
            };
            AutoFallbackRenderer::new(mode).render_png(&graph, som.as_ref(), viewport)
        })
    }

    /// Renders the page at `(viewport_width, viewport_height)` and crops the resulting RGBA8
    /// framebuffer to `crop_rect` before encoding a PNG [`RenderedFrame`].
    fn render_region_png_for_size(
        &self,
        _mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        crop_rect: PixelCropRect,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, CaptureError>> {
        Box::pin(async move {
            let viewport = LayoutViewport::from_dimensions(viewport_width, viewport_height);
            let graph = self.extract_semantic_graph().await;
            let som = if include_som {
                Some(
                    self.capture_set_of_mark_for_size(viewport.width, viewport.height)
                        .await,
                )
            } else {
                None
            };
            render_region_png_with_scroll(&graph, som.as_ref(), viewport, crop_rect, 0.0, 0.0, 1.0)
        })
    }

    /// Computes a bounded full-page height in pixels for `viewport_width`, expanding to cover
    /// semantic content bounds while clamping to `min_height.clamp(1, 4096)..=4096`.
    fn full_page_height_for_width(
        &self,
        _viewport_width: u32,
        min_height: u32,
    ) -> BoxFuture<'_, u32> {
        Box::pin(async move {
            let graph = self.extract_semantic_graph().await;
            compute_full_page_height(&graph, min_height, 1.0)
        })
    }

    /// Returns a bounded snapshot of the most recently loaded live document, if available.
    fn last_loaded_document(&self) -> BoxFuture<'_, Option<LoadedDocumentSnapshot>> {
        Box::pin(async { None })
    }

    /// Configures the optional outbound `Agent-Disclosure` header for live network navigations.
    fn set_outbound_disclosure_header(&self, _header: Option<String>) -> BoxFuture<'_, ()> {
        Box::pin(async {})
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
        self.capture_set_of_mark_for_size(viewport.width, viewport.height)
    }

    fn capture_set_of_mark_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> BoxFuture<'_, SetOfMarkOverlay> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_set_of_mark_for_size(viewport_width, viewport_height)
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
        self.render_viewport_png_for_size(mode, viewport.width, viewport.height, include_som)
    }

    fn render_viewport_png_for_size(
        &self,
        mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        let viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            self.viewport.scale_factor,
            self.viewport.font_scale,
        );
        Box::pin(async move {
            let (graph, som) = {
                let guard = lock_unpoisoned(&self.inner);
                let graph = guard.extract_semantic_graph();
                let som = include_som
                    .then(|| guard.capture_set_of_mark_for_size(viewport.width, viewport.height));
                (graph, som)
            };
            AutoFallbackRenderer::new(mode).render_png(&graph, som.as_ref(), viewport)
        })
    }

    fn render_region_png_for_size(
        &self,
        _mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        crop_rect: PixelCropRect,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, CaptureError>> {
        let viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            self.viewport.scale_factor,
            self.viewport.font_scale,
        );
        Box::pin(async move {
            let (graph, som) = {
                let guard = lock_unpoisoned(&self.inner);
                let graph = guard.extract_semantic_graph();
                let som = include_som
                    .then(|| guard.capture_set_of_mark_for_size(viewport.width, viewport.height));
                (graph, som)
            };
            render_region_png_with_scroll(&graph, som.as_ref(), viewport, crop_rect, 0.0, 0.0, 1.0)
        })
    }

    fn full_page_height_for_width(
        &self,
        viewport_width: u32,
        min_height: u32,
    ) -> BoxFuture<'_, u32> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.full_page_height_for_width(viewport_width, min_height)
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
            guard.capture_set_of_mark_for_size(viewport.width, viewport.height)
        })
    }

    fn capture_set_of_mark_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> BoxFuture<'_, SetOfMarkOverlay> {
        self.run_or_offload(move |guard| {
            guard.capture_set_of_mark_for_size(viewport_width, viewport_height)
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
                let som = include_som
                    .then(|| guard.capture_set_of_mark_for_size(viewport.width, viewport.height));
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

    fn render_viewport_png_for_size(
        &self,
        _mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        Box::pin(OffloadFuture::new(spawner, move || {
            let guard = lock_unpoisoned(&inner);
            guard.render_viewport_png_for_size(viewport_width, viewport_height, include_som)
        }))
    }

    fn render_region_png_for_size(
        &self,
        _mode: RenderMode,
        viewport_width: u32,
        viewport_height: u32,
        crop_rect: PixelCropRect,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, CaptureError>> {
        let inner = Arc::clone(&self.inner);
        let spawner = Arc::clone(&self.spawner);
        Box::pin(OffloadFuture::new(spawner, move || {
            let guard = lock_unpoisoned(&inner);
            guard.render_region_png_for_size(
                viewport_width,
                viewport_height,
                crop_rect,
                include_som,
            )
        }))
    }

    fn full_page_height_for_width(
        &self,
        viewport_width: u32,
        min_height: u32,
    ) -> BoxFuture<'_, u32> {
        self.run_or_offload(move |guard| {
            guard.full_page_height_for_width(viewport_width, min_height)
        })
    }

    fn last_loaded_document(&self) -> BoxFuture<'_, Option<LoadedDocumentSnapshot>> {
        self.run_or_offload(|guard| guard.last_loaded_document())
    }

    fn set_outbound_disclosure_header(&self, header: Option<String>) -> BoxFuture<'_, ()> {
        self.run_or_offload(move |guard| guard.set_outbound_disclosure_header(header))
    }
}
