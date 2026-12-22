use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use crate::capture::{CaptureError, PixelCropRect};
use crate::diagnostics::CompatibilityDiagnostic;
use crate::layout::LayoutViewport;
use crate::render::{AutoFallbackRenderer, RenderMode, RenderedFrame, ScreenshotRenderer};
use crate::semantic::SemanticGraph;

use super::capture_helpers::{compute_full_page_height, render_region_png_with_scroll};
use super::offload_pool::{
    BlockingSpawner, OffloadFuture, default_blocking_pool, lock_unpoisoned, try_lock_unpoisoned,
};
use super::{
    DomMutation, EngineError, EngineStateSnapshot, LoadedDocumentSnapshot, PureRustWebEngine,
    SetOfMarkOverlay, WebEngineBackend, build_set_of_mark_overlay,
};

/// Boxed `Send` future alias keeping [`AsyncWebEngineBackend`] object-safe with zero external
/// async runtime dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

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

    /// Captures a bounded, redacted [`EngineStateSnapshot`] for deterministic rollback.
    ///
    /// Defaults to `None` so custom backends remain source-compatible.
    fn capture_engine_state(&self) -> BoxFuture<'_, Option<EngineStateSnapshot>> {
        Box::pin(async { None })
    }

    /// Restores engine DOM and cookie-jar state from a previously captured [`EngineStateSnapshot`].
    ///
    /// Returns `Ok(true)` when restored directly, or `Ok(false)` (the default no-op) so callers
    /// can fall back to [`Self::navigate`].
    fn restore_engine_state(
        &self,
        _snapshot: &EngineStateSnapshot,
    ) -> BoxFuture<'_, Result<bool, EngineError>> {
        Box::pin(async { Ok(false) })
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

    /// Applies `op` to the wrapped [`WebEngineBackend`] immediately when uncontended, or offloads
    /// it onto the configured [`BlockingSpawner`] if another thread is currently holding the
    /// engine lock (for example, during a blocking HTTP fetch or script evaluation).
    pub fn apply_inner_nonblocking(&self, op: impl FnOnce(&mut E) + Send + 'static) {
        if let Some(mut guard) = try_lock_unpoisoned(&self.inner) {
            op(&mut guard);
            return;
        }
        let inner = Arc::clone(&self.inner);
        self.spawner.spawn_blocking(Box::new(move || {
            let mut guard = lock_unpoisoned(&inner);
            op(&mut guard);
        }));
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

    fn capture_engine_state(&self) -> BoxFuture<'_, Option<EngineStateSnapshot>> {
        self.run_or_offload(|guard| guard.capture_engine_state())
    }

    fn restore_engine_state(
        &self,
        snapshot: &EngineStateSnapshot,
    ) -> BoxFuture<'_, Result<bool, EngineError>> {
        let snapshot = snapshot.clone();
        self.run_or_offload(move |guard| guard.restore_engine_state(&snapshot))
    }
}
