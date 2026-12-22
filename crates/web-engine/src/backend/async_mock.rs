//! Deterministic per-tab asynchronous mock web engine and factory for testing.

use std::sync::{Mutex, PoisonError};

use crate::capture::{CaptureError, PixelCropRect};
use crate::diagnostics::CompatibilityDiagnostic;
use crate::layout::LayoutViewport;
use crate::render::{AutoFallbackRenderer, RenderMode, RenderedFrame, ScreenshotRenderer};
use crate::semantic::SemanticGraph;

use super::async_adapter::{AsyncWebEngineBackend, BoxFuture, WebEngineFactory};
use super::capture_helpers::render_region_png_with_scroll;
use super::offload_pool::lock_unpoisoned;
use super::{
    DomMutation, EngineError, EngineNavigationPolicy, EngineStateSnapshot, MockWebEngine,
    SetOfMarkOverlay, WebEngineBackend,
};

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

    fn capture_engine_state(&self) -> BoxFuture<'_, Option<EngineStateSnapshot>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_engine_state()
        })
    }

    fn restore_engine_state(
        &self,
        snapshot: &EngineStateSnapshot,
    ) -> BoxFuture<'_, Result<bool, EngineError>> {
        let snapshot = snapshot.clone();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.restore_engine_state(&snapshot)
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
