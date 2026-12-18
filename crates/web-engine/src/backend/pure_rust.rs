use crate::adblock::{BlockDecision, ContentBlocker, NoopContentBlocker};
use crate::capture::{
    CaptureError, GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest,
    ResolvedCaptureGeometry, render_granular_screenshot,
};
use crate::diagnostics::{CompatibilityAnalyzer, CompatibilityDiagnostic, CompatibilitySeverity};
use crate::dom::{
    DEFAULT_ROOT_FONT_SIZE_PX, DomDocument, MediaOrientation, MediaQueryContext,
    PreferredColorScheme, PreferredContrast, PreferredReducedMotion, apply_dom_mutations,
};
use crate::js::{JsPageContext, JsRuntime};
use crate::layout::{LayoutViewport, compute_layout_with_scale};
use crate::net::{
    FetchCancellation, FetchedPageMetadata, HttpFetchError, HttpFetcher, origin_robots_txt_url,
    redact_url_for_error,
};
use crate::recorder::{
    CaptureOutcome, RecordingError, VideoRecordingConfig, ViewportRecorder, ViewportRecording,
};
use crate::render::{CpuSoftwareRenderer, MAX_RENDER_DIMENSION, RenderedFrame};
use crate::semantic::{
    NodeIdRegistry, SemanticDiff, SemanticGraph, extract_semantic_graph_from_dom,
    extract_semantic_graph_with_dom_map, extract_semantic_graph_with_dom_map_unhashed,
};
use crate::translation::{
    AgentTranslationOverride, TranslatedPageResult, TranslationAudience,
    TranslationOverrideProvenance, TranslationTargetLanguage, WebPageTranslationEngine,
};
#[cfg(not(feature = "wasmi"))]
use crate::wasm::ValidatingWasmRuntime;
#[cfg(feature = "wasmi")]
use crate::wasm::WasmiRuntime;
use crate::wasm::{WasmExecutionLimits, WasmRuntime, WasmRuntimeKind};

use super::policy::{ValidatedTarget, escape_html};
use super::robots_cache::{RobotsTxtCache, shared_robots_txt_cache};
use super::{
    DomMutation, EngineError, EngineNavigationPolicy, InMemoryMutationJournal, MutationJournal,
    SetOfMarkOverlay, WasmExecutionResult, WebEngineBackend, build_set_of_mark_overlay,
    build_set_of_mark_overlay_with_scroll, push_diagnostic_dedup,
};

/// Cached granular video capture key enabling zero-layout static-frame deduplication.
#[derive(Debug, Clone, Copy, PartialEq)]
struct GranularCaptureCacheKey {
    dom_revision: u64,
    geometry: ResolvedCaptureGeometry,
    include_set_of_mark: bool,
    semantic_root_hash: u64,
}

fn validate_network_target(
    policy: &EngineNavigationPolicy,
    url: &str,
) -> Result<String, EngineError> {
    match policy.validate_url(url)? {
        ValidatedTarget::Network(net_url) => Ok(net_url),
        ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. } => {
            Err(EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "fetch_and_load_url only accepts http:// and https:// URLs".to_owned(),
            })
        }
    }
}

fn validate_post_redirect_target(
    policy: &EngineNavigationPolicy,
    requested_url: &str,
    final_url: &str,
) -> Result<String, EngineError> {
    let validated_final_url = match policy.validate_url(final_url)? {
        ValidatedTarget::Network(net_url) => net_url,
        ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. } => {
            return Err(EngineError::NavigationFailed {
                url: redact_url_for_error(final_url),
                reason: "redirect final_url must remain an allowed http:// or https:// URL"
                    .to_owned(),
            });
        }
    };
    if policy.block_https_downgrades
        && requested_url.len() >= 8
        && requested_url[..8].eq_ignore_ascii_case("https://")
        && validated_final_url.len() >= 7
        && validated_final_url[..7].eq_ignore_ascii_case("http://")
    {
        return Err(EngineError::NavigationFailed {
            url: redact_url_for_error(&validated_final_url),
            reason: "HTTPS-to-HTTP downgrade redirect is blocked by navigation policy".to_owned(),
        });
    }
    Ok(validated_final_url)
}

fn cancelled_navigation_error(url: &str) -> EngineError {
    let redacted_url = redact_url_for_error(url);
    EngineError::NavigationFailed {
        url: redacted_url.clone(),
        reason: HttpFetchError::Cancelled { redacted_url }.to_string(),
    }
}

/// Concrete 100% Pure-Rust [`WebEngineBackend`] combining `html5ever` DOM/CSS parsing,
/// `taffy` layout bounding boxes, `boa_engine` JavaScript execution, optional `adblock`
/// filtering, recursive Merkle `SemanticDiff` tracking, and explicit compatibility diagnostics.
pub struct PureRustWebEngine {
    url: String,
    pub(super) viewport_width: u32,
    pub(super) viewport_height: u32,
    scale_factor: f32,
    font_scale: f32,
    pub(super) viewport_zoom: f32,
    pub(super) scroll_x: f32,
    pub(super) scroll_y: f32,
    media_query_context: MediaQueryContext,
    dom: DomDocument,
    dom_revision: u64,
    pub(super) graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    node_id_registry: NodeIdRegistry,
    mutation_journal: InMemoryMutationJournal,
    diagnostics: Vec<CompatibilityDiagnostic>,
    js_runtime: Box<dyn JsRuntime>,
    wasm_runtime: Box<dyn WasmRuntime>,
    wasm_limits: WasmExecutionLimits,
    content_blocker: Box<dyn ContentBlocker>,
    adblock_enabled: bool,
    navigation_policy: EngineNavigationPolicy,
    http_fetcher: Option<Box<dyn HttpFetcher>>,
    robots_txt_cache: RobotsTxtCache,
    last_page_metadata: Option<FetchedPageMetadata>,
    viewport_recorder: ViewportRecorder,
    active_granular_video: Option<GranularVideoRequest>,
    last_granular_capture: Option<GranularCaptureCacheKey>,
}

impl Default for PureRustWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PureRustWebEngine {
    /// Creates a new [`PureRustWebEngine`] positioned at `about:blank` with a 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(feature = "js")]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::BoaJsRuntime::new());
        #[cfg(not(feature = "js"))]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::DisabledJsRuntime);

        let viewport = LayoutViewport::default();
        let media_query_context = Self::media_context_for_viewport(
            viewport,
            PreferredColorScheme::default(),
            PreferredContrast::default(),
            PreferredReducedMotion::default(),
        );
        let dom = DomDocument::parse_html_with_media(
            "<html><head><title>Blank</title></head><body></body></html>",
            &media_query_context,
        );
        let bounds = compute_layout_with_scale(&dom, viewport);
        let (graph, dom_map) = extract_semantic_graph_with_dom_map("about:blank", &dom, &bounds);
        let node_id_registry = NodeIdRegistry::from_graph_with_dom_map(&graph, &dom_map);

        #[cfg(feature = "wasmi")]
        let wasm_runtime: Box<dyn WasmRuntime> = Box::new(WasmiRuntime::new());
        #[cfg(not(feature = "wasmi"))]
        let wasm_runtime: Box<dyn WasmRuntime> = Box::new(ValidatingWasmRuntime::new());

        Self {
            url: "about:blank".to_owned(),
            viewport_width: viewport.width,
            viewport_height: viewport.height,
            scale_factor: viewport.scale_factor,
            font_scale: viewport.font_scale,
            viewport_zoom: 1.0,
            scroll_x: 0.0,
            scroll_y: 0.0,
            media_query_context,
            dom,
            dom_revision: 0,
            graph,
            last_snapshot: None,
            node_id_registry,
            mutation_journal: InMemoryMutationJournal::new(),
            diagnostics: Vec::new(),
            js_runtime,
            wasm_runtime,
            wasm_limits: WasmExecutionLimits::default(),
            content_blocker: Box::new(NoopContentBlocker),
            adblock_enabled: true,
            navigation_policy: EngineNavigationPolicy::default(),
            http_fetcher: None,
            robots_txt_cache: RobotsTxtCache::new(),
            last_page_metadata: None,
            viewport_recorder: ViewportRecorder::new(),
            active_granular_video: None,
            last_granular_capture: None,
        }
    }

    /// Configures whether adblock content-blocking is enabled at runtime.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns a reference to the active engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &EngineNavigationPolicy {
        &self.navigation_policy
    }

    /// Configures a pluggable [`HttpFetcher`] (for example [`crate::PureRustHttpFetcher`] or
    /// [`crate::InMemoryHttpFetcher`]) used by [`Self::fetch_and_load_url`] and network
    /// [`WebEngineBackend::navigate`] calls.
    #[must_use]
    pub fn with_http_fetcher(mut self, fetcher: Box<dyn HttpFetcher>) -> Self {
        self.http_fetcher = Some(fetcher);
        self
    }

    /// Replaces or clears the configured [`HttpFetcher`].
    pub fn set_http_fetcher(&mut self, fetcher: Option<Box<dyn HttpFetcher>>) {
        self.http_fetcher = fetcher;
    }

    /// Returns `true` when an [`HttpFetcher`] is attached to this engine.
    #[must_use]
    pub fn has_http_fetcher(&self) -> bool {
        self.http_fetcher.is_some()
    }

    /// Returns the [`FetchedPageMetadata`] (`final_url`, `status_code`, `Content-Type`,
    /// `Content-Language`, `X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`, and optional
    /// `robots.txt`) captured by the most recent [`Self::fetch_and_load_url`] call.
    #[must_use]
    pub fn last_page_metadata(&self) -> Option<&FetchedPageMetadata> {
        self.last_page_metadata.as_ref()
    }

    /// Validates that `url` is an allowed remote `http://` or `https://` target and is not
    /// blocked by the active content blocker.
    pub fn check_remote_document_url(&self, url: &str) -> Result<String, EngineError> {
        let validated_url = validate_network_target(&self.navigation_policy, url)?;
        if self.adblock_enabled {
            let decision =
                self.content_blocker
                    .check_request(&validated_url, &self.url, "document");
            if decision.blocked {
                return Err(EngineError::NavigationFailed {
                    url: redact_url_for_error(&validated_url),
                    reason: format!(
                        "blocked by content blocker ({})",
                        decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                    ),
                });
            }
        }
        Ok(validated_url)
    }

    /// Executes the remote HTTP/HTTPS document fetch and best-effort origin `robots.txt` fetch
    /// off the main thread using `fetcher` and `cancellation`, without mutating any engine DOM
    /// state.
    ///
    /// Checks `cancellation` before fetching the document, before fetching `robots.txt`, and after
    /// `robots.txt` completes. Origin `robots.txt` lookups are cached with a bounded per-origin
    /// TTL (positive and shorter negative TTLs); cancelled lookups are never cached.
    pub fn fetch_remote_document_cancellable(
        fetcher: &dyn HttpFetcher,
        navigation_policy: &EngineNavigationPolicy,
        url: &str,
        cancellation: &FetchCancellation,
    ) -> Result<(String, FetchedPageMetadata), EngineError> {
        Self::fetch_remote_document_cancellable_inner(
            fetcher,
            navigation_policy,
            url,
            cancellation,
            None,
        )
    }

    fn fetch_remote_document_cancellable_inner(
        fetcher: &dyn HttpFetcher,
        navigation_policy: &EngineNavigationPolicy,
        url: &str,
        cancellation: &FetchCancellation,
        mut local_cache: Option<&mut RobotsTxtCache>,
    ) -> Result<(String, FetchedPageMetadata), EngineError> {
        let validated_url = validate_network_target(navigation_policy, url)?;
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(&validated_url));
        }

        let response = fetcher
            .get_cancellable(&validated_url, cancellation)
            .map_err(|err| EngineError::NavigationFailed {
                url: redact_url_for_error(&validated_url),
                reason: err.to_string(),
            })?;

        let validated_final_url = validate_post_redirect_target(
            navigation_policy,
            &validated_url,
            &response.metadata.final_url,
        )?;
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(&validated_final_url));
        }

        // Best-effort cached fetch of origin `robots.txt` for publisher rights & crawler opt-out.
        let mut robots_txt = None;
        if let Some(robots_url) = origin_robots_txt_url(&response.metadata.final_url) {
            let cached_entry = match local_cache.as_deref_mut() {
                Some(cache) => cache.get(&robots_url),
                None => {
                    let mut guard = match shared_robots_txt_cache().lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard.get(&robots_url)
                }
            };
            if let Some(cached) = cached_entry {
                robots_txt = cached;
            } else {
                match fetcher.get_cancellable(&robots_url, cancellation) {
                    Ok(robots_resp) => {
                        if cancellation.is_cancelled() {
                            return Err(cancelled_navigation_error(&validated_final_url));
                        }
                        let cached_value = if robots_resp.metadata.status_code == 200 {
                            let body = robots_resp.decode_body_text();
                            robots_txt = Some(body.clone());
                            Some(body)
                        } else {
                            None
                        };
                        match local_cache {
                            Some(cache) => cache.insert(robots_url, cached_value),
                            None => {
                                let mut guard = match shared_robots_txt_cache().lock() {
                                    Ok(g) => g,
                                    Err(poisoned) => poisoned.into_inner(),
                                };
                                guard.insert(robots_url, cached_value);
                            }
                        }
                    }
                    Err(HttpFetchError::Cancelled { .. }) => {
                        return Err(cancelled_navigation_error(&validated_final_url));
                    }
                    Err(_) => {
                        if cancellation.is_cancelled() {
                            return Err(cancelled_navigation_error(&validated_final_url));
                        }
                    }
                }
            }
        }
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(&validated_final_url));
        }

        let html = response.decode_body_text();
        let page_metadata = FetchedPageMetadata {
            response: response.metadata,
            robots_txt,
        };
        Ok((html, page_metadata))
    }

    /// Commits a previously fetched HTML document and [`FetchedPageMetadata`] onto this engine on
    /// the main thread after validating post-redirect navigation policy and content-blocker rules.
    pub fn commit_fetched_page(
        &mut self,
        requested_url: &str,
        html: &str,
        page_metadata: FetchedPageMetadata,
    ) -> Result<FetchedPageMetadata, EngineError> {
        let validated_final_url = validate_post_redirect_target(
            &self.navigation_policy,
            requested_url,
            &page_metadata.response.final_url,
        )?;
        if self.adblock_enabled && validated_final_url != requested_url {
            let decision =
                self.content_blocker
                    .check_request(&validated_final_url, &self.url, "document");
            if decision.blocked {
                return Err(EngineError::NavigationFailed {
                    url: redact_url_for_error(&validated_final_url),
                    reason: format!(
                        "redirect target blocked by content blocker ({})",
                        decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                    ),
                });
            }
        }
        self.load_html(&page_metadata.response.final_url, html);
        self.last_page_metadata = Some(page_metadata.clone());
        Ok(page_metadata)
    }

    /// Fetches `url` via the configured [`HttpFetcher`], loads the HTML response through the full
    /// `html5ever` + CSS `@media` + `taffy` + [`SemanticGraph`] pipeline, and surfaces
    /// `robots.txt`, `X-Robots-Tag`, `TDM-Reservation`, and content headers as
    /// [`FetchedPageMetadata`].
    pub fn fetch_and_load_url(&mut self, url: &str) -> Result<FetchedPageMetadata, EngineError> {
        let validated_url = self.check_remote_document_url(url)?;
        let Some(fetcher) = self.http_fetcher.as_deref() else {
            return Err(EngineError::NavigationFailed {
                url: redact_url_for_error(&validated_url),
                reason: "no HttpFetcher configured on PureRustWebEngine".to_owned(),
            });
        };
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            &self.navigation_policy,
            &validated_url,
            &FetchCancellation::new(),
            Some(&mut self.robots_txt_cache),
        )?;
        self.commit_fetched_page(&validated_url, &html, page_metadata)
    }

    /// Test-only helper configuring custom `robots.txt` cache TTLs and entry cap on this engine.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_robots_txt_cache_config(
        mut self,
        positive_ttl: std::time::Duration,
        negative_ttl: std::time::Duration,
        max_entries: usize,
    ) -> Self {
        self.robots_txt_cache =
            RobotsTxtCache::with_config(positive_ttl, negative_ttl, max_entries);
        self
    }

    /// Configures a custom [`ContentBlocker`] (e.g., `AdblockContentBlocker` when `adblock` feature is enabled).
    #[must_use]
    pub fn with_content_blocker(mut self, blocker: Box<dyn ContentBlocker>) -> Self {
        self.content_blocker = blocker;
        self
    }

    /// Configures a custom [`JsRuntime`].
    #[must_use]
    pub fn with_js_runtime(mut self, runtime: Box<dyn JsRuntime>) -> Self {
        self.js_runtime = runtime;
        self
    }

    /// Configures a custom pluggable [`WasmRuntime`] (e.g., a Pure-Rust `wasmi` interpreter or
    /// deterministic test double).
    #[must_use]
    pub fn with_wasm_runtime(mut self, runtime: Box<dyn WasmRuntime>) -> Self {
        self.wasm_runtime = runtime;
        self
    }

    /// Configures deterministic [`WasmExecutionLimits`] enforced when executing WebAssembly modules.
    #[must_use]
    pub fn with_wasm_limits(mut self, limits: WasmExecutionLimits) -> Self {
        self.wasm_limits = limits;
        self
    }

    /// Updates the deterministic [`WasmExecutionLimits`] enforced on subsequent
    /// [`WebEngineBackend::execute_wasm`] calls.
    pub fn set_wasm_limits(&mut self, limits: WasmExecutionLimits) {
        self.wasm_limits = limits;
    }

    /// Returns the currently configured [`WasmExecutionLimits`].
    #[must_use]
    pub const fn wasm_limits(&self) -> WasmExecutionLimits {
        self.wasm_limits
    }

    /// Returns the [`WasmRuntimeKind`] of the active pluggable [`WasmRuntime`].
    #[must_use]
    pub fn wasm_runtime_kind(&self) -> WasmRuntimeKind {
        self.wasm_runtime.runtime_kind()
    }

    /// Returns the active [`LayoutViewport`] metrics (logical dimensions, display DPI scale
    /// factor, and accessibility font scale).
    #[must_use]
    pub const fn viewport_metrics(&self) -> LayoutViewport {
        LayoutViewport {
            width: self.viewport_width,
            height: self.viewport_height,
            scale_factor: self.scale_factor,
            font_scale: self.font_scale,
        }
    }

    /// Updates the logical viewport dimensions while preserving the active display scale factor
    /// and font scale, recomputing layout bounding boxes when dimensions change.
    pub fn set_viewport(&mut self, width: u32, height: u32) {
        self.set_viewport_metrics(width, height, self.scale_factor, self.font_scale);
    }

    /// Updates the logical viewport dimensions, display pixel density `scale_factor`, and text
    /// zoom `font_scale`, recomputing cached layout and Set-of-Mark bounds when any metric changes.
    ///
    /// Non-finite or out-of-range values are sanitized via [`LayoutViewport::new`] (`width`/`height >= 1`,
    /// `scale_factor` in `[1.0, 10.0]`, and `font_scale` in `[0.5, 3.0]`).
    pub fn set_viewport_metrics(
        &mut self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) {
        let next = LayoutViewport::new(width, height, scale_factor, font_scale);
        if self.viewport_metrics() == next {
            return;
        }
        self.viewport_width = next.width;
        self.viewport_height = next.height;
        self.scale_factor = next.scale_factor;
        self.font_scale = next.font_scale;
        self.media_query_context.viewport_width_px = next.width as f32;
        self.media_query_context.viewport_height_px = next.height as f32;
        self.media_query_context.orientation =
            Some(Self::derived_orientation(next.width, next.height));
        self.media_query_context.root_font_size_px = DEFAULT_ROOT_FONT_SIZE_PX * next.font_scale;
        self.recompute_styles_layout_and_graph();
    }

    /// Returns the active [`MediaQueryContext`] synchronized with the engine's viewport
    /// dimensions, derived [`MediaOrientation`], root font size, and WCAG 2.2 user media
    /// preferences.
    #[must_use]
    pub fn media_query_context(&self) -> MediaQueryContext {
        self.media_query_context.clone()
    }

    /// Updates the active WCAG 2.2 user media preferences (`prefers-color-scheme`,
    /// `prefers-contrast`, and `prefers-reduced-motion`) and immediately recomputes CSS styles,
    /// layout bounding boxes, and the cached [`SemanticGraph`] for the currently loaded document.
    pub fn set_media_preferences(
        &mut self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) {
        if self.media_query_context.prefers_color_scheme == color_scheme
            && self.media_query_context.prefers_contrast == contrast
            && self.media_query_context.prefers_reduced_motion == reduced_motion
        {
            return;
        }
        self.media_query_context.prefers_color_scheme = color_scheme;
        self.media_query_context.prefers_contrast = contrast;
        self.media_query_context.prefers_reduced_motion = reduced_motion;
        self.recompute_styles_layout_and_graph();
    }

    #[must_use]
    fn derived_orientation(width: u32, height: u32) -> MediaOrientation {
        if height > width {
            MediaOrientation::Portrait
        } else {
            MediaOrientation::Landscape
        }
    }

    #[must_use]
    fn media_context_for_viewport(
        viewport: LayoutViewport,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) -> MediaQueryContext {
        MediaQueryContext::new(viewport.width as f32, viewport.height as f32)
            .with_orientation(Self::derived_orientation(viewport.width, viewport.height))
            .with_color_scheme(color_scheme)
            .with_contrast(contrast)
            .with_reduced_motion(reduced_motion)
            .with_root_font_size_px(DEFAULT_ROOT_FONT_SIZE_PX * viewport.font_scale)
    }

    fn recompute_styles_layout_and_graph(&mut self) {
        self.dom
            .compute_styles_with_media(&self.media_query_context);
        let bounds = compute_layout_with_scale(&self.dom, self.viewport_metrics());
        let (extracted, dom_map) =
            extract_semantic_graph_with_dom_map_unhashed(&self.url, &self.dom, &bounds);
        self.graph = self
            .node_id_registry
            .reconcile_graph_with_dom_map_owned(extracted, &dom_map);
        let (max_x, max_y) = self.max_scroll_offset();
        self.scroll_x = self.scroll_x.clamp(0.0, max_x);
        self.scroll_y = self.scroll_y.clamp(0.0, max_y);
        self.dom_revision = self.dom_revision.wrapping_add(1);
    }

    fn extract_graph_for_viewport(&self, viewport: LayoutViewport) -> SemanticGraph {
        if self.dom.stylesheets.is_empty() {
            let bounds = compute_layout_with_scale(&self.dom, viewport);
            return extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
        }
        let target_media = Self::media_context_for_viewport(
            viewport,
            self.media_query_context.prefers_color_scheme,
            self.media_query_context.prefers_contrast,
            self.media_query_context.prefers_reduced_motion,
        )
        .with_print(self.media_query_context.is_print);
        let mut temp_dom = self.dom.clone();
        temp_dom.compute_styles_with_media(&target_media);
        let bounds = compute_layout_with_scale(&temp_dom, viewport);
        extract_semantic_graph_from_dom(&self.url, &temp_dom, &bounds)
    }

    /// Checks whether a subresource request should be blocked by the configured [`ContentBlocker`].
    #[must_use]
    pub fn check_request(&self, request_url: &str, request_type: &str) -> BlockDecision {
        if !self.adblock_enabled {
            return BlockDecision::allow();
        }
        self.content_blocker
            .check_request(request_url, &self.url, request_type)
    }

    /// Loads raw HTML directly for `url`, updating DOM, computed styles, layout bounds,
    /// semantic graph (reconciling stable [`crate::semantic::NodeId`] values on same-URL updates), and
    /// compatibility diagnostics.
    pub fn load_html(&mut self, url: &str, html: &str) {
        let same_url = self.url == url;
        self.url = url.to_owned();
        let dom = DomDocument::parse_html_with_media(html, &self.media_query_context);
        let diagnostics = CompatibilityAnalyzer::analyze_document(&dom);
        let bounds = compute_layout_with_scale(&dom, self.viewport_metrics());
        let (mut extracted, dom_map) =
            extract_semantic_graph_with_dom_map_unhashed(url, &dom, &bounds);
        let graph = if same_url {
            self.node_id_registry.clear_dom_bindings();
            self.node_id_registry
                .reconcile_graph_with_dom_map_owned(extracted, &dom_map)
        } else {
            extracted.rebuild_hash_cache();
            self.node_id_registry = NodeIdRegistry::from_graph_with_dom_map(&extracted, &dom_map);
            extracted
        };

        self.dom = dom;
        self.dom_revision = self.dom_revision.wrapping_add(1);
        self.graph = graph;
        self.scroll_x = 0.0;
        self.scroll_y = 0.0;
        if !same_url {
            self.viewport_zoom = 1.0;
        }
        let _ = self.mutation_journal.drain();
        self.js_runtime.reset();
        self.diagnostics = diagnostics;
    }

    /// Executes inline `<script>` blocks from the currently loaded document in best-effort,
    /// non-fatal mode: any runtime or syntax errors (such as missing modern browser globals on
    /// complex sites like YouTube or Google) are captured as structured
    /// [`CompatibilityDiagnostic`] warnings instead of aborting page load.
    ///
    /// Flushes any valid DOM mutations produced by succeeding scripts and returns the newly
    /// recorded script error diagnostics (if any).
    pub fn execute_inline_scripts_best_effort(&mut self) -> Vec<CompatibilityDiagnostic> {
        let scripts = self.dom.scripts.clone();
        if scripts.is_empty() {
            return Vec::new();
        }
        let ctx = JsPageContext {
            url: self.url.clone(),
            title: self.graph.title.clone(),
        };
        let mut recorded = Vec::new();
        for (idx, script) in scripts.iter().enumerate() {
            if let Err(err) =
                self.js_runtime
                    .eval_with_journal(script, &ctx, &mut self.mutation_journal)
            {
                let diag = CompatibilityDiagnostic {
                    category: crate::diagnostics::WebFeatureCategory::LegacyWebApi,
                    severity: CompatibilitySeverity::Warning,
                    feature: format!("inline-script[{}]", idx),
                    message: format!(
                        "Non-fatal inline script error ignored during page load: {err}"
                    ),
                };
                push_diagnostic_dedup(&mut self.diagnostics, diag.clone());
                recorded.push(diag);
            }
        }
        let _ = self.flush_mutations();
        recorded
    }

    /// Flushes all pending [`DomMutation`] entries from the internal [`InMemoryMutationJournal`]
    /// into the active [`DomDocument`] and eagerly recomputes CSS styles, layout bounds, and the
    /// reconciled [`SemanticGraph`] once per non-empty batch.
    pub fn flush_mutations(&mut self) -> usize {
        let pending = self.mutation_journal.drain();
        if pending.is_empty() {
            return 0;
        }
        let applied = apply_dom_mutations(&mut self.dom, &mut self.node_id_registry, &pending);
        if applied > 0 {
            self.recompute_styles_layout_and_graph();
        }
        applied
    }

    /// Returns the number of unflushed [`DomMutation`] records currently in the journal.
    #[must_use]
    pub fn pending_mutations_len(&self) -> usize {
        self.mutation_journal.pending_len()
    }

    /// Returns a reference to the parsed [`DomDocument`].
    #[must_use]
    pub fn dom(&self) -> &DomDocument {
        &self.dom
    }

    /// Computes an incremental [`SemanticDiff`] relative to the previous snapshot and advances
    /// the stored snapshot watermark. Returns `None` on the very first call (when no baseline
    /// snapshot existed yet; callers should fetch the full [`SemanticGraph`] first).
    pub fn take_semantic_diff(&mut self) -> Option<SemanticDiff> {
        let prev = self.last_snapshot.replace(self.graph.clone())?;
        Some(prev.diff(&self.graph))
    }

    /// Starts an agent-requested GPU-free viewport video recording session on this engine.
    pub fn start_viewport_recording(
        &mut self,
        config: VideoRecordingConfig,
    ) -> Result<(), RecordingError> {
        self.viewport_recorder.start(config)?;
        self.last_granular_capture = None;
        Ok(())
    }

    /// Returns `true` if a viewport video recording session is currently active on this engine.
    #[must_use]
    pub const fn is_recording_viewport(&self) -> bool {
        self.viewport_recorder.is_active()
    }

    /// Captures the current viewport state as a video frame at `elapsed_ms` milliseconds into the
    /// engine's active recording session.
    pub fn capture_recording_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        let include_som = self
            .viewport_recorder
            .active_config()
            .ok_or(RecordingError::NotActive)?
            .include_set_of_mark;
        let (width, height) = self.viewport_dimensions();
        let semantic_root_hash = self.graph.merkle_root_hash();
        if let Some(outcome) = self.viewport_recorder.try_deduplicate_before_render(
            &self.url,
            semantic_root_hash,
            width,
            height,
            elapsed_ms,
        )? {
            return Ok(outcome);
        }
        let frame = self.render_viewport_png(include_som)?;
        self.viewport_recorder.capture_rendered_frame(
            &self.url,
            semantic_root_hash,
            frame,
            elapsed_ms,
        )
    }

    /// Stops the active viewport video recording session and returns the finalized
    /// [`ViewportRecording`].
    pub fn stop_viewport_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        let recording = self.viewport_recorder.stop()?;
        self.active_granular_video = None;
        self.last_granular_capture = None;
        Ok(recording)
    }

    /// Captures a granular Pure-Rust PNG screenshot with the requested device profile,
    /// orientation, aspect ratio, dimensions, quality, optional Set-of-Mark overlay, crop region,
    /// and zoom scale without mutating the engine's active viewport metrics.
    pub fn capture_granular_screenshot(
        &self,
        request: &GranularScreenshotRequest,
    ) -> Result<GranularScreenshotResult, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let (screenshot, _root_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        Ok(screenshot)
    }

    /// Starts a granular viewport video recording session configured with device profile,
    /// orientation, aspect ratio, quality, crop, zoom, FPS (`1..=60`), and container format.
    pub fn start_granular_video_recording(
        &mut self,
        request: GranularVideoRequest,
    ) -> Result<ResolvedCaptureGeometry, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let config = request.to_recording_config()?;
        self.viewport_recorder.start(config)?;
        self.active_granular_video = Some(request);
        self.last_granular_capture = None;
        Ok(geometry)
    }

    /// Captures a single granular video frame at `elapsed_ms` milliseconds using the active
    /// [`GranularVideoRequest`] started via [`Self::start_granular_video_recording`].
    pub fn record_granular_video_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, CaptureError> {
        let request = self
            .active_granular_video
            .ok_or(RecordingError::NotActive)?;
        let geometry = request.resolve_geometry()?;
        if let Some(cached) = self.last_granular_capture
            && cached.dom_revision == self.dom_revision
            && cached.geometry == geometry
            && cached.include_set_of_mark == request.include_set_of_mark
            && let Some(outcome) = self.viewport_recorder.try_deduplicate_before_render(
                &self.url,
                cached.semantic_root_hash,
                geometry.output_width,
                geometry.output_height,
                elapsed_ms,
            )?
        {
            return Ok(outcome);
        }

        let (screenshot, semantic_root_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        let outcome = self.viewport_recorder.capture_granular_screenshot(
            &self.url,
            semantic_root_hash,
            screenshot,
            elapsed_ms,
        )?;
        self.last_granular_capture = Some(GranularCaptureCacheKey {
            dom_revision: self.dom_revision,
            geometry,
            include_set_of_mark: request.include_set_of_mark,
            semantic_root_hash,
        });
        Ok(outcome)
    }

    /// Stops the active granular video recording session and returns the encoded
    /// [`ViewportRecording`].
    pub fn stop_granular_video_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        self.stop_viewport_recording()
    }

    /// Returns the active [`GranularVideoRequest`] if a granular video recording is running.
    #[must_use]
    pub const fn active_granular_video_request(&self) -> Option<&GranularVideoRequest> {
        self.active_granular_video.as_ref()
    }

    fn render_granular_for_geometry(
        &self,
        geometry: &ResolvedCaptureGeometry,
        include_som: bool,
    ) -> Result<(GranularScreenshotResult, u64), CaptureError> {
        let renderer = CpuSoftwareRenderer::new();
        if geometry.viewport == self.viewport_metrics() {
            let som = include_som.then(|| {
                build_set_of_mark_overlay(
                    &self.graph,
                    geometry.viewport.width,
                    geometry.viewport.height,
                )
            });
            let result =
                render_granular_screenshot(&renderer, &self.graph, som.as_ref(), geometry)?;
            Ok((result, self.graph.merkle_root_hash()))
        } else {
            let graph = self.extract_graph_for_viewport(geometry.viewport);
            let som = include_som.then(|| {
                build_set_of_mark_overlay(&graph, geometry.viewport.width, geometry.viewport.height)
            });
            let result = render_granular_screenshot(&renderer, &graph, som.as_ref(), geometry)?;
            Ok((result, graph.merkle_root_hash()))
        }
    }

    /// Translates the engine's current [`SemanticGraph`] via `translation_engine`, enforcing
    /// exact English (`en`) for AI agents and any validated BCP-47 language for human users
    /// without mutating the active page graph.
    pub fn translate_semantic_graph(
        &self,
        translation_engine: &WebPageTranslationEngine,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, EngineError> {
        translation_engine.translate_graph(
            &self.graph,
            audience,
            requested_target_language,
            source_lang_hint,
        )
    }

    /// Translates the engine's current [`SemanticGraph`] via `translation_engine` with an
    /// explicit [`AgentTranslationOverride`] and [`TranslationOverrideProvenance`].
    pub fn translate_semantic_graph_with_override(
        &self,
        translation_engine: &WebPageTranslationEngine,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        agent_override: &AgentTranslationOverride,
        provenance: TranslationOverrideProvenance,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, EngineError> {
        translation_engine.translate_graph_with_override(
            &self.graph,
            audience,
            requested_target_language,
            agent_override,
            provenance,
            source_lang_hint,
        )
    }

    /// Extracts full-page select-all text from the active DOM preserving 100% exact indentation,
    /// tabs, spaces, and line endings.
    #[must_use]
    pub fn extract_select_all_exact_text(&self) -> String {
        self.dom.select_all_exact_text()
    }

    /// Extracts exact text for a selected DOM subtree (`node_id`) from the active DOM preserving
    /// 100% exact whitespace and indentation.
    #[must_use]
    pub fn extract_selection_exact_text(&self, node_id: crate::dom::DomNodeId) -> Option<String> {
        self.dom.select_subtree_exact_text(node_id)
    }
}

impl WebEngineBackend for PureRustWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let target = self.navigation_policy.validate_url(url)?;

        match target {
            ValidatedTarget::AboutBlank => {
                self.load_html(
                    "about:blank",
                    "<html><head><title>Blank</title></head><body></body></html>",
                );
                Ok(())
            }
            ValidatedTarget::LocalFile {
                url: canonical_url,
                canonical_path,
            } => {
                let content = std::fs::read_to_string(&canonical_path).map_err(|e| {
                    EngineError::NavigationFailed {
                        url: "<redacted>".to_owned(),
                        reason: format!("failed to read local file: {e}"),
                    }
                })?;
                self.load_html(&canonical_url, &content);
                Ok(())
            }
            ValidatedTarget::Network(validated_url) => {
                if self.adblock_enabled {
                    let decision =
                        self.content_blocker
                            .check_request(&validated_url, &self.url, "document");
                    if decision.blocked {
                        return Err(EngineError::NavigationFailed {
                            url: validated_url,
                            reason: format!(
                                "blocked by content blocker ({})",
                                decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                            ),
                        });
                    }
                }

                if self.http_fetcher.is_some() {
                    self.fetch_and_load_url(&validated_url)?;
                    return Ok(());
                }

                // For remote URLs when no network fetcher is injected yet, initialize a minimal
                // document shell at `url` with HTML-escaped text so untrusted URLs cannot inject
                // DOM elements into `SemanticGraph`.
                let escaped = escape_html(&validated_url);
                let fallback_html = format!(
                    "<html><head><title>Page: {escaped}</title></head><body><main><h1>{escaped}</h1></main></body></html>"
                );
                self.load_html(&validated_url, &fallback_html);
                self.last_page_metadata = None;
                Ok(())
            }
        }
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.graph.clone()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        let ctx = JsPageContext {
            url: self.url.clone(),
            title: self.graph.title.clone(),
        };
        let extra_diags = CompatibilityAnalyzer::analyze_script(script);
        for diag in extra_diags {
            if !self
                .diagnostics
                .iter()
                .any(|d| d.category == diag.category && d.feature == diag.feature)
            {
                self.diagnostics.push(diag);
            }
        }
        let result = self
            .js_runtime
            .eval_with_journal(script, &ctx, &mut self.mutation_journal)?;
        let _ = self.flush_mutations();
        Ok(result)
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        if viewport_width == self.viewport_width && viewport_height == self.viewport_height {
            return build_set_of_mark_overlay_with_scroll(
                &self.graph,
                viewport_width,
                viewport_height,
                self.scroll_x,
                self.scroll_y,
                self.viewport_zoom,
            );
        }
        let target_viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            self.scale_factor,
            self.font_scale,
        );
        let graph = self.extract_graph_for_viewport(target_viewport);
        build_set_of_mark_overlay_with_scroll(
            &graph,
            viewport_width,
            viewport_height,
            self.scroll_x,
            self.scroll_y,
            self.viewport_zoom,
        )
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }

    fn sync_mutations(&mut self) -> SemanticDiff {
        let _ = self.flush_mutations();
        let prev = self
            .last_snapshot
            .replace(self.graph.clone())
            .unwrap_or_else(|| SemanticGraph::new(&self.url, &self.graph.title));
        prev.diff(&self.graph)
    }

    fn record_mutation(&mut self, mutation: DomMutation) {
        self.mutation_journal.record(mutation);
    }

    fn set_adblock_enabled(&mut self, enabled: bool) {
        self.adblock_enabled = enabled;
    }

    fn adblock_enabled(&self) -> bool {
        self.adblock_enabled
    }

    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        let report = self
            .wasm_runtime
            .execute_module(module_bytes, &self.wasm_limits)?;
        let has_unsupported = report
            .diagnostics
            .iter()
            .any(|d| d.severity == CompatibilitySeverity::Unsupported);
        for diag in &report.diagnostics {
            push_diagnostic_dedup(&mut self.diagnostics, diag.clone());
        }
        Ok(WasmExecutionResult {
            executed: report.runtime_kind == WasmRuntimeKind::PureRustInterpreter
                && !has_unsupported,
            module_size_bytes: report.module_bytes,
            output: report.output,
            diagnostic: report.diagnostics.into_iter().next(),
        })
    }

    fn viewport_dimensions(&self) -> (u32, u32) {
        let sanitized = self.viewport_metrics().sanitized();
        (
            sanitized.width.clamp(1, MAX_RENDER_DIMENSION),
            sanitized.height.clamp(1, MAX_RENDER_DIMENSION),
        )
    }

    fn viewport_metrics(&self) -> LayoutViewport {
        Self::viewport_metrics(self)
    }

    fn may_block_on_navigate(&self, url: &str) -> bool {
        let trimmed = url.trim();
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
            return true;
        }
        self.http_fetcher.is_some()
            && ((trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://"))
                || (trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://")))
    }

    fn semantic_root_hash(&self) -> u64 {
        self.graph.merkle_root_hash()
    }

    fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
        let viewport = self.viewport_metrics();
        let som = include_som.then(|| self.capture_set_of_mark(viewport.width, viewport.height));
        CpuSoftwareRenderer::new().render_png_with_scroll(
            &self.graph,
            som.as_ref(),
            viewport,
            self.scroll_x,
            self.scroll_y,
            self.viewport_zoom,
        )
    }
}
