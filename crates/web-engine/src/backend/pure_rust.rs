use std::collections::BTreeMap;
use std::sync::Arc;

use crate::adblock::{BlockDecision, ContentBlocker, NoopContentBlocker};
use crate::capture::GranularVideoRequest;
use crate::diagnostics::{CompatibilityAnalyzer, CompatibilityDiagnostic, CompatibilitySeverity};
use crate::dom::media_interaction::{
    apply_media_preferences_to_context, apply_viewport_environment_to_context,
    apply_viewport_metrics_to_context, build_media_context_for_viewport,
    default_media_context_for_viewport,
};
use crate::dom::{
    DomDocument, DomNodeId, MediaQueryContext, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion, ViewportEnvironment, apply_dom_mutations,
};
use crate::js::{JsPageContext, JsRuntime};
use crate::layout::{LayoutViewport, compute_layout_with_scale};
use crate::net::{
    CookiePartitionKey, FetchCancellation, FetchedPageMetadata, HttpFetchError, HttpFetchLimits,
    HttpFetcher, HttpRequest, SharedPrivacySignals, origin_robots_txt_url, redact_url_for_error,
};
use crate::recorder::ViewportRecorder;
use crate::render::{MAX_RENDER_DIMENSION, RenderedFrame};
use crate::semantic::{
    NodeIdRegistry, SemanticDiff, SemanticGraph, extract_semantic_graph_with_dom_map,
    extract_semantic_graph_with_dom_map_unhashed,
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
use super::pure_rust_capture::GranularCaptureCacheKey;
use super::robots_cache::{RobotsTxtCache, shared_robots_txt_cache};
use super::subresources::{
    FetchedImageAsset, FetchedSubresourceBundle, SubresourceBudget, cancelled_navigation_error,
    fetch_subresources_for_resources_cancellable, validate_network_target,
    validate_post_redirect_target,
};
use super::{
    DomMutation, EngineError, EngineNavigationPolicy, InMemoryMutationJournal,
    LoadedDocumentSnapshot, MutationJournal, PreparedDocument, SetOfMarkOverlay,
    WasmExecutionResult, WebEngineBackend, build_set_of_mark_overlay_with_scroll,
    fold_viewport_frame_hash, push_diagnostic_dedup,
};

/// Concrete 100% Pure-Rust [`WebEngineBackend`] combining `html5ever`, `taffy`, `boa_engine`,
/// optional `adblock`, and Merkle `SemanticDiff` tracking.
pub struct PureRustWebEngine {
    pub(super) url: String,
    pub(super) viewport_width: u32,
    pub(super) viewport_height: u32,
    scale_factor: f32,
    font_scale: f32,
    pub(super) viewport_zoom: f32,
    pub(super) scroll_x: f32,
    pub(super) scroll_y: f32,
    pub(super) media_query_context: MediaQueryContext,
    pub(super) dom: DomDocument,
    pub(super) dom_revision: u64,
    pub(super) graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    pub(super) node_id_registry: NodeIdRegistry,
    pub(super) mutation_journal: InMemoryMutationJournal,
    pub(super) diagnostics: Vec<CompatibilityDiagnostic>,
    pub(super) js_runtime: Box<dyn JsRuntime>,
    wasm_runtime: Box<dyn WasmRuntime>,
    wasm_limits: WasmExecutionLimits,
    pub(super) content_blocker: Arc<dyn ContentBlocker>,
    pub(super) adblock_enabled: bool,
    pub(super) navigation_policy: EngineNavigationPolicy,
    pub(super) subresource_budget: SubresourceBudget,
    pub(super) fetched_images: BTreeMap<DomNodeId, FetchedImageAsset>,
    pub(super) http_fetcher: Option<Box<dyn HttpFetcher>>,
    pub(super) privacy_signals: SharedPrivacySignals,
    pub(super) robots_txt_cache: RobotsTxtCache,
    pub(super) last_page_metadata: Option<FetchedPageMetadata>,
    pub(super) last_loaded_document: Option<LoadedDocumentSnapshot>,
    outbound_disclosure_header: Option<String>,
    cookie_partition: Option<CookiePartitionKey>,
    pub(super) viewport_recorder: ViewportRecorder,
    pub(super) active_granular_video: Option<GranularVideoRequest>,
    pub(super) last_granular_capture: Option<GranularCaptureCacheKey>,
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
        let media_query_context = default_media_context_for_viewport(viewport);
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
            content_blocker: Arc::new(NoopContentBlocker),
            adblock_enabled: true,
            navigation_policy: EngineNavigationPolicy::default(),
            subresource_budget: SubresourceBudget::default(),
            fetched_images: BTreeMap::new(),
            http_fetcher: None,
            privacy_signals: SharedPrivacySignals::default(),
            robots_txt_cache: RobotsTxtCache::new(),
            last_page_metadata: None,
            last_loaded_document: None,
            outbound_disclosure_header: None,
            cookie_partition: None,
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

    /// Configures the per-navigation [`SubresourceBudget`].
    #[must_use]
    pub const fn with_subresource_budget(mut self, budget: SubresourceBudget) -> Self {
        self.subresource_budget = budget;
        self
    }

    /// Returns the active per-navigation [`SubresourceBudget`].
    #[must_use]
    pub const fn subresource_budget(&self) -> SubresourceBudget {
        self.subresource_budget
    }

    /// Returns the active [`ContentBlocker`] handle when adblocking is enabled.
    #[must_use]
    pub fn active_content_blocker(&self) -> Option<Arc<dyn ContentBlocker>> {
        self.adblock_enabled
            .then(|| Arc::clone(&self.content_blocker))
    }

    /// Returns the fetched [`FetchedImageAsset`] map attached to `<img>` nodes.
    #[must_use]
    pub const fn fetched_images(&self) -> &BTreeMap<DomNodeId, FetchedImageAsset> {
        &self.fetched_images
    }

    /// Configures a pluggable [`HttpFetcher`] for network [`WebEngineBackend::navigate`] calls.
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

    /// Attaches a lock-free [`SharedPrivacySignals`] handle so script evaluations read live
    /// `navigator.globalPrivacyControl` and `navigator.doNotTrack` preferences.
    #[must_use]
    pub fn with_privacy_signals(mut self, privacy_signals: SharedPrivacySignals) -> Self {
        self.privacy_signals = privacy_signals;
        self
    }

    /// Replaces the attached [`SharedPrivacySignals`] handle.
    pub fn set_privacy_signals(&mut self, privacy_signals: SharedPrivacySignals) {
        self.privacy_signals = privacy_signals;
    }

    /// Returns a reference to the active [`SharedPrivacySignals`] handle.
    #[must_use]
    pub const fn privacy_signals(&self) -> &SharedPrivacySignals {
        &self.privacy_signals
    }

    pub(super) fn js_page_context(&self, title: String) -> JsPageContext {
        JsPageContext {
            url: self.url.clone(),
            title,
            global_privacy_control: self.privacy_signals.global_privacy_control(),
            send_do_not_track: self.privacy_signals.send_do_not_track(),
        }
    }

    /// Returns the [`FetchedPageMetadata`] captured by the most recent fetch.
    #[must_use]
    pub fn last_page_metadata(&self) -> Option<&FetchedPageMetadata> {
        self.last_page_metadata.as_ref()
    }

    /// Validates that `url` is an allowed remote `http://`/`https://` target not blocked by adblock.
    pub fn check_remote_document_url(&self, url: &str) -> Result<String, EngineError> {
        let validated_url = validate_network_target(&self.navigation_policy, url)?;
        if self.adblock_enabled {
            let d = self
                .content_blocker
                .check_request(&validated_url, &self.url, "document");
            if d.blocked {
                let rule = d.matched_filter.unwrap_or_else(|| "rule".to_owned());
                return Err(EngineError::NavigationFailed {
                    url: redact_url_for_error(&validated_url),
                    reason: format!("blocked by content blocker ({rule})"),
                });
            }
        }
        Ok(validated_url)
    }

    /// Executes a remote document fetch and best-effort origin `robots.txt` fetch off the main
    /// thread using `fetcher` and `cancellation`, caching `robots.txt` with bounded per-origin TTLs.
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

    pub(super) fn fetch_remote_document_cancellable_inner(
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
        let final_url = validate_post_redirect_target(
            navigation_policy,
            &validated_url,
            &response.metadata.final_url,
        )?;
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(&final_url));
        }

        let mut robots_txt = None;
        if let Some(robots_url) = origin_robots_txt_url(&response.metadata.final_url) {
            let cached_entry = match local_cache.as_deref_mut() {
                Some(cache) => cache.get(&robots_url),
                None => shared_robots_txt_cache()
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&robots_url),
            };
            if let Some(cached) = cached_entry {
                robots_txt = cached;
            } else {
                match fetcher.get_cancellable(&robots_url, cancellation) {
                    Ok(_) if cancellation.is_cancelled() => {
                        return Err(cancelled_navigation_error(&final_url));
                    }
                    Ok(resp) => {
                        let val =
                            (resp.metadata.status_code == 200).then(|| resp.decode_body_text());
                        robots_txt = val.clone();
                        match local_cache {
                            Some(cache) => cache.insert(robots_url, val),
                            None => shared_robots_txt_cache()
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .insert(robots_url, val),
                        }
                    }
                    Err(err)
                        if matches!(err, HttpFetchError::Cancelled { .. })
                            || cancellation.is_cancelled() =>
                    {
                        return Err(cancelled_navigation_error(&final_url));
                    }
                    Err(_) => {}
                }
            }
        }
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(&final_url));
        }
        Ok((
            response.decode_body_text(),
            FetchedPageMetadata {
                response: response.metadata,
                robots_txt,
            },
        ))
    }

    /// Executes a live network navigation attaching `Agent-Disclosure`, skipping redundant
    /// post-fetch `/robots.txt` requests, and recording a bounded [`LoadedDocumentSnapshot`].
    fn fetch_and_load_url_for_navigate(
        &mut self,
        url: &str,
    ) -> Result<FetchedPageMetadata, EngineError> {
        let validated_url = self.check_remote_document_url(url)?;
        let fetcher =
            self.http_fetcher
                .as_deref()
                .ok_or_else(|| EngineError::NavigationFailed {
                    url: redact_url_for_error(&validated_url),
                    reason: "no HttpFetcher configured on PureRustWebEngine".to_owned(),
                })?;
        let cancellation = FetchCancellation::new();
        let hdr = self
            .outbound_disclosure_header
            .as_deref()
            .filter(|h| !h.is_empty());
        let mut req = HttpRequest::get(&validated_url);
        if let Some(hdr) = hdr {
            req = req.with_header("Agent-Disclosure", hdr);
        }
        if let Some(partition) = self.cookie_partition.clone() {
            req = req.with_cookie_partition(partition);
        }
        let resp = fetcher
            .fetch_cancellable(&req, &cancellation)
            .map_err(|err| EngineError::NavigationFailed {
                url: redact_url_for_error(&validated_url),
                reason: err.to_string(),
            })?;
        let _ = validate_post_redirect_target(
            &self.navigation_policy,
            &validated_url,
            &resp.metadata.final_url,
        )?;
        let robots_txt = hdr
            .is_none()
            .then(|| {
                let robots_url = origin_robots_txt_url(&resp.metadata.final_url)?;
                self.robots_txt_cache.get(&robots_url).unwrap_or_else(|| {
                    let val = fetcher
                        .get_cancellable(&robots_url, &cancellation)
                        .ok()
                        .and_then(|r| {
                            (r.metadata.status_code == 200).then(|| r.decode_body_text())
                        });
                    self.robots_txt_cache.insert(robots_url, val.clone());
                    val
                })
            })
            .flatten();
        let html = resp.decode_body_text();
        let page_metadata = FetchedPageMetadata {
            response: resp.metadata,
            robots_txt,
        };
        let dom = DomDocument::parse_html_uncomputed(&html);
        let blocker = self
            .adblock_enabled
            .then_some(self.content_blocker.as_ref());
        let subresources = fetch_subresources_for_resources_cancellable(
            fetcher,
            &self.navigation_policy,
            blocker,
            &page_metadata.response.final_url,
            &dom.resources,
            &cancellation,
            self.subresource_budget,
        )?;
        let committed = self.commit_prepared_document(
            &validated_url,
            PreparedDocument {
                dom,
                page_metadata,
                subresources,
            },
        )?;
        self.last_loaded_document = Some(LoadedDocumentSnapshot::bounded(
            committed.response.final_url.clone(),
            committed.response.content_type.clone(),
            committed.response.headers.clone(),
            &html,
            HttpFetchLimits::default().max_body_bytes,
        ));
        Ok(committed)
    }

    /// Commits a previously fetched HTML document and [`FetchedPageMetadata`] onto this engine.
    pub fn commit_fetched_page(
        &mut self,
        requested_url: &str,
        html: &str,
        page_metadata: FetchedPageMetadata,
    ) -> Result<FetchedPageMetadata, EngineError> {
        self.commit_fetched_page_with_subresources(
            requested_url,
            html,
            page_metadata,
            FetchedSubresourceBundle::default(),
        )
    }

    /// Test-only helper configuring custom `robots.txt` cache TTLs and entry cap.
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

    /// Configures a custom [`ContentBlocker`].
    #[must_use]
    pub fn with_content_blocker(mut self, blocker: Box<dyn ContentBlocker>) -> Self {
        self.content_blocker = Arc::from(blocker);
        self
    }

    /// Configures a custom [`JsRuntime`].
    #[must_use]
    pub fn with_js_runtime(mut self, runtime: Box<dyn JsRuntime>) -> Self {
        self.js_runtime = runtime;
        self
    }

    /// Configures a custom pluggable [`WasmRuntime`].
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

    /// Updates [`WasmExecutionLimits`] enforced on subsequent [`WebEngineBackend::execute_wasm`] calls.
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

    /// Returns the active [`LayoutViewport`] metrics.
    #[must_use]
    pub const fn viewport_metrics(&self) -> LayoutViewport {
        LayoutViewport {
            width: self.viewport_width,
            height: self.viewport_height,
            scale_factor: self.scale_factor,
            font_scale: self.font_scale,
        }
    }

    /// Updates logical viewport dimensions while preserving scale factor and font scale.
    pub fn set_viewport(&mut self, width: u32, height: u32) {
        self.set_viewport_metrics(width, height, self.scale_factor, self.font_scale);
    }

    /// Updates logical viewport dimensions, DPI `scale_factor`, and `font_scale` (sanitized via
    /// [`LayoutViewport::new`]), recomputing styles, layout, and graph when any metric changes.
    pub fn set_viewport_metrics(
        &mut self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) {
        self.set_viewport_metrics_with_environment(
            LayoutViewport::new(width, height, scale_factor, font_scale),
            self.media_query_context.viewport_environment(),
        );
    }

    /// Updates host interaction capabilities and logical safe-area insets when changed.
    pub fn set_viewport_environment(&mut self, env: ViewportEnvironment) {
        if apply_viewport_environment_to_context(&mut self.media_query_context, env) {
            self.recompute_styles_layout_and_graph();
        }
    }

    /// Updates [`LayoutViewport`] metrics and [`ViewportEnvironment`] in one pass, recomputing
    /// styles, layout, and graph at most once when any value changes.
    pub fn set_viewport_metrics_with_environment(
        &mut self,
        viewport: LayoutViewport,
        env: ViewportEnvironment,
    ) {
        let next = viewport.sanitized();
        let metrics_changed = self.viewport_metrics() != next;
        if metrics_changed {
            self.viewport_width = next.width;
            self.viewport_height = next.height;
            self.scale_factor = next.scale_factor;
            self.font_scale = next.font_scale;
            apply_viewport_metrics_to_context(&mut self.media_query_context, next);
        }
        if apply_viewport_environment_to_context(&mut self.media_query_context, env)
            || metrics_changed
        {
            self.recompute_styles_layout_and_graph();
        }
    }

    /// Returns the active [`MediaQueryContext`].
    #[must_use]
    pub fn media_query_context(&self) -> MediaQueryContext {
        self.media_query_context.clone()
    }

    /// Updates WCAG 2.2 user media preferences and recomputes styles, layout, and [`SemanticGraph`].
    pub fn set_media_preferences(
        &mut self,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) {
        if apply_media_preferences_to_context(
            &mut self.media_query_context,
            color_scheme,
            contrast,
            reduced_motion,
        ) {
            self.recompute_styles_layout_and_graph();
        }
    }

    #[must_use]
    pub(super) fn media_context_for_viewport(
        viewport: LayoutViewport,
        color_scheme: PreferredColorScheme,
        contrast: PreferredContrast,
        reduced_motion: PreferredReducedMotion,
    ) -> MediaQueryContext {
        build_media_context_for_viewport(viewport, color_scheme, contrast, reduced_motion)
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

    /// Checks whether a subresource request should be blocked by the configured [`ContentBlocker`].
    #[must_use]
    pub fn check_request(&self, request_url: &str, request_type: &str) -> BlockDecision {
        if !self.adblock_enabled {
            return BlockDecision::allow();
        }
        self.content_blocker
            .check_request(request_url, &self.url, request_type)
    }

    /// Loads raw HTML directly for `url`, updating DOM, styles, layout, and [`SemanticGraph`].
    pub fn load_html(&mut self, url: &str, html: &str) {
        self.load_html_with_subresources(url, html, FetchedSubresourceBundle::default());
    }

    /// Executes inline `<script>` blocks in best-effort mode and flushes valid DOM mutations.
    pub fn execute_inline_scripts_best_effort(&mut self) -> Vec<CompatibilityDiagnostic> {
        let scripts = self.dom.scripts.clone();
        if scripts.is_empty() {
            return Vec::new();
        }
        let ctx = self.js_page_context(self.graph.title.clone());
        let script_refs: Vec<&str> = scripts.iter().map(String::as_str).collect();
        let results =
            self.js_runtime
                .eval_batch_with_journal(&script_refs, &ctx, &mut self.mutation_journal);
        let mut recorded = Vec::new();
        for (idx, res) in results.into_iter().enumerate() {
            if let Err(err) = res {
                let diag = CompatibilityDiagnostic {
                    category: crate::diagnostics::WebFeatureCategory::LegacyWebApi,
                    severity: CompatibilitySeverity::Warning,
                    feature: format!("inline-script[{idx}]"),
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

    /// Flushes pending [`DomMutation`] entries into the DOM and recomputes styles/layout/graph.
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

    /// Computes an incremental [`SemanticDiff`] relative to the previous snapshot.
    pub fn take_semantic_diff(&mut self) -> Option<SemanticDiff> {
        let prev = self.last_snapshot.replace(self.graph.clone())?;
        Some(prev.diff(&self.graph))
    }

    /// Translates the current [`SemanticGraph`] via `translation_engine`.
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

    /// Translates the current [`SemanticGraph`] with an explicit [`AgentTranslationOverride`].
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

    /// Extracts full-page select-all text from the active DOM preserving exact whitespace.
    #[must_use]
    pub fn extract_select_all_exact_text(&self) -> String {
        self.dom.select_all_exact_text()
    }

    /// Extracts exact text for a selected DOM subtree (`node_id`) preserving exact whitespace.
    #[must_use]
    pub fn extract_selection_exact_text(&self, node_id: crate::dom::DomNodeId) -> Option<String> {
        self.dom.select_subtree_exact_text(node_id)
    }
}

impl WebEngineBackend for PureRustWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        match self.navigation_policy.validate_url(url)? {
            ValidatedTarget::AboutBlank => {
                self.load_html(
                    "about:blank",
                    "<html><head><title>Blank</title></head><body></body></html>",
                );
                self.last_loaded_document = None;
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
                self.last_loaded_document = None;
                Ok(())
            }
            ValidatedTarget::Network(validated_url) => {
                if self.http_fetcher.is_some() {
                    self.fetch_and_load_url_for_navigate(&validated_url)?;
                    return Ok(());
                }
                let validated_url = self.check_remote_document_url(&validated_url)?;
                let fallback_html = build_offline_mode_notice_html(&validated_url);
                self.load_html(&validated_url, &fallback_html);
                self.last_page_metadata = None;
                self.last_loaded_document = None;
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

    fn semantic_graph_ref(&self) -> Option<&SemanticGraph> {
        Some(&self.graph)
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        let ctx = self.js_page_context(self.graph.title.clone());
        for diag in CompatibilityAnalyzer::analyze_script(script) {
            push_diagnostic_dedup(&mut self.diagnostics, diag);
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
        let target = LayoutViewport::new(
            viewport_width,
            viewport_height,
            self.scale_factor,
            self.font_scale,
        );
        let (graph, sx, sy) = self.extract_graph_and_clamped_scroll_for_viewport(target);
        build_set_of_mark_overlay_with_scroll(
            &graph,
            viewport_width,
            viewport_height,
            sx,
            sy,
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

    fn viewport_scroll_and_zoom(&self) -> (f32, f32, f32) {
        (self.scroll_x, self.scroll_y, self.viewport_zoom)
    }

    fn viewport_frame_hash(&self) -> u64 {
        fold_viewport_frame_hash(
            self.graph.merkle_root_hash(),
            self.scroll_x,
            self.scroll_y,
            self.viewport_zoom,
        )
    }

    fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
        let viewport = self.viewport_metrics();
        self.render_viewport_png_for_size_inner(viewport.width, viewport.height, include_som)
    }

    fn render_viewport_png_for_size(
        &self,
        viewport_width: u32,
        viewport_height: u32,
        include_som: bool,
    ) -> Result<RenderedFrame, EngineError> {
        self.render_viewport_png_for_size_inner(viewport_width, viewport_height, include_som)
    }

    fn render_region_png_for_size(
        &self,
        w: u32,
        h: u32,
        crop_rect: crate::capture::PixelCropRect,
        include_som: bool,
    ) -> Result<RenderedFrame, crate::capture::CaptureError> {
        self.render_region_png_for_size_inner(w, h, crop_rect, include_som)
    }

    fn full_page_height_for_width(&self, viewport_width: u32, min_height: u32) -> u32 {
        self.full_page_height_for_width_inner(viewport_width, min_height)
    }

    fn last_loaded_document(&self) -> Option<LoadedDocumentSnapshot> {
        self.last_loaded_document.clone()
    }

    fn set_outbound_disclosure_header(&mut self, header: Option<String>) {
        self.outbound_disclosure_header = header;
    }

    fn set_cookie_partition(&mut self, partition: Option<CookiePartitionKey>) {
        self.cookie_partition = partition;
    }
}

/// Builds the HTML-escaped offline-mode notice rendered when `self.http_fetcher` is `None`.
fn build_offline_mode_notice_html(validated_url: &str) -> String {
    let escaped = escape_html(validated_url);
    format!(
        "<html><head><title>Page: {escaped}</title></head>\
         <body style=\"background-color: #f4f6fb; color: #111827; padding: 16px;\">\
         <main style=\"background-color: #ffffff; border: 1px solid #cbd5e1; padding: 16px;\">\
         <h1 style=\"color: #1e1b4b;\">Offline Mode — Live Networking Unavailable</h1>\
         <p>This page could not be fetched because live HTTPS networking is currently offline or disabled in this offline build (ADR 0005).</p>\
         <p>Requested address: {escaped}</p>\
         <p>To browse live websites, use a preview-net or non-production build with Pure-Rust TLS enabled, or open a local document to continue offline.</p>\
         </main></body></html>"
    )
}

#[cfg(test)]
mod offline_notice_tests {
    use super::*;
    use crate::semantic::AriaRole;

    #[test]
    fn offline_notice_html_escapes_all_html_metacharacters() {
        let html = build_offline_mode_notice_html(
            "https://example.com/search?q=<script>alert(\"xss\")</script>&a='1'&b=2>3",
        );
        assert!(html.contains("Offline Mode"));
        assert!(html.contains("live HTTPS networking is currently offline"));
        assert!(html.contains("preview-net"));
        assert!(!html.contains("<script>") && !html.contains("</script>"));
        assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
        assert!(html.contains("&amp;a=&#x27;1&#x27;&amp;b=2&gt;3"));
    }

    #[test]
    fn navigate_without_http_fetcher_renders_escaped_offline_notice_without_injected_elements() {
        let mut engine = PureRustWebEngine::new();
        let malicious = "https://example.com/?next=<a/href=\"https://evil.example\">click</a>&q=<script>1</script>";
        engine
            .navigate(malicious)
            .expect("offline fallback navigation should succeed");
        assert_eq!(engine.current_url(), malicious);
        let graph = engine.extract_semantic_graph();
        assert!(graph.nodes.values().any(|n| {
            n.text
                .contains("Offline Mode — Live Networking Unavailable")
        }));
        assert!(graph.nodes.values().any(|n| n.text.contains("preview-net")));
        assert!(
            !graph.nodes.values().any(|n| n.role == AriaRole::Link),
            "escaped URL payload must not inject interactive link nodes into the semantic graph"
        );
    }
}
