//! Pure-Rust web engine abstraction (`WebEngineBackend`), runtime-agnostic async engine boundary
//! (`AsyncWebEngineBackend`, `BoxFuture`, `WebEngineFactory`), `html5ever` DOM + CSS computed-style
//! cascade, `taffy` layout engine, `boa_engine` JavaScript runtime, pluggable `WasmRuntime`
//! abstraction (designed for Pure-Rust MIT/Apache-2.0 `wasmi` interpreter execution, iOS W^X-safe,
//! zero JIT / zero `wasmtime`), optional `adblock` filtering, DOM/ARIA semantic graph, recursive
//! Merkle diffing, Set-of-Mark overlays, and structured compatibility diagnostics.
//!
//! # Example
//!
//! ```rust
//! use web_engine::{AriaRole, PureRustWebEngine, WebEngineBackend};
//!
//! let mut engine = PureRustWebEngine::new();
//! engine.load_html(
//!     "https://example.org",
//!     r#"<html><body>
//!         <button style="width: 140px; height: 40px;">Continue</button>
//!         <a href="/docs">Docs</a>
//!     </body></html>"#,
//! );
//!
//! let overlay = engine.capture_set_of_mark(1280, 720);
//! assert_eq!(overlay.items.len(), 2);
//! assert!(overlay
//!     .items
//!     .iter()
//!     .any(|item| item.role == AriaRole::Button && item.label == "Continue"));
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod adblock;
pub mod backend;
pub mod capture;
pub mod diagnostics;
pub mod dom;
pub mod js;
pub mod layout;
pub mod net;
pub mod recorder;
pub mod render;
pub mod semantic;
pub(crate) mod style_rules;
pub mod translation;
pub mod wasm;

#[cfg(feature = "adblock")]
pub use adblock::AdblockContentBlocker;
pub use adblock::{BlockDecision, ContentBlocker, NoopContentBlocker};
pub use backend::{
    AsyncMockWebEngine, AsyncMockWebEngineFactory, AsyncPureRustWebEngine,
    AsyncPureRustWebEngineFactory, AsyncWebEngineBackend, BlockingOffloadPool, BlockingSpawner,
    BoxFuture, DEFAULT_MAX_SUBRESOURCE_BYTES, DEFAULT_MAX_SUBRESOURCES,
    DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES, DomMutation, EngineError, EngineNavigationPolicy,
    EngineStateSnapshot, FetchedImageAsset, FetchedSubresourceBundle, InMemoryMutationJournal,
    MAX_ENGINE_SNAPSHOT_BYTES, MAX_ENGINE_SNAPSHOT_COOKIES, MAX_ENGINE_SNAPSHOT_HTML_BYTES,
    MockWebEngine, MutationJournal, PreparedDocument, PureRustWebEngine, SetOfMarkItem,
    SetOfMarkOverlay, SubresourceBudget, SubresourceKind, SyncToAsyncEngine, WasmExecutionResult,
    WebEngineBackend, WebEngineError, WebEngineFactory, default_blocking_pool,
};
pub use capture::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureError, CaptureQuality,
    GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest, HumanZoomRegion,
    MAX_CAPTURE_DIMENSION, MAX_CAPTURE_TOTAL_PIXELS, MAX_CAPTURE_ZOOM_SCALE,
    MIN_CAPTURE_ZOOM_SCALE, PixelCropRect, ResolvedCaptureGeometry, ViewportOrientation,
    crop_and_zoom_rgba, render_granular_screenshot, render_granular_screenshot_with_scroll,
};
pub use diagnostics::{
    CompatibilityAnalyzer, CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory,
};
pub use dom::{
    ComputedStyle, CssDisplay, CssPosition, CssRule, CssTextAlign, CssWhiteSpace,
    DEFAULT_ROOT_FONT_SIZE_PX, DocumentResources, DomDocument, DomNode, DomNodeData, DomNodeId,
    ElementData, ImageResource, MAX_MEDIA_CSS_BYTES, MAX_MEDIA_NESTING_DEPTH,
    MAX_MEDIA_QUERY_CLAUSES, MAX_MEDIA_QUERY_LENGTH, MediaOrientation, MediaQueryContext,
    NodeVisualStyle, PreferredColorScheme, PreferredContrast, PreferredReducedMotion,
    ScriptResource, StylesheetResource, evaluate_media_query_list, is_element_hidden,
    parse_stylesheet_for_media,
};
#[cfg(feature = "js")]
pub use js::{BoaJsRuntime, SubprocessJsRuntime, SubprocessJsWorkerConfig, run_js_worker_stdio};
pub use js::{DisabledJsRuntime, JsExecutionLimits, JsPageContext, JsRuntime};
pub use layout::{LayoutBoundsMap, LayoutViewport, compute_layout, compute_layout_with_scale};
pub use net::{
    CookieJar, CookieJarSnapshot, CookieJarSnapshotEntry, DEFAULT_ACCEPT_LANGUAGE,
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_COOKIE_BYTES, DEFAULT_MAX_COOKIES,
    DEFAULT_MAX_HEADER_BYTES, DEFAULT_MAX_HEADER_COUNT, DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_REQUEST_BODY_BYTES, DEFAULT_MAX_RESPONSE_BODY_BYTES, DEFAULT_READ_TIMEOUT,
    DEFAULT_USER_AGENT, DEFAULT_WRITE_TIMEOUT, DisabledHttpFetcher, FetchedPageMetadata,
    HttpFetchError, HttpFetchLimits, HttpFetcher, HttpMethod, HttpRequest, HttpResponse,
    HttpResponseMetadata, InMemoryHttpFetcher, PureRustHttpFetcher, SameSite, SharedPrivacySignals,
    StoredCookie, origin_robots_txt_url, redact_url_for_error,
};
#[cfg(feature = "net")]
pub use net::{build_pure_rust_tls_config, default_pure_rust_crypto_provider};
pub use recorder::{
    CaptureOutcome, DEFAULT_MAX_RECORDING_BYTES, DEFAULT_MAX_RECORDING_DURATION_MS,
    DEFAULT_MAX_RECORDING_FRAMES, DEFAULT_RECORDING_FPS, HARD_MAX_RECORDING_BYTES,
    HARD_MAX_RECORDING_FRAMES, MAX_RECORDING_FPS, MIN_RECORDING_FPS, PFS_MAGIC, RecordedFrame,
    RecordingError, VideoContainerFormat, VideoRecordingConfig, ViewportRecorder,
    ViewportRecording,
};
#[cfg(feature = "gpu-vello")]
pub use render::GpuVelloRenderer;
#[cfg(feature = "vector-render")]
pub use render::paint_scene_vector;
pub use render::{
    AutoFallbackRenderer, CpuSoftwareRenderer, MAX_RENDER_DIMENSION, RenderMode, RenderedFrame,
    ScreenshotRenderer,
};
pub use semantic::{
    AriaLive, AriaRole, AriaStates, BoundingBox, DiffStats, FindInPageMatch, FindInPageOptions,
    FindInPageResult, MAX_FIND_MATCHES, MAX_FIND_QUERY_CHARS, NavigationLink, NodeId,
    NodeIdRegistry, SemanticDiff, SemanticGraph, SemanticNode, TokenBudgetFilter, VolatilityFilter,
    extract_semantic_graph_from_dom, sanitize_find_query,
};
pub use translation::{
    AgentTranslationOverride, AuthorizedAgentTranslationOverride, ByokLlmPageTranslator,
    ByokLlmTranslatorConfig, CallbackCredentialProvider, DEFAULT_LLM_MAX_TOKENS,
    DEFAULT_MAX_TRANSLATION_BYTES, DEFAULT_MAX_TRANSLATION_SEGMENTS, DEFAULT_PROVIDER_BATCH_SIZE,
    DEFAULT_TRANSLATION_CACHE_CAPACITY, DictionaryPageTranslator, FallbackPageTranslator,
    HttpTranslationApiConfig, HttpTranslationApiProvider, LlmApiProtocol, PageTranslator,
    PassthroughPageTranslator, ResolvedTranslationTarget, TranslatedPageResult, TranslatedSegment,
    TranslationApiFormat, TranslationAudience, TranslationCredentialProvider,
    TranslationOverrideProvenance, TranslationPolicy, TranslationSegment,
    TranslationTargetLanguage, WebPageTranslationEngine, ZeroizingHeaderCredential,
    ZeroizingSecret, sanitize_untrusted_text,
};
#[cfg(feature = "wasmi")]
pub use wasm::WasmiRuntime;
pub use wasm::{
    ValidatingWasmRuntime, WasiHostConfig, WasiModuleReport, WasmBinaryKind, WasmExecutionLimits,
    WasmExecutionReport, WasmRuntime, WasmRuntimeKind, detect_wasm_binary_kind,
};
