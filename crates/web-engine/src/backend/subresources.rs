//! Bounded two-phase Pure-Rust subresource loader and commit-time security validator.
//!
//! Fetches external `<link rel="stylesheet" href>`, `<script src>`, and `<img src>` assets off
//! the main thread against the post-redirect document `final_url`, enforcing
//! [`EngineNavigationPolicy`] (SSRF/private-network/HTTPS-downgrade protection),
//! [`ContentBlocker`], cooperative [`FetchCancellation`], and strict count/byte budgets.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::adblock::ContentBlocker;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};
use crate::dom::{DocumentResources, DomNodeId, ScriptResource, StylesheetResource};
use crate::net::{
    FetchCancellation, HttpFetchError, HttpFetcher, HttpResponse, ParsedHttpUrl,
    redact_url_for_error,
};

use super::policy::ValidatedTarget;
use super::{EngineError, EngineNavigationPolicy, push_diagnostic_dedup};

/// Maximum number of concurrent subresource fetch worker threads per navigation (`4`),
/// matching [`crate::net::pool::DEFAULT_MAX_IDLE_PER_KEY`].
pub(crate) const MAX_CONCURRENT_SUBRESOURCE_WORKERS: usize = 4;

/// Default maximum number of external subresources fetched per navigation (`32`).
pub const DEFAULT_MAX_SUBRESOURCES: usize = 32;

/// Default maximum payload size in bytes for any single subresource (`1 MiB`).
pub const DEFAULT_MAX_SUBRESOURCE_BYTES: usize = 1024 * 1024;

/// Default maximum aggregate payload bytes across all subresources in a single navigation (`4 MiB`).
pub const DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Category of external subresource fetched for a document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubresourceKind {
    /// External CSS stylesheet (`<link rel="stylesheet" href>`).
    Stylesheet,
    /// External classic JavaScript (`<script src>`).
    Script,
    /// Image asset (`<img src>`).
    Image,
}

impl SubresourceKind {
    /// Returns the content-blocker resource type token for this subresource kind.
    #[must_use]
    pub const fn adblock_request_type(self) -> &'static str {
        match self {
            Self::Stylesheet => "stylesheet",
            Self::Script => "script",
            Self::Image => "image",
        }
    }
}

/// Strict per-navigation resource budgets enforced by the two-phase subresource loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubresourceBudget {
    /// Maximum number of external subresources fetched per navigation.
    pub max_subresources: usize,
    /// Maximum payload size in bytes accepted for a single subresource.
    pub max_resource_bytes: usize,
    /// Maximum aggregate payload bytes accepted across all subresources in one navigation.
    pub max_total_bytes: usize,
}

impl Default for SubresourceBudget {
    fn default() -> Self {
        Self {
            max_subresources: DEFAULT_MAX_SUBRESOURCES,
            max_resource_bytes: DEFAULT_MAX_SUBRESOURCE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES,
        }
    }
}

/// Fetched image payload attached to a specific `<img>` [`DomNodeId`] in the committed document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedImageAsset {
    /// Arena node ID of the `<img>` element in [`crate::dom::DomDocument`].
    pub node_id: DomNodeId,
    /// Post-redirect validated canonical URL of the image.
    pub url: String,
    /// Optional HTTP `Content-Type` header reported by the server.
    pub content_type: Option<String>,
    /// Bounded raw image bytes fetched over the network.
    pub bytes: Vec<u8>,
    /// Intrinsic `(width, height)` pixel dimensions parsed from standard image headers when available.
    pub intrinsic_dimensions: Option<(u32, u32)>,
}

/// Bounded bundle of validated subresources fetched off the main thread for a document commit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedSubresourceBundle {
    /// External `<link rel="stylesheet">` payloads keyed by element [`DomNodeId`] -> `(final_url, css)`.
    pub stylesheets: BTreeMap<DomNodeId, (String, String)>,
    /// External `<script src>` payloads keyed by element [`DomNodeId`] -> `(final_url, js_source)`.
    pub scripts: BTreeMap<DomNodeId, (String, String)>,
    /// Fetched `<img src>` payloads keyed by element [`DomNodeId`].
    pub images: BTreeMap<DomNodeId, FetchedImageAsset>,
    /// Non-fatal diagnostics recorded for blocked, oversized, or budget-capped subresources.
    pub diagnostics: Vec<CompatibilityDiagnostic>,
    /// Total accepted subresource payload bytes across stylesheets, scripts, and images.
    pub total_bytes_fetched: usize,
    /// Number of subresources successfully fetched and accepted within budget.
    pub fetched_count: usize,
    /// Number of subresources skipped due to policy, adblock, transport errors, or budget limits.
    pub skipped_count: usize,
}

impl FetchedSubresourceBundle {
    /// Returns `true` when no external stylesheets, scripts, or images were fetched.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.stylesheets.is_empty() && self.scripts.is_empty() && self.images.is_empty()
    }
}

pub(super) fn validate_network_target(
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

fn is_https_downgrade(policy: &EngineNavigationPolicy, origin_url: &str, target_url: &str) -> bool {
    policy.block_https_downgrades
        && origin_url.len() >= 8
        && origin_url[..8].eq_ignore_ascii_case("https://")
        && target_url.len() >= 7
        && target_url[..7].eq_ignore_ascii_case("http://")
}

pub(super) fn validate_post_redirect_target(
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
    if is_https_downgrade(policy, requested_url, &validated_final_url) {
        return Err(EngineError::NavigationFailed {
            url: redact_url_for_error(&validated_final_url),
            reason: "HTTPS-to-HTTP downgrade redirect is blocked by navigation policy".to_owned(),
        });
    }
    Ok(validated_final_url)
}

pub(super) fn cancelled_navigation_error(url: &str) -> EngineError {
    let redacted_url = redact_url_for_error(url);
    EngineError::NavigationFailed {
        url: redacted_url.clone(),
        reason: HttpFetchError::Cancelled { redacted_url }.to_string(),
    }
}

fn has_non_network_scheme(raw: &str) -> bool {
    if let Some((scheme, _)) = raw.split_once(':')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !raw.starts_with('/')
    {
        return !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https");
    }
    false
}

fn record_subresource_diagnostic(
    diagnostics: &mut Vec<CompatibilityDiagnostic>,
    feature: impl Into<String>,
    message: impl Into<String>,
) {
    push_diagnostic_dedup(
        diagnostics,
        CompatibilityDiagnostic {
            category: WebFeatureCategory::LegacyWebApi,
            severity: CompatibilitySeverity::Warning,
            feature: feature.into(),
            message: message.into(),
        },
    );
}

struct PendingSubresource {
    kind: SubresourceKind,
    node_id: DomNodeId,
    raw_url: String,
}

struct UniqueSubresourceTask {
    kind: SubresourceKind,
    validated_url: String,
    node_ids: Vec<DomNodeId>,
}

enum FetchedTaskOutcome {
    NotFetched,
    Cancelled,
    TransportOrStatusError,
    RedirectRejected(String),
    ItemOversized {
        post_redirect_url: String,
    },
    Ready {
        post_redirect_url: String,
        response: Box<HttpResponse>,
    },
}

fn validate_subresource_url(
    policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_url: &str,
    target_url: &str,
    kind: SubresourceKind,
) -> Result<String, String> {
    let validated = match policy.validate_url(target_url) {
        Ok(ValidatedTarget::Network(net_url)) => net_url,
        Ok(ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. }) => {
            return Err("subresource URL must use http:// or https://".to_owned());
        }
        Err(err) => return Err(err.to_string()),
    };
    if is_https_downgrade(policy, document_url, &validated) {
        return Err("HTTPS-to-HTTP subresource downgrade blocked by navigation policy".to_owned());
    }
    if let Some(blocker) = content_blocker {
        let decision = blocker.check_request(&validated, document_url, kind.adblock_request_type());
        if decision.blocked {
            return Err(format!(
                "blocked by content blocker ({})",
                decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
            ));
        }
    }
    Ok(validated)
}

fn fetch_single_subresource_task(
    fetcher: &dyn HttpFetcher,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
    task: &UniqueSubresourceTask,
    cancellation: &FetchCancellation,
    budget: SubresourceBudget,
) -> FetchedTaskOutcome {
    if cancellation.is_cancelled() {
        return FetchedTaskOutcome::Cancelled;
    }

    let response = match fetcher.get_cancellable(&task.validated_url, cancellation) {
        Ok(resp) => resp,
        Err(HttpFetchError::Cancelled { .. }) => return FetchedTaskOutcome::Cancelled,
        Err(_) => {
            if cancellation.is_cancelled() {
                return FetchedTaskOutcome::Cancelled;
            }
            return FetchedTaskOutcome::TransportOrStatusError;
        }
    };
    if cancellation.is_cancelled() {
        return FetchedTaskOutcome::Cancelled;
    }

    // Validate post-redirect final URL against navigation policy, HTTPS downgrade, and adblock.
    let post_redirect_url = match validate_post_redirect_target(
        navigation_policy,
        &task.validated_url,
        &response.metadata.final_url,
    )
    .and_then(|final_u| {
        validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &final_u,
            task.kind,
        )
        .map_err(|reason| EngineError::NavigationFailed {
            url: redact_url_for_error(&final_u),
            reason,
        })
    }) {
        Ok(url) => url,
        Err(err) => return FetchedTaskOutcome::RedirectRejected(err.to_string()),
    };

    if !(200..300).contains(&response.metadata.status_code) {
        return FetchedTaskOutcome::TransportOrStatusError;
    }

    if response.body.len() > budget.max_resource_bytes {
        return FetchedTaskOutcome::ItemOversized { post_redirect_url };
    }

    FetchedTaskOutcome::Ready {
        post_redirect_url,
        response: Box::new(response),
    }
}

/// Fetches bounded external stylesheets, scripts, and images from an already-parsed
/// [`DocumentResources`] manifest against `document_final_url` off the main thread.
///
/// Deduplicates subresources by `(SubresourceKind, canonical_resolved_url)`, fetches unique
/// validated assets concurrently with a bounded 4-worker `std::thread::scope` pool, and enforces
/// `max_subresources`, `max_resource_bytes`, and `max_total_bytes` deterministically in original
/// document priority order (stylesheets, then scripts, then images).
pub(super) fn fetch_subresources_for_resources_cancellable(
    fetcher: &dyn HttpFetcher,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
    resources: &DocumentResources,
    cancellation: &FetchCancellation,
    budget: SubresourceBudget,
) -> Result<FetchedSubresourceBundle, EngineError> {
    let mut bundle = FetchedSubresourceBundle::default();
    if budget.max_subresources == 0 || budget.max_resource_bytes == 0 || budget.max_total_bytes == 0
    {
        return Ok(bundle);
    }

    if !resources.has_external_subresources() {
        return Ok(bundle);
    }

    let Ok(base_url) = ParsedHttpUrl::parse(document_final_url) else {
        return Ok(bundle);
    };

    // Queue external stylesheets first, then external scripts, then images, preserving document
    // order within each category.
    let mut pending = Vec::new();
    for sheet in &resources.stylesheets {
        if let StylesheetResource::External { node_id, href, .. } = sheet {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Stylesheet,
                node_id: *node_id,
                raw_url: href.clone(),
            });
        }
    }
    for script in &resources.scripts {
        if let ScriptResource::External { node_id, src } = script {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Script,
                node_id: *node_id,
                raw_url: src.clone(),
            });
        }
    }
    for img in &resources.images {
        pending.push(PendingSubresource {
            kind: SubresourceKind::Image,
            node_id: img.node_id,
            raw_url: img.src.clone(),
        });
    }

    // Validate and deduplicate pending subresources by `(SubresourceKind, canonical_resolved_url)`
    // before dispatching network requests so repeated URLs consume one fetch and one budget slot.
    let mut unique_tasks: Vec<UniqueSubresourceTask> = Vec::new();
    let mut dedup_index: HashMap<(SubresourceKind, String), usize> = HashMap::new();

    for item in pending {
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(document_final_url));
        }

        let trimmed = item.raw_url.trim();
        if trimmed.is_empty() || has_non_network_scheme(trimmed) {
            bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            continue;
        }

        let resolved = match base_url.resolve_redirect(trimmed) {
            Ok(parsed) => parsed.canonical_url,
            Err(_) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                continue;
            }
        };

        if let Some(&existing_idx) = dedup_index.get(&(item.kind, resolved.clone())) {
            unique_tasks[existing_idx].node_ids.push(item.node_id);
            continue;
        }

        let validated_url = match validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &resolved,
            item.kind,
        ) {
            Ok(url) => url,
            Err(reason) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    format!("subresource-blocked:{}", item.kind.adblock_request_type()),
                    format!(
                        "Subresource ({}) rejected before fetch: {reason}",
                        redact_url_for_error(&resolved)
                    ),
                );
                continue;
            }
        };

        if let Some(&existing_idx) = dedup_index.get(&(item.kind, validated_url.clone())) {
            unique_tasks[existing_idx].node_ids.push(item.node_id);
            continue;
        }

        let task_idx = unique_tasks.len();
        dedup_index.insert((item.kind, resolved), task_idx);
        dedup_index.insert((item.kind, validated_url.clone()), task_idx);
        unique_tasks.push(UniqueSubresourceTask {
            kind: item.kind,
            validated_url,
            node_ids: vec![item.node_id],
        });
    }

    if unique_tasks.is_empty() {
        return Ok(bundle);
    }

    // Fetch unique validated subresources concurrently using a bounded 4-worker `std::thread::scope`
    // pool reusing `HttpFetcher`'s keep-alive connection pool.
    let results: Vec<Mutex<FetchedTaskOutcome>> = (0..unique_tasks.len())
        .map(|_| Mutex::new(FetchedTaskOutcome::NotFetched))
        .collect();
    let next_idx = AtomicUsize::new(0);
    let accepted_ok_hint = AtomicUsize::new(0);
    let saw_cancelled = AtomicBool::new(false);

    let worker_count = unique_tasks.len().min(MAX_CONCURRENT_SUBRESOURCE_WORKERS);
    let run_worker = || {
        loop {
            if cancellation.is_cancelled() || saw_cancelled.load(Ordering::Acquire) {
                saw_cancelled.store(true, Ordering::Release);
                break;
            }
            if accepted_ok_hint.load(Ordering::Acquire) >= budget.max_subresources {
                break;
            }
            let idx = next_idx.fetch_add(1, Ordering::Relaxed);
            let Some(task) = unique_tasks.get(idx) else {
                break;
            };
            let outcome = fetch_single_subresource_task(
                fetcher,
                navigation_policy,
                content_blocker,
                document_final_url,
                task,
                cancellation,
                budget,
            );
            match &outcome {
                FetchedTaskOutcome::Cancelled => {
                    saw_cancelled.store(true, Ordering::Release);
                }
                FetchedTaskOutcome::Ready { response, .. }
                    if response.body.len() <= budget.max_total_bytes =>
                {
                    accepted_ok_hint.fetch_add(1, Ordering::AcqRel);
                }
                _ => {}
            }
            let mut slot = results[idx]
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = outcome;
            if saw_cancelled.load(Ordering::Acquire) {
                break;
            }
        }
    };

    if worker_count <= 1 {
        run_worker();
    } else {
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(run_worker);
            }
        });
    }

    if cancellation.is_cancelled() || saw_cancelled.load(Ordering::Acquire) {
        return Err(cancelled_navigation_error(document_final_url));
    }

    // Assemble results deterministically in original document priority order, enforcing
    // `max_subresources`, `max_resource_bytes`, and `max_total_bytes` once per unique asset.
    for (task, slot) in unique_tasks.into_iter().zip(results) {
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(document_final_url));
        }
        if bundle.fetched_count >= budget.max_subresources {
            bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            record_subresource_diagnostic(
                &mut bundle.diagnostics,
                "subresource-budget-count",
                format!(
                    "Subresource count budget ({}) reached; remaining external assets skipped.",
                    budget.max_subresources
                ),
            );
            continue;
        }

        let mut outcome = {
            let mut guard = slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::replace(&mut *guard, FetchedTaskOutcome::NotFetched)
        };

        if matches!(outcome, FetchedTaskOutcome::NotFetched) {
            outcome = fetch_single_subresource_task(
                fetcher,
                navigation_policy,
                content_blocker,
                document_final_url,
                &task,
                cancellation,
                budget,
            );
        }

        match outcome {
            FetchedTaskOutcome::Cancelled => {
                return Err(cancelled_navigation_error(document_final_url));
            }
            FetchedTaskOutcome::NotFetched | FetchedTaskOutcome::TransportOrStatusError => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            }
            FetchedTaskOutcome::RedirectRejected(err) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    format!(
                        "subresource-redirect-blocked:{}",
                        task.kind.adblock_request_type()
                    ),
                    format!("Subresource redirect rejected: {err}"),
                );
            }
            FetchedTaskOutcome::ItemOversized { post_redirect_url } => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    "subresource-budget-item-bytes",
                    format!(
                        "Subresource ({}) exceeded per-resource byte cap of {} bytes.",
                        redact_url_for_error(&post_redirect_url),
                        budget.max_resource_bytes
                    ),
                );
            }
            FetchedTaskOutcome::Ready {
                post_redirect_url,
                response,
            } => {
                let body_len = response.body.len();
                let next_total = bundle.total_bytes_fetched.saturating_add(body_len);
                if next_total > budget.max_total_bytes {
                    bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                    record_subresource_diagnostic(
                        &mut bundle.diagnostics,
                        "subresource-budget-total-bytes",
                        format!(
                            "Aggregate subresource byte budget ({} bytes) exceeded; skipping {}.",
                            budget.max_total_bytes,
                            redact_url_for_error(&post_redirect_url)
                        ),
                    );
                    continue;
                }

                bundle.total_bytes_fetched = next_total;
                bundle.fetched_count = bundle.fetched_count.saturating_add(1);
                match task.kind {
                    SubresourceKind::Stylesheet => {
                        let css = response.decode_body_text();
                        for node_id in task.node_ids {
                            bundle
                                .stylesheets
                                .insert(node_id, (post_redirect_url.clone(), css.clone()));
                        }
                    }
                    SubresourceKind::Script => {
                        let js = response.decode_body_text();
                        for node_id in task.node_ids {
                            bundle
                                .scripts
                                .insert(node_id, (post_redirect_url.clone(), js.clone()));
                        }
                    }
                    SubresourceKind::Image => {
                        let intrinsic_dimensions = sniff_image_dimensions(&response.body);
                        let content_type = response.metadata.content_type;
                        let bytes = response.body;
                        for node_id in task.node_ids {
                            bundle.images.insert(
                                node_id,
                                FetchedImageAsset {
                                    node_id,
                                    url: post_redirect_url.clone(),
                                    content_type: content_type.clone(),
                                    bytes: bytes.clone(),
                                    intrinsic_dimensions,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(bundle)
}

/// Defense-in-depth re-validation of a [`FetchedSubresourceBundle`] on commit against the active
/// [`EngineNavigationPolicy`] and optional [`ContentBlocker`], filtering out any disallowed items.
pub(super) fn filter_subresource_bundle_for_commit(
    bundle: FetchedSubresourceBundle,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
) -> FetchedSubresourceBundle {
    let mut filtered = FetchedSubresourceBundle {
        diagnostics: bundle.diagnostics,
        skipped_count: bundle.skipped_count,
        ..FetchedSubresourceBundle::default()
    };
    let mut counted_assets: HashSet<(SubresourceKind, String)> = HashSet::new();

    for (node_id, (url, css)) in bundle.stylesheets {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &url,
            SubresourceKind::Stylesheet,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Stylesheet, url.clone())) {
                filtered.total_bytes_fetched =
                    filtered.total_bytes_fetched.saturating_add(css.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.stylesheets.insert(node_id, (url, css));
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    for (node_id, (url, js)) in bundle.scripts {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &url,
            SubresourceKind::Script,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Script, url.clone())) {
                filtered.total_bytes_fetched =
                    filtered.total_bytes_fetched.saturating_add(js.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.scripts.insert(node_id, (url, js));
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    for (node_id, asset) in bundle.images {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &asset.url,
            SubresourceKind::Image,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Image, asset.url.clone())) {
                filtered.total_bytes_fetched = filtered
                    .total_bytes_fetched
                    .saturating_add(asset.bytes.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.images.insert(node_id, asset);
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    filtered
}

/// Pure-Rust zero-dependency image header sniffer extracting `(width, height)` for PNG, GIF,
/// BMP, JPEG (SOF0/SOF2), and WebP (`VP8`/`VP8L`/`VP8X`) payloads.
#[must_use]
pub(crate) fn sniff_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + IHDR chunk (width at 16..20, height at 20..24 big-endian).
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return (w > 0 && h > 0).then_some((w, h));
    }

    // GIF87a / GIF89a: width at 6..8, height at 8..10 little-endian.
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let w = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        let h = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        return (w > 0 && h > 0).then_some((w, h));
    }

    // BMP: "BM" + DIB header width at 18..22, height at 22..26 little-endian.
    if bytes.len() >= 26 && bytes.starts_with(b"BM") {
        let w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
        let h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
        return (w > 0 && h > 0).then_some((w, h));
    }

    // WebP: RIFF....WEBP
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        if &bytes[12..16] == b"VP8X" {
            let w = 1
                + (u32::from(bytes[24])
                    | (u32::from(bytes[25]) << 8)
                    | (u32::from(bytes[26]) << 16));
            let h = 1
                + (u32::from(bytes[27])
                    | (u32::from(bytes[28]) << 8)
                    | (u32::from(bytes[29]) << 16));
            return (w > 0 && h > 0).then_some((w, h));
        }
        if &bytes[12..16] == b"VP8 " && bytes[23..26] == [0x9D, 0x01, 0x2A] {
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF);
            return (w > 0 && h > 0).then_some((w, h));
        }
        if &bytes[12..16] == b"VP8L" && bytes[20] == 0x2F {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            return (w > 0 && h > 0).then_some((w, h));
        }
    }

    // JPEG: SOI (FF D8) followed by bounded marker scan for SOF0/SOF1/SOF2.
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut idx = 2usize;
        let max_scan = bytes.len().min(65_536);
        while idx + 4 <= max_scan {
            if bytes[idx] != 0xFF {
                idx += 1;
                continue;
            }
            while idx < max_scan && bytes[idx] == 0xFF {
                idx += 1;
            }
            if idx >= max_scan {
                break;
            }
            let marker = bytes[idx];
            idx += 1;
            if matches!(marker, 0xD9 | 0xDA) {
                break;
            }
            if idx + 2 > max_scan {
                break;
            }
            let seg_len = usize::from(u16::from_be_bytes([bytes[idx], bytes[idx + 1]]));
            if seg_len < 2 || idx + seg_len > max_scan {
                break;
            }
            if matches!(marker, 0xC0..=0xC2) && seg_len >= 7 {
                let h = u32::from(u16::from_be_bytes([bytes[idx + 3], bytes[idx + 4]]));
                let w = u32::from(u16::from_be_bytes([bytes[idx + 5], bytes[idx + 6]]));
                return (w > 0 && h > 0).then_some((w, h));
            }
            idx += seg_len;
        }
    }

    None
}
