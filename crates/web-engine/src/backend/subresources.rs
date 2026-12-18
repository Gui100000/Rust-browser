//! Bounded two-phase Pure-Rust subresource loader and commit-time security validator.
//!
//! Fetches external `<link rel="stylesheet" href>`, `<script src>`, and `<img src>` assets off
//! the main thread against the post-redirect document `final_url`, enforcing
//! [`EngineNavigationPolicy`] (SSRF/private-network/HTTPS-downgrade protection),
//! [`ContentBlocker`], cooperative [`FetchCancellation`], and strict count/byte budgets.

use std::collections::BTreeMap;

use crate::adblock::ContentBlocker;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};
use crate::dom::{DomDocument, DomNodeId, ScriptResource, StylesheetResource};
use crate::js::JsPageContext;
use crate::net::{
    FetchCancellation, FetchedPageMetadata, HttpFetchError, HttpFetcher, ParsedHttpUrl,
    redact_url_for_error,
};

use super::policy::ValidatedTarget;
use super::{EngineError, EngineNavigationPolicy, PureRustWebEngine, push_diagnostic_dedup};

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
    /// Arena node ID of the `<img>` element in [`DomDocument`].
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

/// Fetches bounded external stylesheets, scripts, and images discovered in `html` against
/// `document_final_url` off the main thread.
///
/// Validates every initial and post-redirect URL against `navigation_policy` and optional
/// `content_blocker`, respects cooperative `cancellation`, and enforces `budget` caps.
pub(super) fn fetch_subresources_cancellable(
    fetcher: &dyn HttpFetcher,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
    html: &str,
    cancellation: &FetchCancellation,
    budget: SubresourceBudget,
) -> Result<FetchedSubresourceBundle, EngineError> {
    let mut bundle = FetchedSubresourceBundle::default();
    if budget.max_subresources == 0 || budget.max_resource_bytes == 0 || budget.max_total_bytes == 0
    {
        return Ok(bundle);
    }

    let resources = DomDocument::discover_resources(html);
    if !resources.has_external_subresources() {
        return Ok(bundle);
    }

    let Ok(base_url) = ParsedHttpUrl::parse(document_final_url) else {
        return Ok(bundle);
    };

    // Queue external stylesheets first, then external scripts, then images, preserving document
    // order within each category.
    let mut pending = Vec::new();
    for sheet in resources.stylesheets {
        if let StylesheetResource::External { node_id, href, .. } = sheet {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Stylesheet,
                node_id,
                raw_url: href,
            });
        }
    }
    for script in resources.scripts {
        if let ScriptResource::External { node_id, src } = script {
            pending.push(PendingSubresource {
                kind: SubresourceKind::Script,
                node_id,
                raw_url: src,
            });
        }
    }
    for img in resources.images {
        pending.push(PendingSubresource {
            kind: SubresourceKind::Image,
            node_id: img.node_id,
            raw_url: img.src,
        });
    }

    for item in pending {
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

        let response = match fetcher.get_cancellable(&validated_url, cancellation) {
            Ok(resp) => resp,
            Err(HttpFetchError::Cancelled { .. }) => {
                return Err(cancelled_navigation_error(document_final_url));
            }
            Err(_) => {
                if cancellation.is_cancelled() {
                    return Err(cancelled_navigation_error(document_final_url));
                }
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                continue;
            }
        };
        if cancellation.is_cancelled() {
            return Err(cancelled_navigation_error(document_final_url));
        }

        // Validate post-redirect final URL against navigation policy, HTTPS downgrade, and adblock.
        let post_redirect_url = match validate_post_redirect_target(
            navigation_policy,
            &validated_url,
            &response.metadata.final_url,
        )
        .and_then(|final_u| {
            validate_subresource_url(
                navigation_policy,
                content_blocker,
                document_final_url,
                &final_u,
                item.kind,
            )
            .map_err(|reason| EngineError::NavigationFailed {
                url: redact_url_for_error(&final_u),
                reason,
            })
        }) {
            Ok(url) => url,
            Err(err) => {
                bundle.skipped_count = bundle.skipped_count.saturating_add(1);
                record_subresource_diagnostic(
                    &mut bundle.diagnostics,
                    format!(
                        "subresource-redirect-blocked:{}",
                        item.kind.adblock_request_type()
                    ),
                    format!("Subresource redirect rejected: {err}"),
                );
                continue;
            }
        };

        if !(200..300).contains(&response.metadata.status_code) {
            bundle.skipped_count = bundle.skipped_count.saturating_add(1);
            continue;
        }

        let body_len = response.body.len();
        if body_len > budget.max_resource_bytes {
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
            continue;
        }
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
        match item.kind {
            SubresourceKind::Stylesheet => {
                let css = response.decode_body_text();
                bundle
                    .stylesheets
                    .insert(item.node_id, (post_redirect_url, css));
            }
            SubresourceKind::Script => {
                let js = response.decode_body_text();
                bundle.scripts.insert(item.node_id, (post_redirect_url, js));
            }
            SubresourceKind::Image => {
                let intrinsic_dimensions = sniff_image_dimensions(&response.body);
                bundle.images.insert(
                    item.node_id,
                    FetchedImageAsset {
                        node_id: item.node_id,
                        url: post_redirect_url,
                        content_type: response.metadata.content_type,
                        bytes: response.body,
                        intrinsic_dimensions,
                    },
                );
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
            filtered.total_bytes_fetched = filtered.total_bytes_fetched.saturating_add(css.len());
            filtered.fetched_count = filtered.fetched_count.saturating_add(1);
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
            filtered.total_bytes_fetched = filtered.total_bytes_fetched.saturating_add(js.len());
            filtered.fetched_count = filtered.fetched_count.saturating_add(1);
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
            filtered.total_bytes_fetched = filtered
                .total_bytes_fetched
                .saturating_add(asset.bytes.len());
            filtered.fetched_count = filtered.fetched_count.saturating_add(1);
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

impl PureRustWebEngine {
    /// Executes the remote HTTP/HTTPS document fetch, best-effort origin `robots.txt` lookup,
    /// and bounded subresource fetch stage off the main thread without mutating engine DOM state.
    pub fn fetch_remote_document_with_subresources_cancellable(
        fetcher: &dyn HttpFetcher,
        navigation_policy: &EngineNavigationPolicy,
        content_blocker: Option<&dyn ContentBlocker>,
        url: &str,
        cancellation: &FetchCancellation,
        budget: SubresourceBudget,
    ) -> Result<(String, FetchedPageMetadata, FetchedSubresourceBundle), EngineError> {
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            navigation_policy,
            url,
            cancellation,
            None,
        )?;
        let subresources = fetch_subresources_cancellable(
            fetcher,
            navigation_policy,
            content_blocker,
            &page_metadata.response.final_url,
            &html,
            cancellation,
            budget,
        )?;
        Ok((html, page_metadata, subresources))
    }

    /// Commits a previously fetched HTML document, [`FetchedPageMetadata`], and
    /// [`FetchedSubresourceBundle`] onto this engine on the main thread after validating
    /// post-redirect navigation policy and content-blocker rules.
    pub fn commit_fetched_page_with_subresources(
        &mut self,
        requested_url: &str,
        html: &str,
        page_metadata: FetchedPageMetadata,
        subresources: FetchedSubresourceBundle,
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
        let active_blocker = self
            .adblock_enabled
            .then_some(self.content_blocker.as_ref());
        let validated_subresources = filter_subresource_bundle_for_commit(
            subresources,
            &self.navigation_policy,
            active_blocker,
            &validated_final_url,
        );
        self.load_html_with_subresources(
            &page_metadata.response.final_url,
            html,
            validated_subresources,
        );
        self.last_page_metadata = Some(page_metadata.clone());
        Ok(page_metadata)
    }

    /// Fetches `url` via the configured [`HttpFetcher`], loads the HTML response and bounded
    /// subresources through the full `html5ever` + CSS `@media` + `taffy` + `JsRuntime` +
    /// [`crate::semantic::SemanticGraph`] pipeline, and surfaces [`FetchedPageMetadata`].
    pub fn fetch_and_load_url(&mut self, url: &str) -> Result<FetchedPageMetadata, EngineError> {
        let validated_url = self.check_remote_document_url(url)?;
        let Some(fetcher) = self.http_fetcher.as_deref() else {
            return Err(EngineError::NavigationFailed {
                url: redact_url_for_error(&validated_url),
                reason: "no HttpFetcher configured on PureRustWebEngine".to_owned(),
            });
        };
        let cancellation = FetchCancellation::new();
        let (html, page_metadata) = Self::fetch_remote_document_cancellable_inner(
            fetcher,
            &self.navigation_policy,
            &validated_url,
            &cancellation,
            Some(&mut self.robots_txt_cache),
        )?;
        let active_blocker = self
            .adblock_enabled
            .then_some(self.content_blocker.as_ref());
        let subresources = fetch_subresources_cancellable(
            fetcher,
            &self.navigation_policy,
            active_blocker,
            &page_metadata.response.final_url,
            &html,
            &cancellation,
            self.subresource_budget,
        )?;
        self.commit_fetched_page_with_subresources(
            &validated_url,
            &html,
            page_metadata,
            subresources,
        )
    }

    pub(super) fn execute_document_scripts_best_effort(
        &mut self,
        external_scripts: &BTreeMap<DomNodeId, (String, String)>,
    ) {
        let mut ordered_scripts: Vec<(String, String)> = Vec::new();
        for (idx, entry) in self.dom.resources.scripts.iter().enumerate() {
            match entry {
                ScriptResource::Inline { source, .. } => {
                    if !source.trim().is_empty() {
                        ordered_scripts.push((format!("inline-script[{idx}]"), source.clone()));
                    }
                }
                ScriptResource::External { node_id, .. } => {
                    if let Some((_, source)) = external_scripts.get(node_id)
                        && !source.trim().is_empty()
                    {
                        ordered_scripts.push((format!("external-script[{idx}]"), source.clone()));
                    }
                }
            }
        }
        if ordered_scripts.is_empty() {
            return;
        }
        let ctx = JsPageContext {
            url: self.url.clone(),
            title: self.graph.title.clone(),
        };
        for (label, script) in &ordered_scripts {
            if let Err(err) =
                self.js_runtime
                    .eval_with_journal(script, &ctx, &mut self.mutation_journal)
            {
                let diag = CompatibilityDiagnostic {
                    category: WebFeatureCategory::LegacyWebApi,
                    severity: CompatibilitySeverity::Warning,
                    feature: label.clone(),
                    message: format!("Non-fatal script error ignored during page load: {err}"),
                };
                push_diagnostic_dedup(&mut self.diagnostics, diag);
            }
        }
        let _ = self.flush_mutations();
    }
}
