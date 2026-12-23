//! Bounded two-phase Pure-Rust subresource loader and commit-time security validator.
//!
//! Fetches external `<link rel="stylesheet" href>`, `<script src>`, and `<img src>` assets off
//! the main thread against the post-redirect document `final_url`, enforcing
//! [`crate::backend::EngineNavigationPolicy`] (SSRF/private-network/HTTPS-downgrade protection),
//! [`crate::adblock::ContentBlocker`], cooperative [`crate::net::FetchCancellation`], and strict
//! count/byte budgets.

mod fetch;
mod images;
mod policy;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use crate::diagnostics::CompatibilityDiagnostic;
use crate::dom::DomNodeId;

pub(super) use self::fetch::fetch_subresources_for_resources_cancellable;
pub(crate) use self::images::sniff_image_dimensions;
pub(super) use self::policy::{
    cancelled_navigation_error, filter_subresource_bundle_for_commit, validate_network_target,
    validate_post_redirect_target,
};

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
