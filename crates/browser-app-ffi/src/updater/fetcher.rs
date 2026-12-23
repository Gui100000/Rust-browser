//! Dedicated, cookie-free Pure-Rust HTTP fetcher configuration and thread-local test override
//! for isolated FFI updater manifest, signature, and APK downloads.

#[cfg(all(test, feature = "updater"))]
use std::cell::RefCell;
#[cfg(all(test, feature = "updater"))]
use std::sync::Arc;
#[cfg(feature = "updater")]
use std::time::Duration;

#[cfg(feature = "updater")]
use browser_app::{
    EngineNavigationPolicy, HttpFetchError, HttpFetchLimits, HttpFetcher, HttpRequest,
    HttpResponse, PureRustHttpFetcher,
};
#[cfg(feature = "updater")]
use browser_core::{MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES};

/// Maximum permitted byte length for a downloaded update artifact (256 MiB).
pub(crate) const MAX_UPDATE_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

/// Socket read timeout configured for isolated FFI updater artifact downloads (120 seconds),
/// matching desktop `UpdaterHttpFetcher`.
#[cfg(feature = "updater")]
pub(crate) const UPDATER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Returns the strict HTTPS-only [`EngineNavigationPolicy`] used by the isolated FFI updater.
///
/// Enforces `https_only(true)`, restricts `allowed_schemes` to `["https"]`, disallows
/// `about:blank`, and preserves fail-closed `block_private_networks` and
/// `block_https_downgrades` invariants.
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_https_navigation_policy() -> EngineNavigationPolicy {
    let mut policy = EngineNavigationPolicy::default().with_https_only(true);
    policy.allowed_schemes = vec!["https".to_owned()];
    policy.allow_about_blank = false;
    policy
}

/// Returns tight [`HttpFetchLimits`] for `update-manifest.json` fetches (256 KiB).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_manifest_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_MANIFEST_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Returns tight [`HttpFetchLimits`] for `update-manifest.json.sig` fetches (16 KiB).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_signature_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_SIGNATURE_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Returns dedicated [`HttpFetchLimits`] for remote update APK artifact downloads (256 MiB / 120s).
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn updater_artifact_http_limits() -> HttpFetchLimits {
    HttpFetchLimits {
        max_body_bytes: MAX_UPDATE_ARTIFACT_BYTES as usize,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..HttpFetchLimits::default()
    }
}

/// Constructs an isolated, cookie-free HTTPS-only [`PureRustHttpFetcher`] with custom `limits`.
#[cfg(feature = "updater")]
#[must_use]
pub(crate) fn build_updater_http_fetcher_with_limits(
    limits: HttpFetchLimits,
) -> PureRustHttpFetcher {
    PureRustHttpFetcher::new()
        .with_navigation_policy(updater_https_navigation_policy())
        .with_limits(limits)
}

/// Dedicated, cookie-free Pure-Rust HTTP fetcher for FFI updater manifest, signature, and APK
/// downloads. Never borrows the browsing session's shared `CookieJar` or navigation limits.
#[cfg(feature = "updater")]
pub(crate) struct FfiUpdaterHttpFetcher {
    pub(crate) manifest: PureRustHttpFetcher,
    pub(crate) signature: PureRustHttpFetcher,
    pub(crate) artifact: PureRustHttpFetcher,
}

#[cfg(feature = "updater")]
impl FfiUpdaterHttpFetcher {
    /// Creates a fresh isolated updater fetcher pair for manifest/signature JSON and APK downloads.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            manifest: build_updater_http_fetcher_with_limits(updater_manifest_http_limits()),
            signature: build_updater_http_fetcher_with_limits(updater_signature_http_limits()),
            artifact: build_updater_http_fetcher_with_limits(updater_artifact_http_limits()),
        }
    }

    /// Selects the appropriately bounded fetcher based on the target resource path.
    #[must_use]
    pub(crate) fn select_fetcher(&self, request: &HttpRequest) -> &PureRustHttpFetcher {
        if request.url.ends_with(".sig") {
            &self.signature
        } else if request.url.ends_with(".json") {
            &self.manifest
        } else {
            &self.artifact
        }
    }
}

#[cfg(feature = "updater")]
impl HttpFetcher for FfiUpdaterHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.select_fetcher(request).fetch(request)
    }
}

#[cfg(all(test, feature = "updater"))]
thread_local! {
    static TEST_UPDATER_FETCHER_OVERRIDE: RefCell<Option<Arc<dyn HttpFetcher>>> =
        const { RefCell::new(None) };
}

#[cfg(all(test, feature = "updater"))]
pub(crate) struct ScopedTestUpdaterFetcher {
    previous: Option<Arc<dyn HttpFetcher>>,
}

#[cfg(all(test, feature = "updater"))]
impl Drop for ScopedTestUpdaterFetcher {
    fn drop(&mut self) {
        TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| {
            *slot.borrow_mut() = self.previous.take();
        });
    }
}

/// Installs a thread-local updater [`HttpFetcher`] override for offline C-ABI unit tests.
#[cfg(all(test, feature = "updater"))]
pub(crate) fn install_test_updater_fetcher(
    fetcher: Arc<dyn HttpFetcher>,
) -> ScopedTestUpdaterFetcher {
    let previous = TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| slot.borrow_mut().replace(fetcher));
    ScopedTestUpdaterFetcher { previous }
}

/// Executes `op` against the dedicated isolated [`FfiUpdaterHttpFetcher`] (or the thread-local
/// test override when installed in unit tests).
#[cfg(feature = "updater")]
pub(crate) fn with_isolated_updater_fetcher<T>(op: impl FnOnce(&dyn HttpFetcher) -> T) -> T {
    #[cfg(test)]
    if let Some(override_fetcher) =
        TEST_UPDATER_FETCHER_OVERRIDE.with(|slot| slot.borrow().as_ref().map(Arc::clone))
    {
        return op(override_fetcher.as_ref());
    }
    let isolated_fetcher = FfiUpdaterHttpFetcher::new();
    op(&isolated_fetcher)
}
