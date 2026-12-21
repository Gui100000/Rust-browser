//! Remote HTTPS update manifest, signature, and verified artifact fetchers.

#[cfg(all(feature = "updater", feature = "net"))]
use std::path::Path;
#[cfg(all(feature = "updater", feature = "net"))]
use std::time::Duration;

#[cfg(all(feature = "updater", feature = "net"))]
use browser_app::{
    ExperimentalTlsOptIn, TlsBuildChannel, TlsProviderProfile, evaluate_live_tls_guard,
};
#[cfg(all(feature = "updater", feature = "net"))]
use browser_core::{
    UpdateCheckOutcome, UpdateKeyRing, VerifiedUpdate, checked_current_utc_timestamp_ms,
    parse_and_verify_manifest, validate_https_update_url,
};

#[cfg(all(feature = "updater", feature = "net"))]
use super::swap::stage_and_swap_binary;
#[cfg(all(feature = "updater", feature = "net"))]
use super::{APP_VERSION, CliUpdateChannel, current_target_triple};

/// Default GitHub Releases base URL for signed `update-manifest.json` payloads.
#[cfg(all(feature = "updater", feature = "net"))]
pub const DEFAULT_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/latest/download";

/// Default GitHub Pre-releases base URL for signed prerelease `update-manifest.json` payloads.
#[cfg(all(feature = "updater", feature = "net"))]
pub const DEFAULT_PRERELEASE_UPDATE_BASE_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/download/prerelease";

/// Maximum HTTP response body size allowed for updater artifact downloads (256 MiB).
#[cfg(all(feature = "updater", feature = "net"))]
pub const UPDATER_MAX_BODY_BYTES: usize = 256 * 1024 * 1024;

/// Socket read timeout configured for updater artifact downloads (120 seconds).
#[cfg(all(feature = "updater", feature = "net"))]
pub const UPDATER_READ_TIMEOUT: Duration = Duration::from_secs(120);

/// Returns the default signed manifest and signature URLs for `channel`.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub fn default_manifest_urls(channel: CliUpdateChannel) -> (String, String) {
    let base = match channel {
        CliUpdateChannel::Stable => DEFAULT_UPDATE_BASE_URL,
        CliUpdateChannel::Prerelease => DEFAULT_PRERELEASE_UPDATE_BASE_URL,
    };
    (
        format!("{base}/update-manifest.json"),
        format!("{base}/update-manifest.json.sig"),
    )
}

/// Returns the strict HTTPS-only [`web_engine::EngineNavigationPolicy`] used by the self-updater.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_https_navigation_policy() -> web_engine::EngineNavigationPolicy {
    let mut policy = web_engine::EngineNavigationPolicy::default().with_https_only(true);
    policy.allowed_schemes = vec!["https".to_owned()];
    policy.allow_about_blank = false;
    policy
}

/// Returns tight [`web_engine::HttpFetchLimits`] for `update-manifest.json` fetches (256 KiB).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_manifest_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: browser_core::MAX_UPDATE_MANIFEST_BYTES,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Returns tight [`web_engine::HttpFetchLimits`] for `update-manifest.json.sig` fetches (16 KiB).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_signature_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: browser_core::MAX_UPDATE_SIGNATURE_BYTES,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Returns dedicated [`web_engine::HttpFetchLimits`] for remote update artifact downloads (256 MiB / 120s).
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn updater_http_limits() -> web_engine::HttpFetchLimits {
    web_engine::HttpFetchLimits {
        max_body_bytes: UPDATER_MAX_BODY_BYTES,
        read_timeout: UPDATER_READ_TIMEOUT,
        ..web_engine::HttpFetchLimits::default()
    }
}

/// Constructs an HTTPS-only [`web_engine::PureRustHttpFetcher`] with custom `limits`.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn build_updater_http_fetcher_with_limits(
    limits: web_engine::HttpFetchLimits,
) -> web_engine::PureRustHttpFetcher {
    web_engine::PureRustHttpFetcher::new()
        .with_navigation_policy(updater_https_navigation_policy())
        .with_limits(limits)
}

/// Constructs the HTTPS-only [`web_engine::PureRustHttpFetcher`] for verified artifact downloads.
#[cfg(all(feature = "updater", feature = "net"))]
#[must_use]
pub(crate) fn build_updater_http_fetcher() -> web_engine::PureRustHttpFetcher {
    build_updater_http_fetcher_with_limits(updater_http_limits())
}

#[cfg(all(feature = "updater", feature = "net"))]
pub(super) struct UpdaterHttpFetcher {
    pub(super) manifest: web_engine::PureRustHttpFetcher,
    pub(super) signature: web_engine::PureRustHttpFetcher,
    pub(super) artifact: web_engine::PureRustHttpFetcher,
}

#[cfg(all(feature = "updater", feature = "net"))]
impl UpdaterHttpFetcher {
    pub(super) fn try_new(experimental_tls_opt_in: bool) -> Result<Self, String> {
        let opt_in = ExperimentalTlsOptIn::new(
            TlsProviderProfile::PureRustRustCryptoExperimental,
            experimental_tls_opt_in,
        );
        evaluate_live_tls_guard(TlsBuildChannel::current(), opt_in)
            .map_err(|err| err.to_string())?;
        Ok(Self {
            manifest: build_updater_http_fetcher_with_limits(updater_manifest_http_limits()),
            signature: build_updater_http_fetcher_with_limits(updater_signature_http_limits()),
            artifact: build_updater_http_fetcher(),
        })
    }

    pub(super) fn select_fetcher(
        &self,
        request: &web_engine::HttpRequest,
    ) -> &web_engine::PureRustHttpFetcher {
        if request.url.ends_with(".sig") {
            &self.signature
        } else if request.url.ends_with(".json") {
            &self.manifest
        } else {
            &self.artifact
        }
    }
}

#[cfg(all(feature = "updater", feature = "net"))]
impl web_engine::HttpFetcher for UpdaterHttpFetcher {
    fn fetch(
        &self,
        request: &web_engine::HttpRequest,
    ) -> Result<web_engine::HttpResponse, web_engine::HttpFetchError> {
        self.select_fetcher(request).fetch(request)
    }

    fn fetch_cancellable(
        &self,
        request: &web_engine::HttpRequest,
        cancellation: &web_engine::net::FetchCancellation,
    ) -> Result<web_engine::HttpResponse, web_engine::HttpFetchError> {
        self.select_fetcher(request)
            .fetch_cancellable(request, cancellation)
    }
}

/// Checks for an update using an injected [`web_engine::HttpFetcher`] and [`UpdateKeyRing`].
#[cfg(all(feature = "updater", feature = "net"))]
pub fn check_remote_update_with_fetcher(
    channel: CliUpdateChannel,
    fetcher: &dyn web_engine::HttpFetcher,
    key_ring: &UpdateKeyRing,
) -> Result<UpdateCheckOutcome, String> {
    use web_engine::HttpRequest;

    let (manifest_url, sig_url) = default_manifest_urls(channel);
    validate_https_update_url(&manifest_url).map_err(|err| err.to_string())?;
    validate_https_update_url(&sig_url).map_err(|err| err.to_string())?;

    let manifest_resp = fetcher
        .fetch(&HttpRequest::get(&manifest_url))
        .map_err(|err| format!("failed to fetch update manifest from '{manifest_url}': {err}"))?;
    validate_https_update_url(&manifest_resp.metadata.final_url)
        .map_err(|err| format!("update manifest redirect target rejected: {err}"))?;
    if manifest_resp.metadata.status_code != 200 {
        return Err(format!(
            "update manifest request failed with HTTP status {}",
            manifest_resp.metadata.status_code
        ));
    }
    if manifest_resp.body.len() > browser_core::MAX_UPDATE_MANIFEST_BYTES {
        return Err(format!(
            "update manifest response exceeded maximum allowed size of {} bytes",
            browser_core::MAX_UPDATE_MANIFEST_BYTES
        ));
    }

    let sig_resp = fetcher
        .fetch(&HttpRequest::get(&sig_url))
        .map_err(|err| format!("failed to fetch update signature from '{sig_url}': {err}"))?;
    validate_https_update_url(&sig_resp.metadata.final_url)
        .map_err(|err| format!("update signature redirect target rejected: {err}"))?;
    if sig_resp.metadata.status_code != 200 {
        return Err(format!(
            "update signature request failed with HTTP status {}",
            sig_resp.metadata.status_code
        ));
    }
    if sig_resp.body.len() > browser_core::MAX_UPDATE_SIGNATURE_BYTES {
        return Err(format!(
            "update signature response exceeded maximum allowed size of {} bytes",
            browser_core::MAX_UPDATE_SIGNATURE_BYTES
        ));
    }

    let now_utc_ms = checked_current_utc_timestamp_ms().map_err(|err| err.to_string())?;
    parse_and_verify_manifest(
        &manifest_resp.body,
        &sig_resp.body,
        key_ring,
        channel.to_core_channel(),
        APP_VERSION,
        current_target_triple(),
        now_utc_ms,
    )
    .map_err(|err| err.to_string())
}

#[cfg(all(feature = "updater", feature = "net"))]
pub(crate) fn download_verified_artifact_with_fetcher(
    verified: &VerifiedUpdate,
    fetcher: &dyn web_engine::HttpFetcher,
) -> Result<Vec<u8>, String> {
    use web_engine::HttpRequest;

    validate_https_update_url(&verified.artifact.url).map_err(|err| err.to_string())?;
    let artifact_resp = fetcher
        .fetch(&HttpRequest::get(&verified.artifact.url))
        .map_err(|err| {
            format!(
                "failed to download verified update artifact from '{}': {err}",
                verified.artifact.url
            )
        })?;
    validate_https_update_url(&artifact_resp.metadata.final_url)
        .map_err(|err| format!("update artifact redirect target rejected: {err}"))?;
    if artifact_resp.metadata.status_code != 200 {
        return Err(format!(
            "update artifact download failed with HTTP status {}",
            artifact_resp.metadata.status_code
        ));
    }
    Ok(artifact_resp.body)
}

/// Checks for an update against the remote signed manifest over Pure-Rust HTTPS after enforcing
/// the ADR 0005 fail-closed runtime TLS guard.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn check_remote_update(
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<UpdateCheckOutcome, String> {
    let fetcher = UpdaterHttpFetcher::try_new(experimental_tls_opt_in)?;
    let key_ring = UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?;
    check_remote_update_with_fetcher(channel, &fetcher, &key_ring)
}

/// Downloads, verifies, stages, and atomically swaps `target_exe` using an injected
/// [`web_engine::HttpFetcher`] and [`UpdateKeyRing`].
#[cfg(all(feature = "updater", feature = "net"))]
pub fn apply_remote_update_with_fetcher(
    channel: CliUpdateChannel,
    target_exe: &Path,
    fetcher: &dyn web_engine::HttpFetcher,
    key_ring: &UpdateKeyRing,
) -> Result<String, String> {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        return Err(
            "in-place binary self-update is disabled on mobile targets; use the platform app store"
                .to_owned(),
        );
    }

    let outcome = check_remote_update_with_fetcher(channel, fetcher, key_ring)?;
    let verified = match outcome {
        UpdateCheckOutcome::UpToDate {
            current_version, ..
        } => {
            return Ok(format!(
                "browser-app {current_version} is already up to date on the {channel} channel"
            ));
        }
        UpdateCheckOutcome::UpdateAvailable(update) => update,
    };

    let artifact_bytes = download_verified_artifact_with_fetcher(&verified, fetcher)?;
    let report = stage_and_swap_binary(target_exe, &artifact_bytes, &verified)?;
    Ok(format!(
        "updated browser-app to {} (backup preserved at '{}')",
        verified.version,
        report.backup_exe.display()
    ))
}

/// Downloads, cryptographically verifies, stages, and atomically swaps the current desktop
/// binary using a verified update descriptor after enforcing the ADR 0005 runtime TLS guard.
#[cfg(all(feature = "updater", feature = "net"))]
pub fn apply_remote_update(
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<String, String> {
    let fetcher = UpdaterHttpFetcher::try_new(experimental_tls_opt_in)?;
    let key_ring = UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?;
    let current_exe = std::env::current_exe()
        .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
    apply_remote_update_with_fetcher(channel, &current_exe, &fetcher, &key_ring)
}
