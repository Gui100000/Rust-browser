//! Panic-safe C-ABI updater entrypoints for signed manifest verification and streaming SHA-256
//! verified APK staging on Android and desktop hosts.

mod abi;
mod fetcher;
mod verify;

#[cfg(all(test, feature = "updater"))]
mod tests;

pub use abi::{browser_app_check_update_json, browser_app_download_verified_update_apk};

pub(crate) use fetcher::MAX_UPDATE_ARTIFACT_BYTES;
#[cfg(all(test, feature = "updater"))]
pub(crate) use fetcher::{
    FfiUpdaterHttpFetcher, UPDATER_READ_TIMEOUT, install_test_updater_fetcher,
    updater_artifact_http_limits, updater_https_navigation_policy, updater_manifest_http_limits,
    updater_signature_http_limits,
};
#[cfg(all(test, feature = "updater"))]
pub(crate) use verify::manifest_urls_for_channel;
#[cfg(feature = "updater")]
pub(crate) use verify::{
    check_update_with_fetcher_and_keyring, current_ffi_target_triple,
    download_and_verify_apk_with_fetcher, serialize_update_check_outcome,
};
