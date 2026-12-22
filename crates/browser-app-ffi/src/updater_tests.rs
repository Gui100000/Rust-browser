//! Unit tests for C-ABI updater entrypoints (`browser_app_check_update_json` and
//! `browser_app_download_verified_update_apk`) covering valid signed manifests, expired manifests,
//! bad signatures, SHA-256 mismatches (including staged file cleanup), and `--no-default-features`
//! `FfiStatus::Unsupported` behavior.

use std::ffi::CString;
use std::ptr;

use crate::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, BROWSER_APP_UPDATE_CHANNEL_STABLE,
    BrowserAppHandle, FfiStatus, browser_app_check_update_json, browser_app_create,
    browser_app_destroy, browser_app_download_verified_update_apk,
};

fn create_test_handle() -> *mut BrowserAppHandle {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_GUI,
            412,
            915,
            3.0,
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!handle.is_null());
    handle
}

#[test]
fn updater_ffi_rejects_null_and_invalid_arguments_safely() {
    let handle = create_test_handle();
    let version = CString::new("0.1.0").expect("valid cstr");
    let mut out_json: *mut std::ffi::c_char = ptr::null_mut();

    // Null out_json / handle / version pointers
    assert_eq!(
        unsafe {
            browser_app_check_update_json(
                handle,
                BROWSER_APP_UPDATE_CHANNEL_STABLE,
                version.as_ptr(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_check_update_json(
                ptr::null(),
                BROWSER_APP_UPDATE_CHANNEL_STABLE,
                version.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_check_update_json(handle, 99, version.as_ptr(), &mut out_json,) },
        FfiStatus::InvalidArgument as i32
    );

    // Download null & zero-size checks
    let url =
        CString::new("https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/app.apk")
            .expect("url");
    let sha = CString::new("a".repeat(64)).expect("sha");
    let dest = CString::new("/tmp/test-update.apk").expect("dest");
    assert_eq!(
        unsafe {
            browser_app_download_verified_update_apk(
                handle,
                url.as_ptr(),
                sha.as_ptr(),
                0,
                dest.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe {
            browser_app_download_verified_update_apk(
                ptr::null(),
                url.as_ptr(),
                sha.as_ptr(),
                1024,
                dest.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[cfg(not(feature = "updater"))]
#[test]
fn updater_ffi_returns_unsupported_when_feature_disabled() {
    let handle = create_test_handle();
    let version = CString::new("0.1.0").expect("valid cstr");
    let url =
        CString::new("https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/app.apk")
            .expect("url");
    let sha = CString::new("a".repeat(64)).expect("sha");
    let dest = CString::new("/tmp/test-update.apk").expect("dest");
    let mut out_json: *mut std::ffi::c_char = ptr::null_mut();

    assert_eq!(
        unsafe {
            browser_app_check_update_json(
                handle,
                BROWSER_APP_UPDATE_CHANNEL_STABLE,
                version.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::Unsupported as i32
    );
    assert!(out_json.is_null());

    assert_eq!(
        unsafe {
            browser_app_download_verified_update_apk(
                handle,
                url.as_ptr(),
                sha.as_ptr(),
                128,
                dest.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::Unsupported as i32
    );
    assert!(out_json.is_null());

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[cfg(feature = "updater")]
mod enabled_tests {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::fs;
    use std::ptr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use browser_app::{
        HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata,
    };
    use browser_core::updater::sign_manifest_bytes;
    use browser_core::{
        UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateCheckOutcome, UpdateKeyRing,
        UpdateManifest, UpdateTargetArtifact, sha256_hex,
    };

    use crate::updater::{
        check_update_with_fetcher_and_keyring, download_and_verify_apk_with_fetcher,
        install_test_updater_fetcher, manifest_urls_for_channel, serialize_update_check_outcome,
    };
    use crate::{
        BROWSER_APP_UPDATE_CHANNEL_STABLE, FfiStatus, browser_app_check_update_json,
        browser_app_destroy, browser_app_download_verified_update_apk, browser_app_string_free,
    };

    use super::create_test_handle;

    struct MapHttpFetcher {
        responses: BTreeMap<String, Vec<u8>>,
    }

    impl HttpFetcher for MapHttpFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            let Some(body) = self.responses.get(&request.url) else {
                return Err(HttpFetchError::InvalidUrl {
                    redacted_url: request.url.clone(),
                    reason: "not found in mock map".to_owned(),
                });
            };
            Ok(HttpResponse {
                metadata: HttpResponseMetadata::from_headers(
                    request.url.clone(),
                    200,
                    BTreeMap::new(),
                ),
                body: body.clone(),
            })
        }
    }

    struct CountingBrowsingFetcher {
        calls: AtomicUsize,
    }

    impl CountingBrowsingFetcher {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }

        fn call_count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl HttpFetcher for CountingBrowsingFetcher {
        fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(HttpFetchError::InvalidUrl {
                redacted_url: request.url.clone(),
                reason: "browsing fetcher must never be invoked by updater".to_owned(),
            })
        }
    }

    fn build_signed_android_manifest(
        signing_seed: [u8; 32],
        key_id: &str,
        version: &str,
        expires_at_utc_ms: u64,
        apk_url: &str,
        apk_bytes: &[u8],
    ) -> (Vec<u8>, Vec<u8>, UpdateKeyRing) {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "aarch64-linux-android".to_owned(),
            UpdateTargetArtifact {
                target: "aarch64-linux-android".to_owned(),
                url: apk_url.to_owned(),
                sha256: sha256_hex(apk_bytes),
                size_bytes: apk_bytes.len() as u64,
                archive_format: "bin".to_owned(),
            },
        );
        let manifest = UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            channel: UpdateChannel::Stable,
            version: version.to_owned(),
            published_at_utc: "2026-12-20T00:00:00Z".to_owned(),
            expires_at_utc_ms: Some(expires_at_utc_ms),
            min_supported_version: Some("0.1.0".to_owned()),
            artifacts,
        };
        let manifest_bytes = serde_json::to_vec(&manifest).expect("serialize manifest");
        let (pub_hex, envelope) =
            sign_manifest_bytes(&signing_seed, key_id, &manifest_bytes).expect("sign manifest");
        let sig_bytes = serde_json::to_vec(&envelope).expect("serialize sig");
        let ring = UpdateKeyRing::from_hex_keys([(key_id, pub_hex)]).expect("build ring");
        (manifest_bytes, sig_bytes, ring)
    }

    #[test]
    fn valid_signed_manifest_expired_manifest_and_bad_signature_are_enforced() {
        let apk_url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0-android-arm64-release.apk";
        let apk_bytes = b"PK\x03\x04verified-android-release-apk-bytes";
        let now_ms = 1_800_000_000_000_u64;
        let future_exp_ms = now_ms + 7 * 24 * 60 * 60 * 1000;

        let (manifest_bytes, sig_bytes, ring) = build_signed_android_manifest(
            [17u8; 32],
            "release-key-2026",
            "0.2.0",
            future_exp_ms,
            apk_url,
            apk_bytes,
        );
        let (manifest_url, sig_url) = manifest_urls_for_channel(UpdateChannel::Stable);

        let mut responses = BTreeMap::new();
        responses.insert(manifest_url.clone(), manifest_bytes.clone());
        responses.insert(sig_url.clone(), sig_bytes.clone());
        let fetcher = MapHttpFetcher { responses };

        // 1. Valid signed manifest succeeds for aarch64-linux-android.
        let outcome = check_update_with_fetcher_and_keyring(
            &fetcher,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "aarch64-linux-android",
            now_ms,
        )
        .expect("valid signed manifest should verify");
        match &outcome {
            UpdateCheckOutcome::UpdateAvailable(update) => {
                assert_eq!(update.version.to_string(), "0.2.0");
                assert_eq!(update.artifact.target, "aarch64-linux-android");
                assert_eq!(update.artifact.sha256, sha256_hex(apk_bytes));
            }
            UpdateCheckOutcome::UpToDate { .. } => panic!("expected UpdateAvailable"),
        }
        let serialized = serialize_update_check_outcome(&outcome);
        assert_eq!(serialized["status"], "update_available");
        assert_eq!(serialized["version"], "0.2.0");

        // 2. Expired manifest fails closed with PolicyDenied.
        let expired_now = future_exp_ms + 1_000;
        let (status, msg) = check_update_with_fetcher_and_keyring(
            &fetcher,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "aarch64-linux-android",
            expired_now,
        )
        .expect_err("expired manifest must fail closed");
        assert_eq!(status, FfiStatus::PolicyDenied);
        assert!(msg.contains("expired"), "unexpected error: {msg}");

        // 3. Bad signature fails closed with PolicyDenied.
        let (_, wrong_sig_bytes, _) = build_signed_android_manifest(
            [99u8; 32],
            "release-key-2026",
            "0.2.0",
            future_exp_ms,
            apk_url,
            apk_bytes,
        );
        let mut bad_sig_responses = BTreeMap::new();
        bad_sig_responses.insert(manifest_url, manifest_bytes);
        bad_sig_responses.insert(sig_url, wrong_sig_bytes);
        let bad_sig_fetcher = MapHttpFetcher {
            responses: bad_sig_responses,
        };
        let (bad_status, bad_msg) = check_update_with_fetcher_and_keyring(
            &bad_sig_fetcher,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "aarch64-linux-android",
            now_ms,
        )
        .expect_err("bad signature must fail closed");
        assert_eq!(bad_status, FfiStatus::PolicyDenied);
        assert!(
            bad_msg.contains("signature") || bad_msg.contains("Ed25519"),
            "unexpected error: {bad_msg}"
        );
    }

    #[test]
    fn download_verified_apk_commits_on_match_and_deletes_staged_bytes_on_sha256_mismatch() {
        let dir =
            std::env::temp_dir().join(format!("rust-browser-ffi-apk-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let apk_url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser-v0.2.0-android-arm64-release.apk";
        let good_bytes = b"PK\x03\x04good-signed-apk-payload-1234567890";
        let good_sha = sha256_hex(good_bytes);
        let bad_bytes = b"PK\x03\x04CORRUPTED-apk-payload-1234567890";

        let mut good_map = BTreeMap::new();
        good_map.insert(apk_url.to_owned(), good_bytes.to_vec());
        let good_fetcher = Arc::new(MapHttpFetcher {
            responses: good_map,
        });

        // Exercise the live C-ABI entrypoint with an isolated updater fetcher while a separate
        // browsing HttpFetcher is attached on the handle — proving the updater never borrows
        // the shared browsing fetcher.
        let handle = create_test_handle();
        let browsing_fetcher = Arc::new(CountingBrowsingFetcher::new());
        unsafe { &mut *handle }
            .with_http_fetcher_for_testing(Arc::clone(&browsing_fetcher) as Arc<dyn HttpFetcher>);
        let _updater_guard = install_test_updater_fetcher(good_fetcher);

        let dest_good = dir.join("verified-update.apk");
        let c_url = CString::new(apk_url).expect("url");
        let c_sha = CString::new(good_sha.clone()).expect("sha");
        let c_dest = CString::new(dest_good.to_string_lossy().as_ref()).expect("dest");
        let mut out_json: *mut std::ffi::c_char = ptr::null_mut();

        let status = unsafe {
            browser_app_download_verified_update_apk(
                handle,
                c_url.as_ptr(),
                c_sha.as_ptr(),
                good_bytes.len() as u64,
                c_dest.as_ptr(),
                &mut out_json,
            )
        };
        assert_eq!(status, FfiStatus::Ok as i32);
        assert_eq!(
            browsing_fetcher.call_count(),
            0,
            "updater C-ABI must never borrow or invoke the shared browsing HttpFetcher"
        );
        assert!(!out_json.is_null());
        let json_str = unsafe { CStr::from_ptr(out_json) }
            .to_str()
            .expect("utf8 json");
        assert!(json_str.contains("\"status\":\"verified\""));
        assert!(json_str.contains(&good_sha));
        assert_eq!(
            unsafe { browser_app_string_free(out_json) },
            FfiStatus::Ok as i32
        );
        assert_eq!(
            fs::read(&dest_good).expect("read committed apk"),
            good_bytes
        );

        // SHA-256 mismatch must fail closed and leave zero staged temp files behind.
        let mut bad_map = BTreeMap::new();
        bad_map.insert(apk_url.to_owned(), bad_bytes.to_vec());
        let bad_fetcher = MapHttpFetcher { responses: bad_map };
        let dest_bad = dir.join("should-not-exist.apk");
        let (err_status, err_msg) = download_and_verify_apk_with_fetcher(
            &bad_fetcher,
            apk_url,
            &good_sha,
            bad_bytes.len() as u64,
            &dest_bad,
        )
        .expect_err("SHA-256 mismatch must fail closed");
        assert_eq!(err_status, FfiStatus::PolicyDenied);
        assert!(err_msg.contains("SHA-256"), "unexpected error: {err_msg}");
        assert!(
            !dest_bad.exists(),
            "destination APK must not be created on mismatch"
        );

        let leftover_parts: Vec<_> = fs::read_dir(&dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".apk.part"))
            .collect();
        assert!(
            leftover_parts.is_empty(),
            "staged .apk.part files must be deleted on mismatch"
        );

        // Default unprovisioned UpdateKeyRing::default_pinned() fails closed via C-ABI.
        let c_ver = CString::new("0.1.0").expect("ver");
        let mut check_json: *mut std::ffi::c_char = ptr::null_mut();
        let check_status = unsafe {
            browser_app_check_update_json(
                handle,
                BROWSER_APP_UPDATE_CHANNEL_STABLE,
                c_ver.as_ptr(),
                &mut check_json,
            )
        };
        assert_eq!(check_status, FfiStatus::PolicyDenied as i32);
        assert!(check_json.is_null());

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
        let _ = fs::remove_dir_all(&dir);
    }
}
