//! Unit tests for isolated FFI updater fetcher policy, limits, and verified APK staging.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use browser_app::{HttpFetchError, HttpFetcher, HttpRequest, HttpResponse, HttpResponseMetadata};
use browser_core::sha256_hex;

use super::{MAX_UPDATE_ARTIFACT_BYTES, download_and_verify_apk_with_fetcher};
use crate::types::FfiStatus;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_test_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "rust-browser-ffi-updater-{label}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test directory");
    dir
}

struct CountingFetcher {
    calls: AtomicUsize,
    body: Vec<u8>,
}

impl CountingFetcher {
    fn new(body: Vec<u8>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            body,
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HttpFetcher for CountingFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse {
            metadata: HttpResponseMetadata::from_headers(request.url.clone(), 200, BTreeMap::new()),
            body: self.body.clone(),
        })
    }
}

const SAMPLE_APK_URL: &str =
    "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/rust-browser.apk";

#[test]
fn rejects_zero_and_oversized_expected_size_before_fetching() {
    let dir = unique_test_dir("size-cap");
    let dest = dir.join("update.apk");
    let fetcher = CountingFetcher::new(b"PK\x03\x04apk".to_vec());
    let sha = sha256_hex(b"PK\x03\x04apk");

    let (zero_status, zero_msg) =
        download_and_verify_apk_with_fetcher(&fetcher, SAMPLE_APK_URL, &sha, 0, &dest)
            .expect_err("zero expected_size_bytes must be rejected");
    assert_eq!(zero_status, FfiStatus::InvalidArgument);
    assert!(zero_msg.contains("greater than zero"), "msg: {zero_msg}");
    assert_eq!(
        fetcher.call_count(),
        0,
        "fetcher must not be called for zero size"
    );

    let (over_status, over_msg) = download_and_verify_apk_with_fetcher(
        &fetcher,
        SAMPLE_APK_URL,
        &sha,
        MAX_UPDATE_ARTIFACT_BYTES + 1,
        &dest,
    )
    .expect_err("oversized expected_size_bytes must be rejected");
    assert_eq!(over_status, FfiStatus::InvalidArgument);
    assert!(
        over_msg.contains("exceeds the maximum allowed size"),
        "msg: {over_msg}"
    );
    assert_eq!(
        fetcher.call_count(),
        0,
        "fetcher must not be called for oversized artifact"
    );

    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    assert!(entries.is_empty(), "no files should be created on disk");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_body_length_mismatch_and_sha256_mismatch_with_zero_files_on_disk() {
    let dir = unique_test_dir("mismatch");
    let dest = dir.join("update.apk");
    let payload = b"PK\x03\x04actual-apk-bytes";
    let fetcher = CountingFetcher::new(payload.to_vec());
    let valid_sha = sha256_hex(payload);
    let wrong_sha = sha256_hex(b"different-bytes");

    // Downloaded length mismatch must be rejected before disk I/O.
    let (len_status, len_msg) = download_and_verify_apk_with_fetcher(
        &fetcher,
        SAMPLE_APK_URL,
        &valid_sha,
        (payload.len() + 4) as u64,
        &dest,
    )
    .expect_err("body length mismatch must be rejected");
    assert_eq!(len_status, FfiStatus::PolicyDenied);
    assert!(len_msg.contains("does not match"), "msg: {len_msg}");

    // SHA-256 mismatch must be rejected in memory with zero files left on disk.
    let (sha_status, sha_msg) = download_and_verify_apk_with_fetcher(
        &fetcher,
        SAMPLE_APK_URL,
        &wrong_sha,
        payload.len() as u64,
        &dest,
    )
    .expect_err("SHA-256 mismatch must be rejected");
    assert_eq!(sha_status, FfiStatus::PolicyDenied);
    assert!(sha_msg.contains("SHA-256"), "msg: {sha_msg}");

    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    assert!(
        entries.is_empty(),
        "zero staging or destination files may be left on disk: {entries:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn rejects_preexisting_symlink_at_dest_path_without_overwriting_target() {
    use std::os::unix::fs::symlink;

    let dir = unique_test_dir("symlink-dest");
    let victim = dir.join("victim.txt");
    fs::write(&victim, b"untouched-victim").expect("seed victim file");
    let dest_link = dir.join("update.apk");
    symlink(&victim, &dest_link).expect("create destination symlink");

    let payload = b"PK\x03\x04verified-apk-payload";
    let sha = sha256_hex(payload);
    let fetcher = CountingFetcher::new(payload.to_vec());

    let (status, msg) = download_and_verify_apk_with_fetcher(
        &fetcher,
        SAMPLE_APK_URL,
        &sha,
        payload.len() as u64,
        &dest_link,
    )
    .expect_err("symlink destination must be rejected");
    assert_eq!(status, FfiStatus::InvalidArgument);
    assert!(msg.contains("symbolic link"), "msg: {msg}");
    assert_eq!(
        fs::read(&victim).expect("victim must remain readable"),
        b"untouched-victim",
        "symlink target must never be overwritten"
    );

    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries.len(),
        2,
        "no staging temp files may be left behind: {entries:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn normal_download_and_atomic_replacement_of_existing_regular_apk_succeeds() {
    let dir = unique_test_dir("normal-replace");
    let dest = dir.join("rust-browser-update.apk");

    let first_payload = b"PK\x03\x04version-1-apk-bytes";
    let first_sha = sha256_hex(first_payload);
    let first_fetcher = CountingFetcher::new(first_payload.to_vec());

    let first_bytes = download_and_verify_apk_with_fetcher(
        &first_fetcher,
        SAMPLE_APK_URL,
        &first_sha,
        first_payload.len() as u64,
        &dest,
    )
    .expect("initial download should succeed");
    assert_eq!(first_bytes, first_payload.len() as u64);
    assert_eq!(fs::read(&dest).expect("read initial apk"), first_payload);

    // Replace existing regular APK atomically with a newer verified payload.
    let second_payload = b"PK\x03\x04version-2-verified-apk-payload-longer";
    let second_sha = sha256_hex(second_payload);
    let second_fetcher = CountingFetcher::new(second_payload.to_vec());

    let second_bytes = download_and_verify_apk_with_fetcher(
        &second_fetcher,
        SAMPLE_APK_URL,
        &second_sha,
        second_payload.len() as u64,
        &dest,
    )
    .expect("replacing existing regular APK should succeed");
    assert_eq!(second_bytes, second_payload.len() as u64);
    assert_eq!(fs::read(&dest).expect("read replaced apk"), second_payload);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::symlink_metadata(&dest)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "staged APK must have owner-only 0o600 mode");
    }

    let entries: Vec<_> = fs::read_dir(&dir)
        .expect("read dir")
        .filter_map(Result::ok)
        .collect();
    assert_eq!(
        entries.len(),
        1,
        "only the final APK should remain in the destination directory"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn isolated_updater_fetcher_has_no_cookie_jar_and_enforces_256mib_120s_https_only_policy() {
    use std::time::Duration;

    use browser_core::{MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_SIGNATURE_BYTES};

    use super::{
        FfiUpdaterHttpFetcher, UPDATER_READ_TIMEOUT, updater_artifact_http_limits,
        updater_https_navigation_policy, updater_manifest_http_limits,
        updater_signature_http_limits,
    };

    let policy = updater_https_navigation_policy();
    assert!(
        policy.https_only,
        "updater policy must enforce https_only(true)"
    );
    assert_eq!(
        policy.allowed_schemes,
        vec!["https".to_owned()],
        "updater policy must allow only https scheme"
    );
    assert!(
        !policy.allow_about_blank,
        "updater policy must disallow about:blank"
    );
    assert!(
        policy.block_private_networks,
        "updater policy must preserve SSRF private-network blocking"
    );
    assert!(
        policy.block_https_downgrades,
        "updater policy must reject HTTPS-to-HTTP downgrade redirects"
    );

    let artifact_limits = updater_artifact_http_limits();
    assert_eq!(
        artifact_limits.max_body_bytes,
        MAX_UPDATE_ARTIFACT_BYTES as usize
    );
    assert_eq!(artifact_limits.read_timeout, Duration::from_secs(120));
    assert_eq!(UPDATER_READ_TIMEOUT, Duration::from_secs(120));

    let manifest_limits = updater_manifest_http_limits();
    assert_eq!(manifest_limits.max_body_bytes, MAX_UPDATE_MANIFEST_BYTES);
    assert_eq!(manifest_limits.read_timeout, Duration::from_secs(120));

    let sig_limits = updater_signature_http_limits();
    assert_eq!(sig_limits.max_body_bytes, MAX_UPDATE_SIGNATURE_BYTES);
    assert_eq!(sig_limits.read_timeout, Duration::from_secs(120));

    let updater_fetcher = FfiUpdaterHttpFetcher::new();
    assert!(
        updater_fetcher.manifest.cookie_jar().is_none(),
        "manifest updater fetcher must not share a browsing CookieJar"
    );
    assert!(
        updater_fetcher.signature.cookie_jar().is_none(),
        "signature updater fetcher must not share a browsing CookieJar"
    );
    assert!(
        updater_fetcher.artifact.cookie_jar().is_none(),
        "artifact updater fetcher must not share a browsing CookieJar"
    );

    // Verify request routing by suffix.
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&HttpRequest::get(
            "https://github.com/Gui100000/Rust-browser/releases/latest/download/update-manifest.json"
        )),
        &updater_fetcher.manifest
    ));
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&HttpRequest::get(
            "https://github.com/Gui100000/Rust-browser/releases/latest/download/update-manifest.json.sig"
        )),
        &updater_fetcher.signature
    ));
    assert!(std::ptr::eq(
        updater_fetcher.select_fetcher(&HttpRequest::get(SAMPLE_APK_URL)),
        &updater_fetcher.artifact
    ));

    // Plaintext HTTP and private-network URLs must be rejected before any network I/O.
    let http_err = updater_fetcher
        .fetch(&HttpRequest::get(
            "http://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/app.apk",
        ))
        .expect_err("isolated updater fetcher must reject non-HTTPS URLs");
    assert!(
        matches!(http_err, HttpFetchError::DisallowedScheme { .. }),
        "expected DisallowedScheme for plaintext HTTP, got: {http_err:?}"
    );

    let ssrf_err = updater_fetcher
        .fetch(&HttpRequest::get("https://127.0.0.1/update-manifest.json"))
        .expect_err("isolated updater fetcher must reject loopback/private SSRF URLs");
    assert!(
        matches!(ssrf_err, HttpFetchError::SsrfBlocked { .. }),
        "expected SsrfBlocked for loopback SSRF URL, got: {ssrf_err:?}"
    );
}
