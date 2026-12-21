#![cfg(feature = "updater")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use browser_core::updater::{
    PINNED_UPDATE_KEYS, UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateCheckOutcome,
    UpdateKeyRing, UpdateManifest, UpdateSignatureEnvelope, UpdateTargetArtifact,
    parse_and_verify_manifest, sha256_hex, sign_manifest_bytes, verify_reader_sha256,
};

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

const SAMPLE_NOW_UTC_MS: u64 = 1_800_000_000_000;
const SAMPLE_EXPIRES_UTC_MS: u64 = 1_807_776_000_000;
const PRIMARY_SEED_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SECONDARY_SEED_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";

struct TempWorkspace {
    dir: PathBuf,
}

impl TempWorkspace {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rust-browser-signer-test-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn signer_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sign-update-manifest")
}

fn derive_public_key_hex(seed_byte: u8) -> String {
    let (pub_hex, _) = sign_manifest_bytes(&[seed_byte; 32], "probe", b"probe")
        .expect("derive verifying key from test seed");
    pub_hex
}

fn write_sample_manifest(
    path: &Path,
    channel: UpdateChannel,
    version: &str,
    target: &str,
    payload: &[u8],
) {
    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        target.to_owned(),
        UpdateTargetArtifact {
            target: target.to_owned(),
            url: format!(
                "https://github.com/Gui100000/Rust-browser/releases/download/v{version}/rust-browser-v{version}-{target}.bin.gz"
            ),
            sha256: sha256_hex(payload),
            size_bytes: payload.len() as u64,
            archive_format: "bin.gz".to_owned(),
        },
    );
    let manifest = UpdateManifest {
        schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
        channel,
        version: version.to_owned(),
        published_at_utc: "2026-12-20T00:00:00Z".to_owned(),
        expires_at_utc_ms: Some(SAMPLE_EXPIRES_UTC_MS),
        min_supported_version: Some("0.1.0".to_owned()),
        artifacts,
    };
    let json = serde_json::to_string_pretty(&manifest).expect("serialize manifest");
    fs::write(path, format!("{json}\n")).expect("write manifest");
}

#[test]
fn sign_existing_manifest_and_verify_end_to_end() {
    let ws = TempWorkspace::new("sign-existing");
    let manifest_path = ws.path("update-manifest.json");
    let sig_path = ws.path("update-manifest.json.sig");
    let payload = b"rust-browser-release-binary-payload";
    let target = "x86_64-unknown-linux-gnu";

    write_sample_manifest(
        &manifest_path,
        UpdateChannel::Stable,
        "0.2.0",
        target,
        payload,
    );

    let output = Command::new(signer_bin())
        .args([
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--output",
            sig_path.to_str().expect("utf-8 sig path"),
        ])
        .env("UPDATE_SIGNING_KEY_HEX", PRIMARY_SEED_HEX)
        .env("UPDATE_SIGNING_KEY_ID", "release-2026-q4")
        .output()
        .expect("run sign-update-manifest");

    assert!(
        output.status.success(),
        "signer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains(PRIMARY_SEED_HEX),
        "stdout must never echo the signing seed"
    );

    let manifest_bytes = fs::read(&manifest_path).expect("read manifest");
    let sig_bytes = fs::read(&sig_path).expect("read signature");
    let envelope: UpdateSignatureEnvelope =
        serde_json::from_slice(&sig_bytes).expect("parse signature envelope");
    assert_eq!(envelope.key_id, "release-2026-q4");

    let pub_hex = derive_public_key_hex(0x11);
    let ring = UpdateKeyRing::from_hex_keys([("release-2026-q4", pub_hex.as_str())])
        .expect("build key ring");

    let outcome = parse_and_verify_manifest(
        &manifest_bytes,
        &sig_bytes,
        &ring,
        UpdateChannel::Stable,
        "0.1.0",
        target,
        SAMPLE_NOW_UTC_MS,
    )
    .expect("parse_and_verify_manifest should accept CLI-signed output");

    match outcome {
        UpdateCheckOutcome::UpdateAvailable(verified) => {
            assert_eq!(verified.version.to_string(), "0.2.0");
            assert_eq!(verified.key_id, "release-2026-q4");
            let verified_len = verify_reader_sha256(
                &payload[..],
                &verified.artifact.sha256,
                verified.artifact.size_bytes,
            )
            .expect("matching payload hash should verify");
            assert_eq!(verified_len, payload.len() as u64);
        }
        other => panic!("expected UpdateAvailable, got {other:?}"),
    }

    // CLI --verify self-check mode should also pass.
    let verify_out = Command::new(signer_bin())
        .args([
            "--verify",
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--signature",
            sig_path.to_str().expect("utf-8 sig path"),
            "--public-key-hex",
            &pub_hex,
            "--key-id",
            "release-2026-q4",
            "--channel",
            "stable",
            "--current-version",
            "0.1.0",
            "--target",
            target,
            "--now-utc-ms",
            &SAMPLE_NOW_UTC_MS.to_string(),
        ])
        .output()
        .expect("run --verify");

    assert!(
        verify_out.status.success(),
        "--verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn generate_and_sign_via_0600_key_file_and_reject_loose_permissions() {
    let ws = TempWorkspace::new("generate-keyfile");
    let manifest_path = ws.path("update-manifest.json");
    let sig_path = ws.path("update-manifest.json.sig");
    let key_file_path = ws.path("ed25519.key");
    let payload = b"windows-prerelease-payload";
    let digest = sha256_hex(payload);
    let target = "x86_64-pc-windows-msvc";
    let artifact_arg = format!(
        "{target}=https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0-pre.1-windows/rust-browser-0.2.0-pre.1-{target}.bin.gz,{digest},{},bin.gz",
        payload.len()
    );

    fs::write(&key_file_path, format!("{PRIMARY_SEED_HEX}\n")).expect("write key file");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&key_file_path, fs::Permissions::from_mode(0o644))
            .expect("set loose permissions");

        let rejected = Command::new(signer_bin())
            .args([
                "--generate",
                "--manifest",
                manifest_path.to_str().expect("utf-8 manifest path"),
                "--version",
                "0.2.0-pre.1",
                "--channel",
                "prerelease",
                "--expires-at-ms",
                &SAMPLE_EXPIRES_UTC_MS.to_string(),
                "--artifact",
                &artifact_arg,
                "--key-id",
                "prerelease-2026",
                "--key-file",
                key_file_path.to_str().expect("utf-8 key file path"),
            ])
            .env_remove("UPDATE_SIGNING_KEY_HEX")
            .env_remove("UPDATE_SIGNING_KEY_ID")
            .output()
            .expect("run signer with 0644 key file");

        assert!(
            !rejected.status.success(),
            "signer must reject key file with 0644 permissions"
        );
        let err_text = String::from_utf8_lossy(&rejected.stderr);
        assert!(
            err_text.contains("chmod 600"),
            "expected actionable chmod 600 error, got: {err_text}"
        );
        assert!(!err_text.contains(PRIMARY_SEED_HEX));

        fs::set_permissions(&key_file_path, fs::Permissions::from_mode(0o600))
            .expect("set 0600 permissions");
    }

    let ok_out = Command::new(signer_bin())
        .args([
            "--generate",
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--version",
            "0.2.0-pre.1",
            "--channel",
            "prerelease",
            "--expires-at-ms",
            &SAMPLE_EXPIRES_UTC_MS.to_string(),
            "--artifact",
            &artifact_arg,
            "--key-id",
            "prerelease-2026",
            "--key-file",
            key_file_path.to_str().expect("utf-8 key file path"),
        ])
        .env_remove("UPDATE_SIGNING_KEY_HEX")
        .env_remove("UPDATE_SIGNING_KEY_ID")
        .output()
        .expect("run signer with 0600 key file");

    assert!(
        ok_out.status.success(),
        "generate+sign with 0600 key file failed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(manifest_path.is_file());
    assert!(sig_path.is_file());

    let pub_hex = derive_public_key_hex(0x11);
    let ring = UpdateKeyRing::from_hex_keys([("prerelease-2026", pub_hex.as_str())])
        .expect("build key ring");
    let outcome = parse_and_verify_manifest(
        &fs::read(&manifest_path).expect("read generated manifest"),
        &fs::read(&sig_path).expect("read generated sig"),
        &ring,
        UpdateChannel::Prerelease,
        "0.1.0",
        target,
        SAMPLE_NOW_UTC_MS,
    )
    .expect("generated manifest must pass parse_and_verify_manifest");

    assert!(matches!(outcome, UpdateCheckOutcome::UpdateAvailable(_)));
}

#[test]
fn rejects_tampered_manifest_unknown_key_and_wrong_artifact_hash() {
    let ws = TempWorkspace::new("tamper-and-wrong-key");
    let manifest_path = ws.path("update-manifest.json");
    let sig_path = ws.path("update-manifest.json.sig");
    let payload = b"authentic-update-binary";
    let target = "x86_64-unknown-linux-gnu";

    write_sample_manifest(
        &manifest_path,
        UpdateChannel::Stable,
        "0.3.0",
        target,
        payload,
    );

    let sign_out = Command::new(signer_bin())
        .args([
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
        ])
        .env("UPDATE_SIGNING_KEY_HEX", PRIMARY_SEED_HEX)
        .env("UPDATE_SIGNING_KEY_ID", "release-key-a")
        .output()
        .expect("sign manifest");
    assert!(sign_out.status.success());

    let manifest_bytes = fs::read(&manifest_path).expect("read manifest");
    let sig_bytes = fs::read(&sig_path).expect("read sig");
    let primary_pub = derive_public_key_hex(0x11);
    let secondary_pub = derive_public_key_hex(0x22);

    // 1. Unknown key_id rejection
    let unknown_id_ring =
        UpdateKeyRing::from_hex_keys([("different-key-id", primary_pub.as_str())])
            .expect("ring with different key_id");
    let err = parse_and_verify_manifest(
        &manifest_bytes,
        &sig_bytes,
        &unknown_id_ring,
        UpdateChannel::Stable,
        "0.1.0",
        target,
        SAMPLE_NOW_UTC_MS,
    )
    .expect_err("unknown key_id must be rejected");
    assert!(err.to_string().contains("unknown update signing key_id"));

    // 2. Wrong public key under matching key_id rejection (CLI --verify and library)
    let wrong_pub_out = Command::new(signer_bin())
        .args([
            "--verify",
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--public-key-hex",
            &secondary_pub,
            "--key-id",
            "release-key-a",
            "--now-utc-ms",
            &SAMPLE_NOW_UTC_MS.to_string(),
        ])
        .output()
        .expect("run --verify with wrong public key");
    assert!(
        !wrong_pub_out.status.success(),
        "--verify must reject signature from different key"
    );

    // 3. Wrong artifact hash rejection
    let primary_ring = UpdateKeyRing::from_hex_keys([("release-key-a", primary_pub.as_str())])
        .expect("primary key ring");
    let verified = match parse_and_verify_manifest(
        &manifest_bytes,
        &sig_bytes,
        &primary_ring,
        UpdateChannel::Stable,
        "0.1.0",
        target,
        SAMPLE_NOW_UTC_MS,
    )
    .expect("valid manifest")
    {
        UpdateCheckOutcome::UpdateAvailable(v) => v,
        other => panic!("expected UpdateAvailable, got {other:?}"),
    };
    let wrong_payload = b"tampered-update-binary!";
    assert_eq!(wrong_payload.len(), payload.len());
    let hash_err = verify_reader_sha256(
        &wrong_payload[..],
        &verified.artifact.sha256,
        verified.artifact.size_bytes,
    )
    .expect_err("wrong artifact bytes must fail SHA-256 verification");
    assert!(hash_err.to_string().contains("SHA-256 mismatch"));

    // 4. Tampered manifest rejection (library + CLI --verify)
    let mut tampered = manifest_bytes;
    let pos = tampered
        .windows(5)
        .position(|w| w == b"0.3.0")
        .expect("locate version bytes");
    tampered[pos + 4] = b'1';
    fs::write(&manifest_path, &tampered).expect("write tampered manifest");

    let tamper_err = parse_and_verify_manifest(
        &tampered,
        &sig_bytes,
        &primary_ring,
        UpdateChannel::Stable,
        "0.1.0",
        target,
        SAMPLE_NOW_UTC_MS,
    )
    .expect_err("tampered manifest must fail Ed25519 verification");
    assert!(
        tamper_err
            .to_string()
            .contains("Ed25519 signature verification failed")
    );

    let tamper_cli = Command::new(signer_bin())
        .args([
            "--verify",
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--public-key-hex",
            &primary_pub,
            "--key-id",
            "release-key-a",
            "--now-utc-ms",
            &SAMPLE_NOW_UTC_MS.to_string(),
        ])
        .output()
        .expect("run --verify on tampered manifest");
    assert!(
        !tamper_cli.status.success(),
        "--verify must reject tampered manifest"
    );
}

#[test]
fn pinned_keys_remain_fail_closed_and_cli_rejects_missing_or_cli_arg_keys() {
    // Guardrail: no dummy or test public key may be committed into production PINNED_UPDATE_KEYS.
    assert!(
        PINNED_UPDATE_KEYS.is_empty(),
        "production PINNED_UPDATE_KEYS must remain empty until offline maintainer provisioning"
    );
    assert!(UpdateKeyRing::default_pinned().is_err());

    let ws = TempWorkspace::new("fail-closed");
    let manifest_path = ws.path("update-manifest.json");
    write_sample_manifest(
        &manifest_path,
        UpdateChannel::Stable,
        "0.2.0",
        "x86_64-unknown-linux-gnu",
        b"payload",
    );

    // 1. Missing env vars fail closed with plain-language message.
    let missing_env = Command::new(signer_bin())
        .args([
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
        ])
        .env_remove("UPDATE_SIGNING_KEY_HEX")
        .env_remove("UPDATE_SIGNING_KEY_ID")
        .output()
        .expect("run signer without env vars");
    assert!(!missing_env.status.success());
    let missing_err = String::from_utf8_lossy(&missing_env.stderr);
    assert!(missing_err.contains("UPDATE_SIGNING_KEY_ID"));
    assert!(!missing_err.contains("ConfigError("));

    // 2. Passing signing key via CLI arg is explicitly forbidden and never echoed.
    let cli_key_attempt = Command::new(signer_bin())
        .args([
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--signing-key",
            SECONDARY_SEED_HEX,
        ])
        .output()
        .expect("run signer with disallowed CLI key flag");
    assert!(!cli_key_attempt.status.success());
    let cli_key_err = String::from_utf8_lossy(&cli_key_attempt.stderr);
    assert!(cli_key_err.contains("UPDATE_SIGNING_KEY_HEX"));
    assert!(!cli_key_err.contains(SECONDARY_SEED_HEX));

    // 3. --verify --pinned fails closed while PINNED_UPDATE_KEYS is unprovisioned.
    let sign_ok = Command::new(signer_bin())
        .args([
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
        ])
        .env("UPDATE_SIGNING_KEY_HEX", PRIMARY_SEED_HEX)
        .env("UPDATE_SIGNING_KEY_ID", "unpinned-key")
        .output()
        .expect("sign manifest");
    assert!(sign_ok.status.success());

    let pinned_verify = Command::new(signer_bin())
        .args([
            "--verify",
            "--pinned",
            "--manifest",
            manifest_path.to_str().expect("utf-8 manifest path"),
            "--now-utc-ms",
            &SAMPLE_NOW_UTC_MS.to_string(),
        ])
        .output()
        .expect("run --verify --pinned");
    assert!(
        !pinned_verify.status.success(),
        "--verify --pinned must fail closed when PINNED_UPDATE_KEYS is empty"
    );
    let pinned_err = String::from_utf8_lossy(&pinned_verify.stderr);
    assert!(pinned_err.contains("no pinned update signing keys are configured"));
}
