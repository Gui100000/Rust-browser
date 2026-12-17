//! 100% Pure-Rust Ed25519 signed update manifest verifier and streaming SHA-256 checker.
//!
//! Enabled only when the opt-in `updater` Cargo feature is active so minimal and
//! `--no-default-features` builds remain lightweight. Enforces fail-closed cryptographic
//! verification against a pinned Ed25519 public key ring (with `key_id` rotation),
//! monotonic `semver` anti-downgrade checks, mandatory manifest expiration, strict HTTPS-only
//! artifact URLs via [`NavigationPolicy`], and streaming SHA-256 verification.

use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
pub use semver::Version as UpdateVersion;
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::url_policy::NavigationPolicy;

/// Current supported schema version for canonical `update-manifest.json` payloads.
pub const UPDATE_MANIFEST_SCHEMA_VERSION: u32 = 1;

/// Maximum permitted byte length for a raw `update-manifest.json` payload (256 KiB).
pub const MAX_UPDATE_MANIFEST_BYTES: usize = 256 * 1024;

/// Maximum permitted byte length for a raw `update-manifest.json.sig` envelope (16 KiB).
pub const MAX_UPDATE_SIGNATURE_BYTES: usize = 16 * 1024;

/// Maximum permitted validity window from `now_utc_ms` to `expires_at_utc_ms` (365 days).
///
/// Prevents freeze attacks via unbounded far-future expiration deadlines (such as `u64::MAX`).
pub const MAX_UPDATE_MANIFEST_VALIDITY_MS: u64 = 365 * 24 * 60 * 60 * 1000;

/// Pinned Ed25519 public key entry identified by `key_id` for zero-downtime key rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedUpdateKey {
    /// Stable key identifier referenced by `update-manifest.json.sig`.
    pub key_id: &'static str,
    /// Lowercase 64-character hex encoding of the 32-byte Ed25519 verifying key.
    pub public_key_hex: &'static str,
}

/// Compressed Ed25519 basepoint `B` (`586666...6666`), which has a known secret scalar of `1`
/// and must never be trusted as a release signing key.
const ED25519_BASEPOINT_COMPRESSED: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Default pinned Ed25519 release signing key ring embedded in `browser-core`.
///
/// Intentionally empty by default so unprovisioned builds fail closed until maintainers embed an
/// offline-generated Ed25519 release verifying key. Maintainers rotate signing keys by appending
/// a new `key_id` entry before retiring an older key so active clients verify both generations
/// seamlessly.
pub const PINNED_UPDATE_KEYS: &[PinnedUpdateKey] = &[];

/// Release channel tracked by the updater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    /// Production stable releases.
    #[default]
    Stable,
    /// Pre-release / nightly / canary builds.
    Prerelease,
}

impl UpdateChannel {
    /// Returns the canonical lowercase channel identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }
}

impl fmt::Display for UpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UpdateChannel {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" => Ok(Self::Stable),
            "prerelease" => Ok(Self::Prerelease),
            other => Err(CoreError::ConfigError(format!(
                "unsupported update channel '{other}'; expected 'stable' or 'prerelease'"
            ))),
        }
    }
}

/// Target-specific downloadable artifact entry inside [`UpdateManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateTargetArtifact {
    /// Rust target triple (e.g. `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`).
    pub target: String,
    /// Strict `https://` download URL for the release artifact.
    pub url: String,
    /// Lowercase 64-character hex SHA-256 digest of the artifact bytes.
    pub sha256: String,
    /// Exact expected byte length of the artifact.
    pub size_bytes: u64,
    /// Archive or payload format label (e.g. `tar.gz`, `zip`, `apk`, `bin`).
    #[serde(default)]
    pub archive_format: String,
}

/// Canonical `update-manifest.json` payload signed by the release pipeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Manifest schema version (must equal [`UPDATE_MANIFEST_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Release channel this manifest targets.
    pub channel: UpdateChannel,
    /// Semantic version string (e.g. `0.2.0` or `0.2.0-rc.1`).
    pub version: String,
    /// RFC 3339 publication timestamp string.
    pub published_at_utc: String,
    /// Required non-zero UTC epoch-millisecond expiration deadline; missing, zero, or expired
    /// manifests fail closed.
    #[serde(default)]
    pub expires_at_utc_ms: Option<u64>,
    /// Optional minimum installed version required to upgrade directly to this release.
    #[serde(default)]
    pub min_supported_version: Option<String>,
    /// Target-specific release artifacts keyed by Rust target triple.
    pub artifacts: BTreeMap<String, UpdateTargetArtifact>,
}

/// Detached signature envelope (`update-manifest.json.sig`) enabling key rotation via `key_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSignatureEnvelope {
    /// Identifier of the pinned Ed25519 key used to sign the raw manifest bytes.
    pub key_id: String,
    /// Lowercase 128-character hex encoding of the 64-byte Ed25519 signature.
    pub signature_hex: String,
}

/// Pinned Ed25519 public key ring used to verify [`UpdateSignatureEnvelope`] payloads.
#[derive(Debug, Clone)]
pub struct UpdateKeyRing {
    keys: BTreeMap<String, VerifyingKey>,
}

impl UpdateKeyRing {
    /// Constructs the default pinned key ring from [`PINNED_UPDATE_KEYS`].
    ///
    /// Fails closed with [`CoreError::ConfigError`] when no release keys are provisioned.
    pub fn default_pinned() -> Result<Self, CoreError> {
        if PINNED_UPDATE_KEYS.is_empty() {
            return Err(CoreError::ConfigError(
                "no pinned update signing keys are configured; release updates are disabled until maintainers embed a valid Ed25519 release key"
                    .to_owned(),
            ));
        }
        Self::from_hex_keys(
            PINNED_UPDATE_KEYS
                .iter()
                .map(|entry| (entry.key_id, entry.public_key_hex)),
        )
    }

    /// Constructs a custom key ring from `(key_id, public_key_hex)` pairs (useful for testing
    /// key rotation and verification).
    pub fn from_hex_keys<I, K, V>(entries: I) -> Result<Self, CoreError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: AsRef<str>,
    {
        let mut keys = BTreeMap::new();
        for (id, hex_key) in entries {
            let key_id = id.into();
            if key_id.trim().is_empty() {
                return Err(CoreError::ConfigError(
                    "update key_id must not be empty".to_owned(),
                ));
            }
            let key = parse_verifying_key_hex(hex_key.as_ref())?;
            keys.insert(key_id, key);
        }
        if keys.is_empty() {
            return Err(CoreError::ConfigError(
                "update key ring must contain at least one pinned key".to_owned(),
            ));
        }
        Ok(Self { keys })
    }

    /// Looks up a pinned [`VerifyingKey`] by `key_id`.
    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&VerifyingKey> {
        self.keys.get(key_id)
    }
}

/// Cryptographically verified update metadata for a specific target triple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    /// Parsed target semantic version.
    pub version: Version,
    /// Verified release channel.
    pub channel: UpdateChannel,
    /// Verified target-specific artifact metadata (strictly HTTPS URL + SHA-256 digest).
    pub artifact: UpdateTargetArtifact,
    /// Key identifier that verified the manifest signature.
    pub key_id: String,
    /// Publication timestamp string from the manifest.
    pub published_at_utc: String,
}

/// Outcome of verifying a signed update manifest against the installed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    /// The installed version already matches the verified manifest version.
    UpToDate {
        /// Installed semantic version string.
        current_version: String,
        /// Key identifier that verified the manifest signature.
        key_id: String,
    },
    /// A newer verified release is available for the requested target triple.
    UpdateAvailable(VerifiedUpdate),
}

/// Computes the lowercase hex SHA-256 digest of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

/// Streams bytes from `reader`, computing SHA-256 in 8 KiB chunks and failing closed on
/// byte-length mismatch or SHA-256 digest mismatch.
pub fn verify_reader_sha256<R: Read>(
    mut reader: R,
    expected_sha256_hex: &str,
    expected_size_bytes: u64,
) -> Result<u64, CoreError> {
    let expected_digest = decode_hex_fixed::<32>(expected_sha256_hex)
        .map_err(|err| CoreError::ConfigError(format!("invalid expected SHA-256 digest: {err}")))?;

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;

    loop {
        let read_n = reader.read(&mut buf).map_err(|err| {
            CoreError::ConfigError(format!("failed to read update payload for hashing: {err}"))
        })?;
        if read_n == 0 {
            break;
        }
        total = total.checked_add(read_n as u64).ok_or_else(|| {
            CoreError::ConfigError("update payload byte length overflow".to_owned())
        })?;
        if total > expected_size_bytes {
            return Err(CoreError::ConfigError(format!(
                "update payload exceeded expected size of {expected_size_bytes} bytes"
            )));
        }
        hasher.update(&buf[..read_n]);
    }

    if total != expected_size_bytes {
        return Err(CoreError::ConfigError(format!(
            "update payload size mismatch: expected {expected_size_bytes} bytes, got {total}"
        )));
    }

    let actual_digest = hasher.finalize();
    if !constant_time_eq(&actual_digest, &expected_digest) {
        return Err(CoreError::ConfigError(format!(
            "update payload SHA-256 mismatch: expected {expected_sha256_hex}, got {}",
            encode_hex_lower(&actual_digest)
        )));
    }

    Ok(total)
}

/// Verifies an Ed25519 [`UpdateSignatureEnvelope`] over raw `manifest_bytes` against `key_ring`.
pub fn verify_manifest_signature(
    manifest_bytes: &[u8],
    envelope: &UpdateSignatureEnvelope,
    key_ring: &UpdateKeyRing,
) -> Result<(), CoreError> {
    if manifest_bytes.is_empty() {
        return Err(CoreError::ConfigError(
            "update manifest payload must not be empty".to_owned(),
        ));
    }
    if manifest_bytes.len() > MAX_UPDATE_MANIFEST_BYTES {
        return Err(CoreError::ConfigError(format!(
            "update manifest exceeds maximum allowed size of {MAX_UPDATE_MANIFEST_BYTES} bytes"
        )));
    }
    let verifying_key = key_ring.get(&envelope.key_id).ok_or_else(|| {
        CoreError::ConfigError(format!(
            "unknown update signing key_id '{}'; rejecting untrusted manifest",
            envelope.key_id
        ))
    })?;
    let sig_bytes = decode_hex_fixed::<64>(&envelope.signature_hex)
        .map_err(|err| CoreError::ConfigError(format!("malformed Ed25519 signature hex: {err}")))?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(manifest_bytes, &signature)
        .map_err(|_| {
            CoreError::ConfigError(format!(
                "Ed25519 signature verification failed for key_id '{}'",
                envelope.key_id
            ))
        })
}

/// Signs raw `manifest_bytes` with a 32-byte Ed25519 secret key seed, returning the lowercase hex
/// verifying key alongside the detached [`UpdateSignatureEnvelope`].
pub fn sign_manifest_bytes(
    signing_key_seed: &[u8; 32],
    key_id: &str,
    manifest_bytes: &[u8],
) -> Result<(String, UpdateSignatureEnvelope), CoreError> {
    if key_id.trim().is_empty() {
        return Err(CoreError::ConfigError(
            "update key_id must not be empty".to_owned(),
        ));
    }
    if manifest_bytes.is_empty() {
        return Err(CoreError::ConfigError(
            "update manifest payload must not be empty".to_owned(),
        ));
    }
    let signing = SigningKey::from_bytes(signing_key_seed);
    let verifying_hex = encode_hex_lower(signing.verifying_key().as_bytes());
    let _ = parse_verifying_key_hex(&verifying_hex)?;
    let signature = signing.sign(manifest_bytes);
    Ok((
        verifying_hex,
        UpdateSignatureEnvelope {
            key_id: key_id.to_owned(),
            signature_hex: encode_hex_lower(&signature.to_bytes()),
        },
    ))
}

/// Verifies the detached signature, parses `update-manifest.json`, enforces monotonic `semver`
/// anti-downgrade, expiration, channel, and HTTPS-only [`NavigationPolicy`] checks, and returns
/// an [`UpdateCheckOutcome`] for `target_triple`.
#[allow(clippy::too_many_arguments)]
pub fn parse_and_verify_manifest(
    manifest_bytes: &[u8],
    signature_envelope_bytes: &[u8],
    key_ring: &UpdateKeyRing,
    expected_channel: UpdateChannel,
    current_version: &str,
    target_triple: &str,
    now_utc_ms: u64,
) -> Result<UpdateCheckOutcome, CoreError> {
    if signature_envelope_bytes.is_empty() {
        return Err(CoreError::ConfigError(
            "missing update manifest signature envelope".to_owned(),
        ));
    }
    if signature_envelope_bytes.len() > MAX_UPDATE_SIGNATURE_BYTES {
        return Err(CoreError::ConfigError(format!(
            "update signature envelope exceeds maximum allowed size of {MAX_UPDATE_SIGNATURE_BYTES} bytes"
        )));
    }

    let envelope: UpdateSignatureEnvelope = serde_json::from_slice(signature_envelope_bytes)
        .map_err(|err| {
            CoreError::ConfigError(format!("failed to parse update signature envelope: {err}"))
        })?;

    // Verify cryptographic signature over exact raw bytes BEFORE parsing JSON fields.
    verify_manifest_signature(manifest_bytes, &envelope, key_ring)?;

    let manifest: UpdateManifest = serde_json::from_slice(manifest_bytes).map_err(|err| {
        CoreError::ConfigError(format!("failed to parse verified update manifest: {err}"))
    })?;

    if manifest.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(CoreError::ConfigError(format!(
            "unsupported update manifest schema_version {} (expected {UPDATE_MANIFEST_SCHEMA_VERSION})",
            manifest.schema_version
        )));
    }

    if manifest.channel != expected_channel {
        return Err(CoreError::ConfigError(format!(
            "update manifest channel '{}' does not match requested channel '{expected_channel}'",
            manifest.channel
        )));
    }

    if now_utc_ms == 0 {
        return Err(CoreError::ConfigError(
            "current UTC timestamp must be non-zero to verify update manifest expiration"
                .to_owned(),
        ));
    }

    let expires_at = match manifest.expires_at_utc_ms {
        Some(ts) if ts > 0 => ts,
        _ => {
            return Err(CoreError::ConfigError(
                "update manifest must include a non-zero expires_at_utc_ms deadline".to_owned(),
            ));
        }
    };

    if now_utc_ms > expires_at {
        return Err(CoreError::ConfigError(format!(
            "update manifest expired at {expires_at} ms UTC (current time {now_utc_ms} ms UTC)"
        )));
    }

    if expires_at.saturating_sub(now_utc_ms) > MAX_UPDATE_MANIFEST_VALIDITY_MS {
        return Err(CoreError::ConfigError(format!(
            "update manifest validity window exceeds maximum allowed {MAX_UPDATE_MANIFEST_VALIDITY_MS} ms (expires_at={expires_at}, now={now_utc_ms})"
        )));
    }

    let installed = Version::parse(current_version.trim()).map_err(|err| {
        CoreError::ConfigError(format!(
            "invalid installed semver '{current_version}': {err}"
        ))
    })?;
    let candidate = Version::parse(manifest.version.trim()).map_err(|err| {
        CoreError::ConfigError(format!(
            "invalid manifest semver '{}': {err}",
            manifest.version
        ))
    })?;

    if expected_channel == UpdateChannel::Stable && !candidate.pre.is_empty() {
        return Err(CoreError::ConfigError(format!(
            "prerelease version '{candidate}' is forbidden on the stable update channel"
        )));
    }

    if candidate < installed {
        return Err(CoreError::ConfigError(format!(
            "downgrade rejected: manifest version {candidate} is older than installed version {installed}"
        )));
    }

    if let Some(ref min_ver_raw) = manifest.min_supported_version {
        let min_ver = Version::parse(min_ver_raw.trim()).map_err(|err| {
            CoreError::ConfigError(format!(
                "invalid min_supported_version '{min_ver_raw}': {err}"
            ))
        })?;
        if installed < min_ver {
            return Err(CoreError::ConfigError(format!(
                "installed version {installed} is below minimum supported upgrade version {min_ver}"
            )));
        }
    }

    if candidate == installed {
        return Ok(UpdateCheckOutcome::UpToDate {
            current_version: installed.to_string(),
            key_id: envelope.key_id,
        });
    }

    let artifact = manifest
        .artifacts
        .get(target_triple)
        .cloned()
        .ok_or_else(|| {
            CoreError::ConfigError(format!(
                "verified update manifest {candidate} has no artifact for target '{target_triple}'"
            ))
        })?;

    if artifact.target != target_triple {
        return Err(CoreError::ConfigError(format!(
            "artifact target mismatch: map key '{target_triple}' vs entry target '{}'",
            artifact.target
        )));
    }

    validate_https_update_url(&artifact.url)?;

    let archive_format = artifact.archive_format.trim().to_ascii_lowercase();
    if !matches!(archive_format.as_str(), "bin" | "bin.gz") {
        return Err(CoreError::ConfigError(format!(
            "unsupported update artifact archive_format '{}'; expected 'bin' or 'bin.gz'",
            artifact.archive_format
        )));
    }

    if artifact.size_bytes == 0 {
        return Err(CoreError::ConfigError(
            "update artifact size_bytes must be greater than zero".to_owned(),
        ));
    }
    let _ = decode_hex_fixed::<32>(&artifact.sha256)
        .map_err(|err| CoreError::ConfigError(format!("invalid artifact sha256 digest: {err}")))?;

    Ok(UpdateCheckOutcome::UpdateAvailable(VerifiedUpdate {
        version: candidate,
        channel: manifest.channel,
        artifact,
        key_id: envelope.key_id,
        published_at_utc: manifest.published_at_utc,
    }))
}

/// Enforces strict HTTPS-only, public-host URL validation via [`NavigationPolicy`].
pub fn validate_https_update_url(raw_url: &str) -> Result<String, CoreError> {
    let trimmed = raw_url.trim();
    if !trimmed.starts_with("https://") {
        return Err(CoreError::ConfigError(format!(
            "update URL must use strict https:// scheme (HTTP downgrades are forbidden): '{trimmed}'"
        )));
    }
    let validated = NavigationPolicy::default().validate_url(trimmed)?;
    Ok(validated.into_inner())
}

fn parse_verifying_key_hex(hex: &str) -> Result<VerifyingKey, CoreError> {
    let bytes = decode_hex_fixed::<32>(hex)?;
    if bytes == ED25519_BASEPOINT_COMPRESSED {
        return Err(CoreError::ConfigError(
            "Ed25519 basepoint placeholder key is forbidden as an update verifying key".to_owned(),
        ));
    }
    let verifying_key = VerifyingKey::from_bytes(&bytes)
        .map_err(|err| CoreError::ConfigError(format!("invalid Ed25519 verifying key: {err}")))?;
    if verifying_key.is_weak() {
        return Err(CoreError::ConfigError(
            "weak small-order Ed25519 verifying key is forbidden".to_owned(),
        ));
    }
    Ok(verifying_key)
}

fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], CoreError> {
    let trimmed = hex.trim();
    if trimmed.len() != N * 2 {
        return Err(CoreError::ConfigError(format!(
            "expected {} hex characters, got {}",
            N * 2,
            trimmed.len()
        )));
    }
    let mut out = [0u8; N];
    let raw = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(raw[idx * 2])?;
        let lo = hex_nibble(raw[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Result<u8, CoreError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CoreError::ConfigError(format!(
            "invalid hex character '{}'",
            byte as char
        ))),
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_keypair(seed: u8) -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let verifying_hex = encode_hex_lower(signing.verifying_key().as_bytes());
        (signing, verifying_hex)
    }

    fn sign_manifest(manifest_bytes: &[u8], key_id: &str, signing: &SigningKey) -> Vec<u8> {
        let sig = signing.sign(manifest_bytes);
        let envelope = UpdateSignatureEnvelope {
            key_id: key_id.to_owned(),
            signature_hex: encode_hex_lower(&sig.to_bytes()),
        };
        serde_json::to_vec(&envelope).expect("serialize envelope")
    }

    fn sample_manifest(version: &str, url: &str, payload: &[u8]) -> Vec<u8> {
        let mut artifacts = BTreeMap::new();
        artifacts.insert(
            "x86_64-unknown-linux-gnu".to_owned(),
            UpdateTargetArtifact {
                target: "x86_64-unknown-linux-gnu".to_owned(),
                url: url.to_owned(),
                sha256: sha256_hex(payload),
                size_bytes: payload.len() as u64,
                archive_format: "bin".to_owned(),
            },
        );
        let manifest = UpdateManifest {
            schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
            channel: UpdateChannel::Stable,
            version: version.to_owned(),
            published_at_utc: "2026-12-15T00:00:00Z".to_owned(),
            expires_at_utc_ms: Some(1_807_776_000_000),
            min_supported_version: Some("0.1.0".to_owned()),
            artifacts,
        };
        serde_json::to_vec(&manifest).expect("serialize manifest")
    }

    #[test]
    fn default_pinned_key_ring_fails_closed_when_unprovisioned() {
        assert!(PINNED_UPDATE_KEYS.is_empty());
        let err = UpdateKeyRing::default_pinned()
            .expect_err("unprovisioned default pinned key ring must fail closed");
        assert!(
            err.to_string()
                .contains("no pinned update signing keys are configured")
        );
    }

    #[test]
    fn valid_signed_manifest_and_key_rotation_succeed() {
        let (k1, k1_hex) = test_keypair(7);
        let (k2, k2_hex) = test_keypair(9);
        let ring = UpdateKeyRing::from_hex_keys([("key-v1", k1_hex), ("key-v2", k2_hex)])
            .expect("ring with rotated keys");

        let payload = b"verified-browser-app-binary-payload";
        let manifest_bytes = sample_manifest(
            "0.2.0",
            "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app",
            payload,
        );

        for (kid, signer) in [("key-v1", &k1), ("key-v2", &k2)] {
            let sig_bytes = sign_manifest(&manifest_bytes, kid, signer);
            let outcome = parse_and_verify_manifest(
                &manifest_bytes,
                &sig_bytes,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                1_800_000_000_000,
            )
            .expect("valid signed manifest must pass");

            match outcome {
                UpdateCheckOutcome::UpdateAvailable(update) => {
                    assert_eq!(update.version, Version::new(0, 2, 0));
                    assert_eq!(update.key_id, kid);
                    let verified_len = verify_reader_sha256(
                        &payload[..],
                        &update.artifact.sha256,
                        update.artifact.size_bytes,
                    )
                    .expect("streaming sha256 must pass");
                    assert_eq!(verified_len, payload.len() as u64);
                }
                UpdateCheckOutcome::UpToDate { .. } => panic!("expected UpdateAvailable"),
            }
        }

        // Same version reports UpToDate.
        let sig_bytes = sign_manifest(&manifest_bytes, "key-v2", &k2);
        let same = parse_and_verify_manifest(
            &manifest_bytes,
            &sig_bytes,
            &ring,
            UpdateChannel::Stable,
            "0.2.0",
            "x86_64-unknown-linux-gnu",
            1_800_000_000_000,
        )
        .expect("same version should report UpToDate");
        assert!(matches!(same, UpdateCheckOutcome::UpToDate { .. }));
    }

    #[test]
    fn tampered_manifest_wrong_key_downgrade_expiry_http_and_bad_hash_fail_closed() {
        let (k1, k1_hex) = test_keypair(11);
        let (wrong_key, _) = test_keypair(99);
        let ring = UpdateKeyRing::from_hex_keys([("key-v1", k1_hex)]).expect("ring");

        let payload = b"legit-payload";
        let manifest_bytes = sample_manifest(
            "0.2.0",
            "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app",
            payload,
        );
        let sig_bytes = sign_manifest(&manifest_bytes, "key-v1", &k1);

        // 1. Tampered manifest fails signature check.
        let mut tampered = manifest_bytes.clone();
        tampered[10] ^= 0x01;
        assert!(
            parse_and_verify_manifest(
                &tampered,
                &sig_bytes,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                1_800_000_000_000,
            )
            .is_err()
        );

        // 2. Wrong signing key fails closed.
        let wrong_sig = sign_manifest(&manifest_bytes, "key-v1", &wrong_key);
        assert!(
            parse_and_verify_manifest(
                &manifest_bytes,
                &wrong_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                1_800_000_000_000,
            )
            .is_err()
        );

        // 3. Unknown key_id fails closed.
        let unknown_kid_sig = sign_manifest(&manifest_bytes, "unknown-key", &k1);
        assert!(
            parse_and_verify_manifest(
                &manifest_bytes,
                &unknown_kid_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                1_800_000_000_000,
            )
            .is_err()
        );

        // 4. Downgrade fails closed (installed 0.3.0 > manifest 0.2.0).
        let downgrade = parse_and_verify_manifest(
            &manifest_bytes,
            &sig_bytes,
            &ring,
            UpdateChannel::Stable,
            "0.3.0",
            "x86_64-unknown-linux-gnu",
            1_800_000_000_000,
        );
        assert!(downgrade.is_err());

        // 5. Expired manifest fails closed.
        let expired = parse_and_verify_manifest(
            &manifest_bytes,
            &sig_bytes,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            2_500_000_000_000,
        );
        assert!(expired.is_err());

        // 6. HTTP downgrade URL fails closed even with valid signature.
        let http_manifest = sample_manifest(
            "0.2.0",
            "http://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app",
            payload,
        );
        let http_sig = sign_manifest(&http_manifest, "key-v1", &k1);
        assert!(
            parse_and_verify_manifest(
                &http_manifest,
                &http_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                1_800_000_000_000,
            )
            .is_err()
        );

        // 7. Streaming SHA-256 mismatch fails closed.
        assert!(
            verify_reader_sha256(
                &b"tampered-load"[..],
                &sha256_hex(payload),
                payload.len() as u64
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_basepoint_and_weak_ed25519_verifying_keys() {
        // Compressed Ed25519 basepoint (known secret scalar = 1) must be rejected in any hex case.
        let basepoint_lower = "5866666666666666666666666666666666666666666666666666666666666666";
        let basepoint_upper =
            "5866666666666666666666666666666666666666666666666666666666666666".to_ascii_uppercase();
        for hex in [basepoint_lower, basepoint_upper.as_str()] {
            let err = UpdateKeyRing::from_hex_keys([("basepoint", hex)])
                .expect_err("Ed25519 basepoint must be rejected");
            assert!(err.to_string().contains("basepoint"));
        }

        // All 8 Ed25519 small-order torsion points (weak keys) must be rejected.
        const WEAK_KEYS: &[&str] = &[
            "0100000000000000000000000000000000000000000000000000000000000000",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        ];
        for weak_hex in WEAK_KEYS {
            let err = UpdateKeyRing::from_hex_keys([("weak-key", *weak_hex)])
                .expect_err("small-order Ed25519 key must be rejected");
            assert!(err.to_string().contains("weak"));
        }
    }

    #[test]
    fn rejects_malleable_and_non_canonical_ed25519_signatures() {
        let (k1, k1_hex) = test_keypair(23);
        let ring = UpdateKeyRing::from_hex_keys([("key-v1", k1_hex)]).expect("ring");

        let payload = b"strict-sig-payload";
        let manifest_bytes = sample_manifest(
            "0.2.0",
            "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app",
            payload,
        );
        let valid_sig = k1.sign(&manifest_bytes).to_bytes();

        // 1. Classic malleable signature: S' = S + L (little-endian), where L is the Ed25519
        // group order 2^252 + 27742317777372353535851937790883648493.
        const ED25519_L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable_sig = valid_sig;
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(malleable_sig[32 + i]) + u16::from(ED25519_L_LE[i]) + carry;
            malleable_sig[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L must fit in 32 bytes for canonical S < L");

        let malleable_envelope = UpdateSignatureEnvelope {
            key_id: "key-v1".to_owned(),
            signature_hex: encode_hex_lower(&malleable_sig),
        };
        assert!(
            verify_manifest_signature(&manifest_bytes, &malleable_envelope, &ring).is_err(),
            "malleable S + L signature must fail verify_strict"
        );

        // 2. Non-canonical / small-order R component (identity point) must fail verify_strict.
        let mut small_order_r_sig = valid_sig;
        small_order_r_sig[..32].fill(0);
        small_order_r_sig[0] = 0x01;
        let small_order_envelope = UpdateSignatureEnvelope {
            key_id: "key-v1".to_owned(),
            signature_hex: encode_hex_lower(&small_order_r_sig),
        };
        assert!(
            verify_manifest_signature(&manifest_bytes, &small_order_envelope, &ring).is_err(),
            "small-order R signature must fail verify_strict"
        );
    }

    #[test]
    fn rejects_missing_zero_expiry_and_zero_current_timestamp() {
        let (k1, k1_hex) = test_keypair(31);
        let ring = UpdateKeyRing::from_hex_keys([("key-v1", k1_hex)]).expect("ring");
        let payload = b"expiry-check-payload";
        let url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app";

        let build_manifest_with_expiry = |expires_at_utc_ms: Option<u64>| -> Vec<u8> {
            let mut artifacts = BTreeMap::new();
            artifacts.insert(
                "x86_64-unknown-linux-gnu".to_owned(),
                UpdateTargetArtifact {
                    target: "x86_64-unknown-linux-gnu".to_owned(),
                    url: url.to_owned(),
                    sha256: sha256_hex(payload),
                    size_bytes: payload.len() as u64,
                    archive_format: "bin".to_owned(),
                },
            );
            serde_json::to_vec(&UpdateManifest {
                schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
                channel: UpdateChannel::Stable,
                version: "0.2.0".to_owned(),
                published_at_utc: "2026-12-15T00:00:00Z".to_owned(),
                expires_at_utc_ms,
                min_supported_version: Some("0.1.0".to_owned()),
                artifacts,
            })
            .expect("serialize manifest")
        };

        // 1. Missing expires_at_utc_ms (None) must fail closed.
        let none_expiry = build_manifest_with_expiry(None);
        let none_sig = sign_manifest(&none_expiry, "key-v1", &k1);
        let err = parse_and_verify_manifest(
            &none_expiry,
            &none_sig,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            1_800_000_000_000,
        )
        .expect_err("manifest without expires_at_utc_ms must fail closed");
        assert!(err.to_string().contains("expires_at_utc_ms"));

        // 2. Zero expires_at_utc_ms (Some(0)) must fail closed.
        let zero_expiry = build_manifest_with_expiry(Some(0));
        let zero_sig = sign_manifest(&zero_expiry, "key-v1", &k1);
        let err = parse_and_verify_manifest(
            &zero_expiry,
            &zero_sig,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            1_800_000_000_000,
        )
        .expect_err("manifest with zero expires_at_utc_ms must fail closed");
        assert!(err.to_string().contains("expires_at_utc_ms"));

        // 3. Zero current timestamp (now_utc_ms == 0) must fail closed even for a valid future manifest.
        let valid_manifest = build_manifest_with_expiry(Some(1_807_776_000_000));
        let valid_sig = sign_manifest(&valid_manifest, "key-v1", &k1);
        let err = parse_and_verify_manifest(
            &valid_manifest,
            &valid_sig,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            0,
        )
        .expect_err("now_utc_ms == 0 must fail closed");
        assert!(err.to_string().contains("non-zero"));

        // 4. Unbounded far-future expiration deadlines must fail closed.
        let now = 1_800_000_000_000_u64;
        for too_far in [now + MAX_UPDATE_MANIFEST_VALIDITY_MS + 1, u64::MAX] {
            let far_manifest = build_manifest_with_expiry(Some(too_far));
            let far_sig = sign_manifest(&far_manifest, "key-v1", &k1);
            let err = parse_and_verify_manifest(
                &far_manifest,
                &far_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                now,
            )
            .expect_err("unbounded validity window must fail closed");
            assert!(err.to_string().contains("validity window"));
        }
    }

    #[test]
    fn rejects_prerelease_on_stable_and_validates_archive_format() {
        let (k1, k1_hex) = test_keypair(41);
        let ring = UpdateKeyRing::from_hex_keys([("key-v1", k1_hex)]).expect("ring");
        let payload = b"channel-and-format-payload";
        let url = "https://github.com/Gui100000/Rust-browser/releases/download/v0.2.0/browser-app";
        let now = 1_800_000_000_000_u64;

        let build_manifest =
            |channel: UpdateChannel, version: &str, archive_format: &str| -> Vec<u8> {
                let mut artifacts = BTreeMap::new();
                artifacts.insert(
                    "x86_64-unknown-linux-gnu".to_owned(),
                    UpdateTargetArtifact {
                        target: "x86_64-unknown-linux-gnu".to_owned(),
                        url: url.to_owned(),
                        sha256: sha256_hex(payload),
                        size_bytes: payload.len() as u64,
                        archive_format: archive_format.to_owned(),
                    },
                );
                serde_json::to_vec(&UpdateManifest {
                    schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
                    channel,
                    version: version.to_owned(),
                    published_at_utc: "2026-12-15T00:00:00Z".to_owned(),
                    expires_at_utc_ms: Some(now + 90 * 24 * 60 * 60 * 1000),
                    min_supported_version: Some("0.1.0".to_owned()),
                    artifacts,
                })
                .expect("serialize manifest")
            };

        // 1. Prerelease version on Stable channel must fail closed.
        let pre_on_stable = build_manifest(UpdateChannel::Stable, "0.2.0-rc.1", "bin");
        let pre_on_stable_sig = sign_manifest(&pre_on_stable, "key-v1", &k1);
        let err = parse_and_verify_manifest(
            &pre_on_stable,
            &pre_on_stable_sig,
            &ring,
            UpdateChannel::Stable,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            now,
        )
        .expect_err("prerelease version on Stable channel must fail closed");
        assert!(err.to_string().contains("prerelease"));

        // 2. Prerelease version on Prerelease channel is permitted (with bin.gz).
        let pre_on_pre = build_manifest(UpdateChannel::Prerelease, "0.2.0-rc.1", "bin.gz");
        let pre_on_pre_sig = sign_manifest(&pre_on_pre, "key-v1", &k1);
        let ok = parse_and_verify_manifest(
            &pre_on_pre,
            &pre_on_pre_sig,
            &ring,
            UpdateChannel::Prerelease,
            "0.1.0",
            "x86_64-unknown-linux-gnu",
            now,
        )
        .expect("prerelease version on Prerelease channel should succeed");
        assert!(matches!(ok, UpdateCheckOutcome::UpdateAvailable(_)));

        // 3. Archive container formats and empty archive_format must fail closed.
        for bad_fmt in ["tar.gz", "zip", "apk", "", "   ", "tgz", "exe"] {
            let bad_manifest = build_manifest(UpdateChannel::Stable, "0.2.0", bad_fmt);
            let bad_sig = sign_manifest(&bad_manifest, "key-v1", &k1);
            let err = parse_and_verify_manifest(
                &bad_manifest,
                &bad_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                now,
            )
            .expect_err("unsupported archive_format must fail closed");
            assert!(
                err.to_string().contains("archive_format"),
                "unexpected error for '{bad_fmt}': {err}"
            );
        }

        // 4. Both `bin` and `bin.gz` are accepted on Stable.
        for ok_fmt in ["bin", "bin.gz", "BIN.GZ"] {
            let ok_manifest = build_manifest(UpdateChannel::Stable, "0.2.0", ok_fmt);
            let ok_sig = sign_manifest(&ok_manifest, "key-v1", &k1);
            let ok = parse_and_verify_manifest(
                &ok_manifest,
                &ok_sig,
                &ring,
                UpdateChannel::Stable,
                "0.1.0",
                "x86_64-unknown-linux-gnu",
                now,
            )
            .expect("bin and bin.gz should succeed");
            assert!(matches!(ok, UpdateCheckOutcome::UpdateAvailable(_)));
        }
    }
}
