//! Pure-Rust Ed25519 update-manifest signer and verifier CLI (`sign-update-manifest`).
//!
//! Produces and verifies detached `update-manifest.json.sig` envelopes compatible with
//! `browser_core::updater`, using only the existing Pure-Rust `updater` feature dependencies
//! (`ed25519-dalek`, `semver`, `serde_json`, `sha2`).
//!
//! Signing seeds are accepted only via `UPDATE_SIGNING_KEY_HEX` or a `0600` owner-only key file
//! (`--key-file`) and are never accepted as command-line arguments or printed in diagnostics.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use browser_core::path_guard::validate_output_file_path;
use browser_core::updater::{
    MAX_UPDATE_MANIFEST_BYTES, MAX_UPDATE_MANIFEST_VALIDITY_MS, MAX_UPDATE_SIGNATURE_BYTES,
    UPDATE_MANIFEST_SCHEMA_VERSION, UpdateChannel, UpdateKeyRing, UpdateManifest,
    UpdateSignatureEnvelope, UpdateTargetArtifact, UpdateVersion, parse_and_verify_manifest,
    sign_manifest_bytes, validate_https_update_url, verify_manifest_signature,
};

const ENV_SIGNING_KEY_HEX: &str = "UPDATE_SIGNING_KEY_HEX";
const ENV_SIGNING_KEY_ID: &str = "UPDATE_SIGNING_KEY_ID";
const DEFAULT_VALID_DAYS: u64 = 90;
const MS_PER_DAY: u64 = 24 * 60 * 60 * 1000;
const MAX_KEY_FILE_BYTES: u64 = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum CliMode {
    SignExisting,
    GenerateAndSign,
    Verify,
    Help,
}

struct CliConfig {
    mode: CliMode,
    manifest_path: Option<PathBuf>,
    output_path: Option<PathBuf>,
    signature_path: Option<PathBuf>,
    key_id: Option<String>,
    key_file: Option<PathBuf>,
    public_key_hex: Option<String>,
    use_pinned_keys: bool,
    version: Option<String>,
    channel: Option<UpdateChannel>,
    published_at_utc: Option<String>,
    expires_at_utc_ms: Option<u64>,
    valid_days: Option<u64>,
    min_supported_version: Option<String>,
    artifacts: Vec<UpdateTargetArtifact>,
    current_version: Option<String>,
    target_triple: Option<String>,
    now_utc_ms: Option<u64>,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            mode: CliMode::SignExisting,
            manifest_path: None,
            output_path: None,
            signature_path: None,
            key_id: None,
            key_file: None,
            public_key_hex: None,
            use_pinned_keys: false,
            version: None,
            channel: None,
            published_at_utc: None,
            expires_at_utc_ms: None,
            valid_days: None,
            min_supported_version: None,
            artifacts: Vec::new(),
            current_version: None,
            target_triple: None,
            now_utc_ms: None,
        }
    }
}

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("Error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let config = parse_args(&args)?;
    match config.mode {
        CliMode::Help => {
            print_help();
            Ok(())
        }
        CliMode::SignExisting => run_sign_existing(&config),
        CliMode::GenerateAndSign => run_generate_and_sign(&config),
        CliMode::Verify => run_verify(&config),
    }
}

fn print_help() {
    println!(
        "\
sign-update-manifest — Pure-Rust Ed25519 update-manifest signer and verifier

USAGE:
  Sign an existing update-manifest.json:
    sign-update-manifest --manifest <PATH> [--output <PATH>] [--key-id <ID>] [--key-file <0600-PATH>]

  Generate and sign a canonical update-manifest.json:
    sign-update-manifest --generate --manifest <PATH> --version <SEMVER> \\
      --artifact <TARGET>=<HTTPS_URL>,<SHA256_HEX>,<SIZE_BYTES>[,<bin|bin.gz>] \\
      [--channel <stable|prerelease>] [--valid-days <N> | --expires-at-ms <UTC_MS>] \\
      [--published-at <RFC3339>] [--min-supported-version <SEMVER>] \\
      [--output <PATH>] [--key-id <ID>] [--key-file <0600-PATH>]

  Verify a signed manifest and detached signature:
    sign-update-manifest --verify --manifest <PATH> [--signature <PATH>] \\
      (--public-key-hex <64-HEX> [--key-id <ID>] | --pinned) \\
      [--channel <stable|prerelease>] [--current-version <SEMVER>] \\
      [--target <TRIPLE>] [--now-utc-ms <UTC_MS>]

KEY MATERIAL (NEVER PASS ON COMMAND LINE):
  UPDATE_SIGNING_KEY_HEX   64-character lowercase hex Ed25519 32-byte seed (used unless --key-file is set)
  UPDATE_SIGNING_KEY_ID    Stable key identifier embedded in update-manifest.json.sig (overridden by --key-id)
  --key-file <PATH>        Path to a regular file containing the 64-character hex seed (must be 0600 on Unix)"
    );
}

fn parse_args(args: &[String]) -> Result<CliConfig, String> {
    if args.is_empty() {
        return Err(
            "no arguments provided. Run 'sign-update-manifest --help' to see supported options."
                .to_owned(),
        );
    }

    let mut cfg = CliConfig::default();
    let mut generate_requested = false;
    let mut verify_requested = false;
    let mut index = 0usize;

    while index < args.len() {
        let arg = args[index].as_str();
        match arg {
            "-h" | "--help" => {
                cfg.mode = CliMode::Help;
                return Ok(cfg);
            }
            "--key" | "--seed" | "--signing-key" | "--signing-key-hex" | "--private-key"
            | "--private-key-hex" => {
                return Err(format!(
                    "flag '{arg}' is not allowed because command-line arguments can be exposed in process listings. \
                     Provide the 32-byte Ed25519 hex seed via environment variable {ENV_SIGNING_KEY_HEX} or a 0600 file with --key-file."
                ));
            }
            "--generate" => {
                generate_requested = true;
            }
            "--verify" => {
                verify_requested = true;
            }
            "--pinned" => {
                cfg.use_pinned_keys = true;
            }
            "--manifest" => {
                let value = next_value(args, &mut index, "--manifest")?;
                cfg.manifest_path = Some(PathBuf::from(value));
            }
            "--output" => {
                let value = next_value(args, &mut index, "--output")?;
                cfg.output_path = Some(PathBuf::from(value));
            }
            "--signature" => {
                let value = next_value(args, &mut index, "--signature")?;
                cfg.signature_path = Some(PathBuf::from(value));
            }
            "--key-id" => {
                let value = next_value(args, &mut index, "--key-id")?;
                cfg.key_id = Some(value.to_owned());
            }
            "--key-file" => {
                let value = next_value(args, &mut index, "--key-file")?;
                cfg.key_file = Some(PathBuf::from(value));
            }
            "--public-key-hex" => {
                let value = next_value(args, &mut index, "--public-key-hex")?;
                cfg.public_key_hex = Some(value.to_owned());
            }
            "--version" => {
                let value = next_value(args, &mut index, "--version")?;
                cfg.version = Some(value.to_owned());
            }
            "--channel" => {
                let value = next_value(args, &mut index, "--channel")?;
                let parsed = UpdateChannel::from_str(value).map_err(|err| err.to_string())?;
                cfg.channel = Some(parsed);
            }
            "--published-at" => {
                let value = next_value(args, &mut index, "--published-at")?;
                cfg.published_at_utc = Some(value.to_owned());
            }
            "--expires-at-ms" => {
                let value = next_value(args, &mut index, "--expires-at-ms")?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    format!(
                        "invalid value '{value}' for --expires-at-ms; expected a positive integer UTC timestamp in milliseconds."
                    )
                })?;
                cfg.expires_at_utc_ms = Some(parsed);
            }
            "--valid-days" => {
                let value = next_value(args, &mut index, "--valid-days")?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    format!(
                        "invalid value '{value}' for --valid-days; expected a positive number of days."
                    )
                })?;
                cfg.valid_days = Some(parsed);
            }
            "--min-supported-version" => {
                let value = next_value(args, &mut index, "--min-supported-version")?;
                cfg.min_supported_version = Some(value.to_owned());
            }
            "--artifact" => {
                let value = next_value(args, &mut index, "--artifact")?;
                cfg.artifacts.push(parse_artifact_spec(value)?);
            }
            "--current-version" => {
                let value = next_value(args, &mut index, "--current-version")?;
                cfg.current_version = Some(value.to_owned());
            }
            "--target" => {
                let value = next_value(args, &mut index, "--target")?;
                cfg.target_triple = Some(value.to_owned());
            }
            "--now-utc-ms" => {
                let value = next_value(args, &mut index, "--now-utc-ms")?;
                let parsed = value.parse::<u64>().map_err(|_| {
                    format!(
                        "invalid value '{value}' for --now-utc-ms; expected a positive integer UTC timestamp in milliseconds."
                    )
                })?;
                cfg.now_utc_ms = Some(parsed);
            }
            other => {
                if other.starts_with("--key=")
                    || other.starts_with("--seed=")
                    || other.starts_with("--signing-key=")
                    || other.starts_with("--signing-key-hex=")
                    || other.starts_with("--private-key=")
                    || other.starts_with("--private-key-hex=")
                {
                    return Err(format!(
                        "passing signing key material via command-line arguments is forbidden. \
                         Provide the 32-byte Ed25519 hex seed via environment variable {ENV_SIGNING_KEY_HEX} or a 0600 file with --key-file."
                    ));
                }
                return Err(format!(
                    "unrecognized argument '{other}'. Run 'sign-update-manifest --help' to see supported options."
                ));
            }
        }
        index += 1;
    }

    if generate_requested && verify_requested {
        return Err("cannot combine --generate and --verify in the same invocation.".to_owned());
    }
    if verify_requested {
        cfg.mode = CliMode::Verify;
    } else if generate_requested || cfg.version.is_some() || !cfg.artifacts.is_empty() {
        cfg.mode = CliMode::GenerateAndSign;
    }

    Ok(cfg)
}

fn next_value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> Result<&'a str, String> {
    let next = *index + 1;
    if next >= args.len() {
        return Err(format!("missing value for {flag}."));
    }
    *index = next;
    Ok(args[next].as_str())
}

fn parse_artifact_spec(spec: &str) -> Result<UpdateTargetArtifact, String> {
    let (target_raw, rest) = spec.split_once('=').ok_or_else(|| {
        "invalid --artifact format; expected <TARGET>=<HTTPS_URL>,<SHA256_HEX>,<SIZE_BYTES>[,<bin|bin.gz>]."
            .to_owned()
    })?;
    let target = target_raw.trim();
    if target.is_empty() {
        return Err("artifact target triple before '=' must not be empty.".to_owned());
    }
    let parts: Vec<&str> = rest.split(',').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(format!(
            "invalid --artifact entry for '{target}'; expected 3 or 4 comma-separated fields: <HTTPS_URL>,<SHA256_HEX>,<SIZE_BYTES>[,<bin|bin.gz>]."
        ));
    }
    let url = validate_https_update_url(parts[0])
        .map_err(|err| format!("invalid artifact URL for '{target}': {err}"))?;
    let sha256 = parts[1].trim().to_ascii_lowercase();
    validate_sha256_hex(&sha256)
        .map_err(|err| format!("invalid artifact SHA-256 digest for '{target}': {err}"))?;
    let size_bytes = parts[2].trim().parse::<u64>().map_err(|_| {
        format!(
            "invalid artifact size_bytes '{}' for '{target}'; expected a positive integer.",
            parts[2].trim()
        )
    })?;
    if size_bytes == 0 {
        return Err(format!(
            "artifact size_bytes for '{target}' must be greater than zero."
        ));
    }
    let archive_format = if parts.len() == 4 {
        parts[3].trim().to_ascii_lowercase()
    } else {
        "bin.gz".to_owned()
    };
    if !matches!(archive_format.as_str(), "bin" | "bin.gz") {
        return Err(format!(
            "unsupported archive format '{archive_format}' for '{target}'; expected 'bin' or 'bin.gz'."
        ));
    }

    Ok(UpdateTargetArtifact {
        target: target.to_owned(),
        url,
        sha256,
        size_bytes,
        archive_format,
    })
}

fn run_sign_existing(cfg: &CliConfig) -> Result<(), String> {
    let manifest_path = cfg.manifest_path.as_ref().ok_or_else(|| {
        "missing required --manifest <PATH> argument. Run 'sign-update-manifest --help' for usage."
            .to_owned()
    })?;
    let output_path = cfg
        .output_path
        .clone()
        .unwrap_or_else(|| default_signature_path(manifest_path));

    let manifest_bytes = read_bounded_file(manifest_path, MAX_UPDATE_MANIFEST_BYTES, "manifest")?;
    let manifest = validate_manifest_payload(&manifest_bytes)?;

    let key_id = resolve_key_id(cfg)?;
    let signing_seed = load_signing_seed(cfg)?;

    let (verifying_hex, envelope) = sign_manifest_bytes(&signing_seed, &key_id, &manifest_bytes)
        .map_err(|err| format!("failed to sign update manifest: {err}"))?;

    self_verify_signature(&manifest_bytes, &envelope, &verifying_hex)?;
    write_signature_envelope(&output_path, &envelope)?;

    println!(
        "Signed update manifest '{}' (version {}, channel {}, {} target(s)) -> '{}' using key_id '{}' (verifying key {}).",
        manifest_path.display(),
        manifest.version,
        manifest.channel,
        manifest.artifacts.len(),
        output_path.display(),
        envelope.key_id,
        verifying_hex
    );
    Ok(())
}

fn run_generate_and_sign(cfg: &CliConfig) -> Result<(), String> {
    let manifest_path = cfg.manifest_path.as_ref().ok_or_else(|| {
        "missing required --manifest <PATH> argument for --generate mode.".to_owned()
    })?;
    let version_raw = cfg.version.as_deref().ok_or_else(|| {
        "missing required --version <SEMVER> argument for --generate mode.".to_owned()
    })?;
    let parsed_version = UpdateVersion::parse(version_raw.trim())
        .map_err(|err| format!("invalid semantic version '{version_raw}': {err}"))?;
    let channel = cfg.channel.unwrap_or(UpdateChannel::Stable);
    if channel == UpdateChannel::Stable && !parsed_version.pre.is_empty() {
        return Err(format!(
            "prerelease version '{parsed_version}' cannot be published on the 'stable' channel; pass --channel prerelease."
        ));
    }
    if cfg.artifacts.is_empty() {
        return Err(
            "at least one --artifact <TARGET>=<HTTPS_URL>,<SHA256_HEX>,<SIZE_BYTES>[,<bin|bin.gz>] entry is required in --generate mode."
                .to_owned(),
        );
    }

    let now_ms = current_utc_ms()?;
    let published_at_utc = match cfg.published_at_utc.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw.trim().to_owned(),
        Some(_) => {
            return Err("--published-at must not be empty when provided.".to_owned());
        }
        None => format_utc_rfc3339(now_ms),
    };

    let expires_at_utc_ms = match (cfg.expires_at_utc_ms, cfg.valid_days) {
        (Some(_), Some(_)) => {
            return Err("specify either --expires-at-ms or --valid-days, not both.".to_owned());
        }
        (Some(ts), None) => {
            if ts == 0 {
                return Err("--expires-at-ms must be greater than zero.".to_owned());
            }
            ts
        }
        (None, Some(days)) => {
            if days == 0 {
                return Err("--valid-days must be greater than zero.".to_owned());
            }
            let window_ms = days
                .checked_mul(MS_PER_DAY)
                .ok_or_else(|| "validity duration overflowed timestamp range.".to_owned())?;
            if window_ms > MAX_UPDATE_MANIFEST_VALIDITY_MS {
                return Err(format!(
                    "--valid-days exceeds the maximum allowed validity window of {} days.",
                    MAX_UPDATE_MANIFEST_VALIDITY_MS / MS_PER_DAY
                ));
            }
            now_ms
                .checked_add(window_ms)
                .ok_or_else(|| "expiration timestamp overflowed u64 range.".to_owned())?
        }
        (None, None) => now_ms
            .checked_add(DEFAULT_VALID_DAYS * MS_PER_DAY)
            .ok_or_else(|| "expiration timestamp overflowed u64 range.".to_owned())?,
    };

    if let Some(ref min_ver) = cfg.min_supported_version {
        let _ = UpdateVersion::parse(min_ver.trim())
            .map_err(|err| format!("invalid --min-supported-version '{min_ver}': {err}"))?;
    }

    let mut artifacts = BTreeMap::new();
    for artifact in &cfg.artifacts {
        if artifacts.contains_key(&artifact.target) {
            return Err(format!(
                "duplicate --artifact entry for target '{}'.",
                artifact.target
            ));
        }
        artifacts.insert(artifact.target.clone(), artifact.clone());
    }

    let manifest = UpdateManifest {
        schema_version: UPDATE_MANIFEST_SCHEMA_VERSION,
        channel,
        version: parsed_version.to_string(),
        published_at_utc,
        expires_at_utc_ms: Some(expires_at_utc_ms),
        min_supported_version: cfg.min_supported_version.clone(),
        artifacts,
    };

    let mut manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|err| format!("failed to serialize canonical update manifest JSON: {err}"))?;
    manifest_json.push('\n');
    let manifest_bytes = manifest_json.into_bytes();

    let _ = validate_manifest_payload(&manifest_bytes)?;

    let key_id = resolve_key_id(cfg)?;
    let signing_seed = load_signing_seed(cfg)?;
    let (verifying_hex, envelope) = sign_manifest_bytes(&signing_seed, &key_id, &manifest_bytes)
        .map_err(|err| format!("failed to sign generated update manifest: {err}"))?;

    self_verify_signature(&manifest_bytes, &envelope, &verifying_hex)?;

    let output_path = cfg
        .output_path
        .clone()
        .unwrap_or_else(|| default_signature_path(manifest_path));

    write_public_artifact(manifest_path, &manifest_bytes, "update manifest")?;
    write_signature_envelope(&output_path, &envelope)?;

    println!(
        "Generated and signed update manifest '{}' (version {}, channel {}, {} target(s)) -> '{}' using key_id '{}' (verifying key {}).",
        manifest_path.display(),
        manifest.version,
        manifest.channel,
        manifest.artifacts.len(),
        output_path.display(),
        envelope.key_id,
        verifying_hex
    );
    Ok(())
}

fn run_verify(cfg: &CliConfig) -> Result<(), String> {
    let manifest_path = cfg.manifest_path.as_ref().ok_or_else(|| {
        "missing required --manifest <PATH> argument for --verify mode.".to_owned()
    })?;
    let signature_path = cfg
        .signature_path
        .clone()
        .or_else(|| cfg.output_path.clone())
        .unwrap_or_else(|| default_signature_path(manifest_path));

    let manifest_bytes = read_bounded_file(manifest_path, MAX_UPDATE_MANIFEST_BYTES, "manifest")?;
    let signature_bytes = read_bounded_file(
        &signature_path,
        MAX_UPDATE_SIGNATURE_BYTES,
        "signature envelope",
    )?;

    let envelope: UpdateSignatureEnvelope = serde_json::from_slice(&signature_bytes)
        .map_err(|err| format!("failed to parse signature envelope JSON: {err}"))?;

    let key_ring = if cfg.use_pinned_keys {
        if cfg.public_key_hex.is_some() {
            return Err("specify either --pinned or --public-key-hex, not both.".to_owned());
        }
        UpdateKeyRing::default_pinned().map_err(|err| err.to_string())?
    } else if let Some(ref pub_hex) = cfg.public_key_hex {
        let expected_key_id = cfg
            .key_id
            .clone()
            .or_else(|| {
                env::var(ENV_SIGNING_KEY_ID)
                    .ok()
                    .filter(|v| !v.trim().is_empty())
            })
            .unwrap_or_else(|| envelope.key_id.clone());
        UpdateKeyRing::from_hex_keys([(expected_key_id, pub_hex.as_str())])
            .map_err(|err| err.to_string())?
    } else {
        return Err(
            "verification requires either --public-key-hex <64-HEX> or --pinned.".to_owned(),
        );
    };

    verify_manifest_signature(&manifest_bytes, &envelope, &key_ring)
        .map_err(|err| format!("signature verification failed: {err}"))?;

    let manifest = validate_manifest_payload(&manifest_bytes)?;
    let expected_channel = cfg.channel.unwrap_or(manifest.channel);
    let now_ms = match cfg.now_utc_ms {
        Some(ts) => ts,
        None => current_utc_ms()?,
    };
    let current_version = cfg.current_version.as_deref().unwrap_or("0.0.0");

    if let Some(ref target) = cfg.target_triple {
        let _ = parse_and_verify_manifest(
            &manifest_bytes,
            &signature_bytes,
            &key_ring,
            expected_channel,
            current_version,
            target,
            now_ms,
        )
        .map_err(|err| format!("manifest verification failed: {err}"))?;
    } else {
        for target in manifest.artifacts.keys() {
            let _ = parse_and_verify_manifest(
                &manifest_bytes,
                &signature_bytes,
                &key_ring,
                expected_channel,
                current_version,
                target,
                now_ms,
            )
            .map_err(|err| format!("manifest verification failed for target '{target}': {err}"))?;
        }
    }

    println!(
        "Verified update manifest '{}' against '{}' (version {}, channel {}, key_id '{}', {} target(s)).",
        manifest_path.display(),
        signature_path.display(),
        manifest.version,
        manifest.channel,
        envelope.key_id,
        manifest.artifacts.len()
    );
    Ok(())
}

fn self_verify_signature(
    manifest_bytes: &[u8],
    envelope: &UpdateSignatureEnvelope,
    verifying_hex: &str,
) -> Result<(), String> {
    let key_ring = UpdateKeyRing::from_hex_keys([(envelope.key_id.as_str(), verifying_hex)])
        .map_err(|err| format!("self-check failed while constructing verifying key ring: {err}"))?;
    verify_manifest_signature(manifest_bytes, envelope, &key_ring)
        .map_err(|err| format!("self-check failed immediately after signing: {err}"))
}

fn validate_manifest_payload(manifest_bytes: &[u8]) -> Result<UpdateManifest, String> {
    if manifest_bytes.is_empty() {
        return Err("update manifest file is empty.".to_owned());
    }
    if manifest_bytes.len() > MAX_UPDATE_MANIFEST_BYTES {
        return Err(format!(
            "update manifest exceeds the maximum permitted size of {MAX_UPDATE_MANIFEST_BYTES} bytes."
        ));
    }
    let manifest: UpdateManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| format!("update manifest is not valid JSON: {err}"))?;
    if manifest.schema_version != UPDATE_MANIFEST_SCHEMA_VERSION {
        return Err(format!(
            "unsupported manifest schema_version {}; expected {UPDATE_MANIFEST_SCHEMA_VERSION}.",
            manifest.schema_version
        ));
    }
    let parsed_ver = UpdateVersion::parse(manifest.version.trim())
        .map_err(|err| format!("invalid manifest version '{}': {err}", manifest.version))?;
    if manifest.channel == UpdateChannel::Stable && !parsed_ver.pre.is_empty() {
        return Err(format!(
            "prerelease version '{parsed_ver}' is forbidden on the 'stable' channel."
        ));
    }
    if manifest.published_at_utc.trim().is_empty() {
        return Err("manifest field 'published_at_utc' must not be empty.".to_owned());
    }
    match manifest.expires_at_utc_ms {
        Some(ts) if ts > 0 => {}
        _ => {
            return Err(
                "manifest field 'expires_at_utc_ms' must be a non-zero UTC millisecond timestamp."
                    .to_owned(),
            );
        }
    }
    if manifest.artifacts.is_empty() {
        return Err("manifest must contain at least one target artifact.".to_owned());
    }
    for (target_key, artifact) in &manifest.artifacts {
        if artifact.target != *target_key {
            return Err(format!(
                "artifact target mismatch: map key '{target_key}' does not match entry target '{}'.",
                artifact.target
            ));
        }
        validate_https_update_url(&artifact.url)
            .map_err(|err| format!("invalid artifact URL for '{target_key}': {err}"))?;
        validate_sha256_hex(&artifact.sha256)
            .map_err(|err| format!("invalid artifact SHA-256 digest for '{target_key}': {err}"))?;
        if artifact.size_bytes == 0 {
            return Err(format!(
                "artifact size_bytes for '{target_key}' must be greater than zero."
            ));
        }
        let fmt = artifact.archive_format.trim().to_ascii_lowercase();
        if !matches!(fmt.as_str(), "bin" | "bin.gz") {
            return Err(format!(
                "unsupported archive_format '{}' for '{target_key}'; expected 'bin' or 'bin.gz'.",
                artifact.archive_format
            ));
        }
    }
    Ok(manifest)
}

fn resolve_key_id(cfg: &CliConfig) -> Result<String, String> {
    let raw = if let Some(ref flag_id) = cfg.key_id {
        flag_id.clone()
    } else {
        env::var(ENV_SIGNING_KEY_ID).map_err(|_| {
            format!(
                "missing signing key identifier. Set {ENV_SIGNING_KEY_ID} or pass --key-id <ID>."
            )
        })?
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "signing key identifier must not be empty (check {ENV_SIGNING_KEY_ID} or --key-id)."
        ));
    }
    Ok(trimmed.to_owned())
}

fn load_signing_seed(cfg: &CliConfig) -> Result<[u8; 32], String> {
    let raw_hex = if let Some(ref key_path) = cfg.key_file {
        read_private_key_file(key_path)?
    } else {
        env::var(ENV_SIGNING_KEY_HEX).map_err(|_| {
            format!(
                "missing Ed25519 signing seed. Set {ENV_SIGNING_KEY_HEX} or provide a 0600 file with --key-file <PATH>."
            )
        })?
    };

    decode_32_byte_hex_seed(&raw_hex)
}

fn read_private_key_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|err| format!("unable to inspect key file '{}': {err}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "key file '{}' must not be a symbolic link.",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "key file '{}' must be a regular file.",
            path.display()
        ));
    }
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "key file '{}' is larger than expected ({} bytes); expected a 64-character hex seed.",
            path.display(),
            meta.len()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(format!(
                "key file '{}' has overly permissive Unix permissions ({mode:04o}); run 'chmod 600' so only the owner can read it.",
                path.display()
            ));
        }
    }

    let mut file = File::open(path)
        .map_err(|err| format!("unable to open key file '{}': {err}", path.display()))?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|err| format!("unable to read key file '{}': {err}", path.display()))?;
    Ok(contents)
}

fn decode_32_byte_hex_seed(raw_hex: &str) -> Result<[u8; 32], String> {
    let trimmed = raw_hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "invalid Ed25519 signing seed length: expected 64 hexadecimal characters (32 bytes), got {}.",
            trimmed.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("Ed25519 signing seed contains a non-hexadecimal character.".to_owned()),
    }
}

fn validate_sha256_hex(hex: &str) -> Result<(), String> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "expected 64 hexadecimal characters, got {}.",
            trimmed.len()
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("contains non-hexadecimal characters.".to_owned());
    }
    Ok(())
}

fn read_bounded_file(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::metadata(path)
        .map_err(|err| format!("unable to read {label} '{}': {err}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "{label} path '{}' is not a regular file.",
            path.display()
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} '{}' exceeds maximum allowed size of {max_bytes} bytes.",
            path.display()
        ));
    }
    let mut file = File::open(path)
        .map_err(|err| format!("unable to open {label} '{}': {err}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.read_to_end(&mut buf)
        .map_err(|err| format!("unable to read {label} '{}': {err}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds maximum allowed size of {max_bytes} bytes.",
            path.display()
        ));
    }
    Ok(buf)
}

fn write_signature_envelope(path: &Path, envelope: &UpdateSignatureEnvelope) -> Result<(), String> {
    let mut json = serde_json::to_string_pretty(envelope)
        .map_err(|err| format!("failed to serialize signature envelope JSON: {err}"))?;
    json.push('\n');
    write_public_artifact(path, json.as_bytes(), "signature envelope")
}

fn write_public_artifact(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    validate_output_file_path(path, label)
        .map_err(|err| format!("invalid {label} output path '{}': {err}", path.display()))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| {
            format!(
                "unable to create parent directory '{}' for {label}: {err}",
                parent.display()
            )
        })?;
    }
    fs::write(path, bytes)
        .map_err(|err| format!("unable to write {label} '{}': {err}", path.display()))
}

fn default_signature_path(manifest_path: &Path) -> PathBuf {
    let mut raw = manifest_path.as_os_str().to_os_string();
    raw.push(".sig");
    PathBuf::from(raw)
}

fn current_utc_ms() -> Result<u64, String> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "system clock is earlier than the Unix epoch.".to_owned())?;
    u64::try_from(duration.as_millis())
        .map_err(|_| "system clock timestamp overflowed u64 milliseconds.".to_owned())
}

fn format_utc_rfc3339(utc_ms: u64) -> String {
    let total_secs = utc_ms / 1000;
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm (pure integer, no external date crate).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}
