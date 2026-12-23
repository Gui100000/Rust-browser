//! Loopback bearer secret resolution, operator control secret isolation, owner-only runtime token
//! file persistence, and non-sensitive `stderr` authentication notices.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use agent_mcp::LaunchSecret;
use browser_core::secure_fs::{ensure_private_dir, write_file_atomic};

/// Environment variable used to supply an explicit loopback bearer token for `--mcp-http` and
/// `--remote-debugging-port`.
///
/// Passing secrets via environment variable avoids exposing bearer tokens in CLI process listings.
pub const LAUNCH_SECRET_ENV_VAR: &str = "RUST_BROWSER_LAUNCH_SECRET";

/// Source from which a loopback [`LaunchSecret`] was obtained at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchSecretSource {
    /// Loaded from the [`LAUNCH_SECRET_ENV_VAR`] environment variable.
    Environment,
    /// Auto-generated at startup using the operating system CSPRNG (256-bit hex token).
    Generated,
}

/// Resolved loopback [`LaunchSecret`] together with its provenance.
#[derive(Debug, Clone)]
pub struct ResolvedLaunchSecret {
    /// Active bearer secret (redacted in `Debug` and zeroized on `Drop`).
    pub secret: LaunchSecret,
    /// Provenance indicating whether the secret came from the environment or CSPRNG generation.
    pub source: LaunchSecretSource,
}

impl ResolvedLaunchSecret {
    /// Environment variable used to supply an explicit loopback operator control bearer token
    /// for `/control/*` endpoints when `--mcp-http` is enabled.
    ///
    /// Must be distinct from [`LAUNCH_SECRET_ENV_VAR`]. Passing secrets via environment variable
    /// avoids exposing bearer tokens in CLI process listings.
    pub const OPERATOR_CONTROL_SECRET_ENV_VAR: &'static str =
        "RUST_BROWSER_OPERATOR_CONTROL_SECRET";

    /// Resolves a distinct operator control [`LaunchSecret`] from an optional environment
    /// variable value, or generates a fresh 256-bit CSPRNG secret when `env_value` is `None`.
    ///
    /// Fails closed if `env_value` is invalid or if the resolved operator secret aliases
    /// `agent_launch_secret` (verified via constant-time comparison).
    ///
    /// # Errors
    /// Returns a plain-language error message (without echoing any token value) if `env_value` is
    /// empty or contains whitespace/control characters, if the operator secret equals
    /// `agent_launch_secret`, or if the OS CSPRNG fails.
    pub fn resolve_operator_control_from_env_value(
        env_value: Option<&str>,
        agent_launch_secret: Option<&LaunchSecret>,
    ) -> Result<Self, String> {
        let resolved = if let Some(raw) = env_value {
            let secret = LaunchSecret::from_token(raw).ok_or_else(|| {
                format!(
                    "{} is set but invalid: provide a non-empty token without spaces or control characters, or unset it to auto-generate an operator control token",
                    Self::OPERATOR_CONTROL_SECRET_ENV_VAR
                )
            })?;
            Self {
                secret,
                source: LaunchSecretSource::Environment,
            }
        } else {
            let secret = LaunchSecret::generate().map_err(|err| {
                format!(
                    "failed to generate a cryptographic operator control token from the operating system CSPRNG: {err}"
                )
            })?;
            Self {
                secret,
                source: LaunchSecretSource::Generated,
            }
        };

        if let Some(launch_secret) = agent_launch_secret
            && resolved.secret.constant_time_eq(launch_secret)
        {
            return Err(format!(
                "{} must be distinct from {}; refusing to start with aliased agent and operator control secrets",
                Self::OPERATOR_CONTROL_SECRET_ENV_VAR,
                LAUNCH_SECRET_ENV_VAR
            ));
        }

        Ok(resolved)
    }

    /// Resolves a distinct operator control [`LaunchSecret`] from
    /// [`Self::OPERATOR_CONTROL_SECRET_ENV_VAR`] if set, or generates a fresh 256-bit CSPRNG
    /// secret by default.
    ///
    /// Fails closed if the resolved operator control secret aliases `agent_launch_secret`.
    ///
    /// # Errors
    /// Returns a plain-language error message (without echoing any secret value) if
    /// [`Self::OPERATOR_CONTROL_SECRET_ENV_VAR`] contains invalid UTF-8 or whitespace/control
    /// characters, if it aliases `agent_launch_secret`, or if the OS CSPRNG fails.
    pub fn resolve_operator_control(
        agent_launch_secret: Option<&LaunchSecret>,
    ) -> Result<Self, String> {
        match env::var(Self::OPERATOR_CONTROL_SECRET_ENV_VAR) {
            Ok(raw) => {
                Self::resolve_operator_control_from_env_value(Some(&raw), agent_launch_secret)
            }
            Err(env::VarError::NotPresent) => {
                Self::resolve_operator_control_from_env_value(None, agent_launch_secret)
            }
            Err(env::VarError::NotUnicode(_)) => Err(format!(
                "{} contains invalid UTF-8; provide a valid token without spaces or control characters, or unset it to auto-generate an operator control token",
                Self::OPERATOR_CONTROL_SECRET_ENV_VAR
            )),
        }
    }
}

/// RAII handle for an owner-only (`0o600` on Unix) runtime bearer token file.
///
/// Dropping this handle removes the token file from disk on clean shutdown.
#[derive(Debug)]
pub struct RuntimeLaunchSecretFile {
    path: PathBuf,
}

impl RuntimeLaunchSecretFile {
    /// Returns the filesystem path of the owner-only runtime bearer token file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the per-process runtime operator control bearer token file path inside `dir`.
    #[must_use]
    pub fn operator_control_file_path(dir: &Path) -> PathBuf {
        dir.join(format!(
            "operator-control-secret-{}.token",
            std::process::id()
        ))
    }

    /// Writes an operator control `secret` to an owner-only (`0o600` on Unix) runtime token file
    /// (`operator-control-secret-<pid>.token`) inside `dir` using symlink-safe directory creation
    /// and atomic file replacement.
    ///
    /// Returns a [`RuntimeLaunchSecretFile`] RAII handle that deletes the token file on clean drop.
    ///
    /// # Errors
    /// Returns an [`io::Error`] if `dir` fails validation or creating/writing the token file fails.
    pub fn write_operator_control_secret(dir: &Path, secret: &LaunchSecret) -> io::Result<Self> {
        ensure_private_dir(dir, "runtime operator control secret directory")?;
        let token_path = Self::operator_control_file_path(dir);
        let mut contents = format!("{}\n", secret.as_str()).into_bytes();
        let write_res = write_file_atomic(&token_path, &contents);
        contents.fill(0);
        write_res?;
        Ok(Self { path: token_path })
    }

    /// Formats a plain-language `stderr` startup notice explaining how local operators authenticate
    /// to `/control/*` endpoints using only non-sensitive metadata (whether the environment
    /// variable is active and the owner-only file path, never any raw bearer value).
    #[must_use]
    pub fn format_operator_control_stderr_notice(
        from_env: bool,
        notice_file_path: Option<&Path>,
    ) -> String {
        match (from_env, notice_file_path) {
            (false, Some(path)) => format!(
                "Rust-browser operator control auth enabled: wrote owner-only operator token file to '{}'\n\
                 Rust-browser operator control setup: send header 'Authorization: Bearer <token>' on /control/* using the token in '{}', or set {} before launch.",
                path.display(),
                path.display(),
                ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR,
            ),
            (false, None) => format!(
                "Rust-browser operator control auth enabled: generated a per-launch operator token. Send header 'Authorization: Bearer <token>' on /control/*, or set {} before launch.",
                ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR,
            ),
            (true, _) => format!(
                "Rust-browser operator control auth enabled: using bearer token from {}. Send header 'Authorization: Bearer <token>' on /control/* requests.",
                ResolvedLaunchSecret::OPERATOR_CONTROL_SECRET_ENV_VAR,
            ),
        }
    }
}

impl Drop for RuntimeLaunchSecretFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Resolves a loopback [`LaunchSecret`] from an optional environment variable value, or generates
/// a fresh 256-bit CSPRNG secret when `env_value` is `None`.
///
/// # Errors
/// Returns a plain-language error message (without echoing the invalid token) if `env_value` is
/// `Some` but empty or contains ASCII whitespace/control characters, or if the OS CSPRNG fails.
pub fn resolve_launch_secret_from_env_value(
    env_value: Option<&str>,
) -> Result<ResolvedLaunchSecret, String> {
    if let Some(raw) = env_value {
        let secret = LaunchSecret::from_token(raw).ok_or_else(|| {
            format!(
                "{LAUNCH_SECRET_ENV_VAR} is set but invalid: provide a non-empty token without spaces or control characters, or unset it to auto-generate a launch token"
            )
        })?;
        return Ok(ResolvedLaunchSecret {
            secret,
            source: LaunchSecretSource::Environment,
        });
    }

    let secret = LaunchSecret::generate().map_err(|err| {
        format!(
            "failed to generate a cryptographic launch token from the operating system CSPRNG: {err}"
        )
    })?;
    Ok(ResolvedLaunchSecret {
        secret,
        source: LaunchSecretSource::Generated,
    })
}

/// Resolves a loopback [`LaunchSecret`] from [`LAUNCH_SECRET_ENV_VAR`] if set, or generates a
/// fresh 256-bit CSPRNG secret by default.
///
/// # Errors
/// Returns a plain-language error message (without echoing any secret value) if
/// [`LAUNCH_SECRET_ENV_VAR`] contains invalid UTF-8 or whitespace/control characters, or if the
/// OS CSPRNG fails.
pub fn resolve_launch_secret() -> Result<ResolvedLaunchSecret, String> {
    match env::var(LAUNCH_SECRET_ENV_VAR) {
        Ok(raw) => resolve_launch_secret_from_env_value(Some(&raw)),
        Err(env::VarError::NotPresent) => resolve_launch_secret_from_env_value(None),
        Err(env::VarError::NotUnicode(_)) => Err(format!(
            "{LAUNCH_SECRET_ENV_VAR} contains invalid UTF-8; provide a valid token without spaces or control characters, or unset it to auto-generate a launch token"
        )),
    }
}

/// Returns the per-process runtime bearer token file path inside `dir`.
#[must_use]
pub fn runtime_auth_file_path(dir: &Path) -> PathBuf {
    dir.join(format!("launch-secret-{}.token", std::process::id()))
}

/// Writes `secret` to an owner-only (`0o600` on Unix) runtime token file inside `dir` using
/// symlink-safe directory creation and atomic file replacement.
///
/// Returns a [`RuntimeLaunchSecretFile`] RAII handle that deletes the token file on clean drop.
///
/// # Errors
/// Returns an [`io::Error`] if `dir` fails validation or creating/writing the token file fails.
pub fn write_runtime_launch_secret_file(
    dir: &Path,
    secret: &LaunchSecret,
) -> io::Result<RuntimeLaunchSecretFile> {
    ensure_private_dir(dir, "runtime launch secret directory")?;
    let token_path = runtime_auth_file_path(dir);
    let mut contents = format!("{}\n", secret.as_str()).into_bytes();
    let write_res = write_file_atomic(&token_path, &contents);
    contents.fill(0);
    write_res?;
    Ok(RuntimeLaunchSecretFile { path: token_path })
}

/// Formats a plain-language `stderr` startup notice explaining how authorized local clients
/// authenticate with `Authorization: Bearer` using only non-sensitive metadata (whether the
/// environment variable is active and the owner-only file path, never any raw bearer value).
#[must_use]
pub fn format_loopback_auth_stderr_notice(
    from_env: bool,
    notice_file_path: Option<&Path>,
) -> String {
    match (from_env, notice_file_path) {
        (false, Some(path)) => format!(
            "Rust-browser loopback auth enabled: wrote owner-only bearer token file to '{}'\n\
             Rust-browser loopback auth setup: send header 'Authorization: Bearer <token>' using the token in '{}', or set RUST_BROWSER_LAUNCH_SECRET before launch.",
            path.display(),
            path.display(),
        ),
        (false, None) => "Rust-browser loopback auth enabled: generated a per-launch bearer token. Send header 'Authorization: Bearer <token>', or set RUST_BROWSER_LAUNCH_SECRET before launch."
            .to_owned(),
        (true, _) => "Rust-browser loopback auth enabled: using bearer token from RUST_BROWSER_LAUNCH_SECRET. Send header 'Authorization: Bearer <token>' on MCP HTTP and CDP requests."
            .to_owned(),
    }
}

/// Formats a plain-language `stderr` startup notice explaining how authorized local clients
/// authenticate with `Authorization: Bearer` without ever printing the raw secret token.
#[must_use]
pub fn format_launch_secret_stderr_notice(
    source: LaunchSecretSource,
    token_file: Option<&Path>,
) -> String {
    format_loopback_auth_stderr_notice(source == LaunchSecretSource::Environment, token_file)
}
