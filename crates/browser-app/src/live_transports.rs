//! Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` and CDP WebSocket transport wiring for
//! [`BrowserApp`].
//!
//! Connects [`agent_mcp::StreamableHttpServer`] (`POST`/`GET` SSE/`DELETE /mcp`) and
//! [`agent_mcp::CdpServer`] (`/json/version`, `/json/list`, RFC 6455 `/devtools/page/{tab_id}`)
//! through [`BrowserAppSession`]'s isolated per-tab
//! [`agent_mcp::AsyncSharedStateOrchestrator`] while preserving fail-closed loopback binding,
//! `LaunchSecret` bearer auth, `TrustLevel` clamping, `TaintFirewall`, and secret redaction with
//! zero external dependencies.

use std::env;
use std::fmt;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use agent_mcp::{
    CdpServer, CdpServerConfig, CdpServerError, CdpServerHandle, HttpTransportError, LaunchSecret,
    OrchestratorHost, SharedStateOrchestrator, StreamableHttpConfig, StreamableHttpHandle,
    StreamableHttpServer,
};
use browser_core::secure_fs::{ensure_private_dir, write_file_atomic};
use browser_core::{TrustLevel, ViewportSize};
use web_engine::PureRustWebEngine;

use crate::BrowserApp;
use crate::live_session::BrowserAppSession;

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

/// Parses a loopback-only socket address (for example `127.0.0.1:8787` or `[::1]:8787`) for
/// `--mcp-http`.
///
/// Rejects malformed addresses and any non-loopback IP address fail-closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` cannot be parsed as a [`SocketAddr`] or if
/// its IP address is not a loopback address.
pub fn parse_loopback_socket_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --mcp-http; expected a loopback address such as 127.0.0.1:8787"
                .to_owned(),
        );
    }
    let addr: SocketAddr = trimmed.parse().map_err(|_| {
        format!(
            "invalid --mcp-http address `{trimmed}`; expected a loopback host:port such as 127.0.0.1:8787"
        )
    })?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback --mcp-http address `{addr}`; only loopback addresses (127.0.0.1 or [::1]) are permitted"
        ));
    }
    Ok(addr)
}

/// Parses a non-zero TCP port for `--remote-debugging-port`, binding strictly to `127.0.0.1`.
///
/// Rejects `0` and non-numeric or out-of-range port values fail-closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` is not a valid port in `1..=65535`.
pub fn parse_remote_debugging_port(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --remote-debugging-port; expected a TCP port in 1..=65535"
                .to_owned(),
        );
    }
    let port: u16 = trimmed.parse().map_err(|_| {
        format!(
            "invalid --remote-debugging-port `{trimmed}`; expected a TCP port number in 1..=65535"
        )
    })?;
    if port == 0 {
        return Err(
            "invalid --remote-debugging-port `0`; port must be in 1..=65535 (ephemeral port 0 is rejected fail-closed)"
                .to_owned(),
        );
    }
    Ok(port)
}

/// Parses an explicit opt-in CLI wire transport trust ceiling (`--transport-trust-ceiling`).
///
/// Supported values (case-insensitive):
/// - `untrusted`, `untrusted-web`, `untrusted-web-content`, `untrusted_web_content` ->
///   [`TrustLevel::UntrustedWebContent`] (the fail-closed default)
/// - `external`, `external-tool`, `external-tool-output`, `external_tool_output` ->
///   [`TrustLevel::ExternalToolOutput`]
/// - `user`, `user-direct`, `user_direct` -> [`TrustLevel::UserDirect`]
///
/// [`TrustLevel::TrustedSystem`] is strictly forbidden on wire transports and fails closed.
///
/// # Errors
/// Returns a plain-language error message if `raw` is empty, unrecognized, or attempts to select
/// `TrustedSystem`.
pub fn parse_transport_trust_ceiling(raw: &str) -> Result<TrustLevel, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "missing value for --transport-trust-ceiling; expected one of: untrusted-web-content, external-tool-output, user-direct"
                .to_owned(),
        );
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "untrusted" | "untrusted-web" | "untrusted-web-content" | "untrusted_web_content" => {
            Ok(TrustLevel::UntrustedWebContent)
        }
        "external" | "external-tool" | "external-tool-output" | "external_tool_output" => {
            Ok(TrustLevel::ExternalToolOutput)
        }
        "user" | "user-direct" | "user_direct" => Ok(TrustLevel::UserDirect),
        "system" | "trusted-system" | "trusted_system" => Err(
            "refusing --transport-trust-ceiling `trusted-system`; TrustedSystem is forbidden on wire transports (maximum allowed ceiling is `user-direct`)"
                .to_owned(),
        ),
        other => Err(format!(
            "invalid --transport-trust-ceiling `{other}`; expected one of: untrusted-web-content, external-tool-output, user-direct"
        )),
    }
}

/// Constructs a fail-closed [`StreamableHttpConfig`] bound to `bind_addr`.
///
/// Preserves [`StreamableHttpConfig::default`] security invariants (`max_trust_level` defaults to
/// [`browser_core::TrustLevel::UntrustedWebContent`], `TrustedSystem` is clamped to `UserDirect`,
/// and bounded frame/session limits are enforced).
#[must_use]
pub fn default_mcp_http_config(bind_addr: SocketAddr) -> StreamableHttpConfig {
    StreamableHttpConfig::default().with_bind_addr(bind_addr)
}

/// Constructs a fail-closed [`StreamableHttpConfig`] bound to `bind_addr` with mandatory
/// `Authorization: Bearer` authentication using `secret`.
#[must_use]
pub fn default_mcp_http_config_with_secret(
    bind_addr: SocketAddr,
    secret: LaunchSecret,
) -> StreamableHttpConfig {
    default_mcp_http_config(bind_addr).with_launch_secret(secret)
}

/// Constructs a fail-closed [`CdpServerConfig`] bound strictly to `127.0.0.1:<port>`.
///
/// # Errors
/// Returns an error message if `port == 0`.
pub fn default_cdp_server_config(port: u16) -> Result<CdpServerConfig, String> {
    if port == 0 {
        return Err(
            "invalid CDP port `0`; port must be in 1..=65535 (ephemeral port 0 is rejected fail-closed)"
                .to_owned(),
        );
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    Ok(CdpServerConfig::default().with_bind_addr(addr))
}

/// Constructs a fail-closed [`CdpServerConfig`] bound strictly to `127.0.0.1:<port>` with
/// mandatory `Authorization: Bearer` authentication using `secret`.
///
/// # Errors
/// Returns an error message if `port == 0`.
pub fn default_cdp_server_config_with_secret(
    port: u16,
    secret: LaunchSecret,
) -> Result<CdpServerConfig, String> {
    default_cdp_server_config(port).map(|cfg| cfg.with_launch_secret(secret))
}

/// Errors returned when starting one or both live loopback transports on [`BrowserApp`].
#[derive(Debug)]
pub enum LiveTransportError {
    /// Failed to bind or start the loopback Streamable-HTTP MCP server.
    McpHttp(HttpTransportError),
    /// Failed to bind or start the loopback CDP HTTP/WebSocket server.
    Cdp(CdpServerError),
}

impl fmt::Display for LiveTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::McpHttp(err) => write!(f, "{err}"),
            Self::Cdp(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for LiveTransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::McpHttp(err) => Some(err),
            Self::Cdp(err) => Some(err),
        }
    }
}

impl From<HttpTransportError> for LiveTransportError {
    fn from(err: HttpTransportError) -> Self {
        Self::McpHttp(err)
    }
}

impl From<CdpServerError> for LiveTransportError {
    fn from(err: CdpServerError) -> Self {
        Self::Cdp(err)
    }
}

/// Outcome returned by [`LiveTransportHandles::wait_until_shutdown_or_attach`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HeadlessWaitOutcome {
    /// Shutdown was requested locally or via loopback `POST /control/shutdown`.
    Shutdown,
    /// A live desktop GUI attach was requested (for example via `POST /control/attach`) with the
    /// target logical [`ViewportSize`]. Active HTTP and CDP transports remain running.
    AttachGui(ViewportSize),
}

/// RAII background watcher that forwards loopback transport shutdown (`POST /control/shutdown`)
/// into [`BrowserAppSession::request_host_shutdown`] while a desktop GUI host is active.
///
/// Dropping this guard stops and joins the watcher thread promptly so [`LiveTransportHandles`]
/// can finish tearing down cleanly.
pub struct ShutdownForwarderGuard {
    stop_flag: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for ShutdownForwarderGuard {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Running loopback transport handles sharing a single live [`BrowserAppSession`].
///
/// Retains the full [`BrowserApp`] (including `RedbTabManager`, vaults, bookmarks, history, and
/// [`browser_ui::HeadlessUiShell`]) for the lifetime of the servers. Dropping this handle cleanly
/// signals shutdown and joins both background accept threads.
pub struct LiveTransportHandles {
    session: Arc<BrowserAppSession>,
    shutdown: Arc<AtomicBool>,
    mcp_http: Option<Arc<StreamableHttpHandle>>,
    cdp: Option<CdpServerHandle>,
}

impl LiveTransportHandles {
    /// Returns the shared live [`BrowserApp`] handle backing the active transport server(s).
    #[must_use]
    pub fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        self.session.app()
    }

    /// Returns the shared [`BrowserAppSession`] implementing [`OrchestratorHost`].
    #[must_use]
    pub const fn session(&self) -> &Arc<BrowserAppSession> {
        &self.session
    }

    /// Returns a reference to the running Streamable-HTTP MCP handle, if enabled.
    #[must_use]
    pub fn mcp_http(&self) -> Option<&StreamableHttpHandle> {
        self.mcp_http.as_deref()
    }

    /// Returns a reference to the running CDP server handle, if enabled.
    #[must_use]
    pub const fn cdp(&self) -> Option<&CdpServerHandle> {
        self.cdp.as_ref()
    }

    /// Returns a cloned shutdown flag that can be triggered from another thread to stop
    /// [`Self::wait_until_shutdown`] cleanly.
    #[must_use]
    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Returns `true` if shutdown has been requested on these transport handles (including via
    /// loopback `POST /control/shutdown`).
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
            || self
                .mcp_http
                .as_deref()
                .is_some_and(StreamableHttpHandle::is_shutdown)
    }

    /// Signals all active background transport listeners and [`Self::wait_until_shutdown`] to shut
    /// down cleanly.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(ref handle) = self.mcp_http {
            handle.shutdown();
        }
        if let Some(ref handle) = self.cdp {
            handle.shutdown();
        }
    }

    /// Blocks in bounded 50 ms increments until [`Self::shutdown`] (or [`Self::shutdown_flag`])
    /// is signaled, then ensures all active listeners are signaled to stop cleanly.
    pub fn wait_until_shutdown(&self) {
        while !self.is_shutdown() {
            thread::sleep(Duration::from_millis(50));
        }
        self.shutdown();
    }

    /// Blocks in bounded 50 ms increments until either [`Self::is_shutdown`] becomes `true` or
    /// `check_attach` returns `Some(viewport)`.
    ///
    /// Returning [`HeadlessWaitOutcome::AttachGui`] leaves all active HTTP and CDP listeners
    /// running so the main thread can enter the desktop GUI session without dropping open tabs or
    /// transport connections.
    pub fn wait_until_shutdown_or_attach<F>(&self, mut check_attach: F) -> HeadlessWaitOutcome
    where
        F: FnMut() -> Option<ViewportSize>,
    {
        loop {
            if self.is_shutdown() {
                self.shutdown();
                return HeadlessWaitOutcome::Shutdown;
            }
            if let Some(viewport) = check_attach() {
                return HeadlessWaitOutcome::AttachGui(viewport);
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Spawns a lightweight RAII background watcher that forwards loopback transport shutdown
    /// (`POST /control/shutdown`) to [`BrowserAppSession::request_host_shutdown`] so an active
    /// desktop GUI event loop exits cleanly.
    #[must_use]
    pub fn spawn_session_shutdown_forwarder(&self) -> ShutdownForwarderGuard {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop_flag);
        let session = Arc::clone(&self.session);
        let shutdown = Arc::clone(&self.shutdown);
        let mcp_http = self.mcp_http.as_ref().map(Arc::clone);
        let worker = thread::Builder::new()
            .name("rust-browser-shutdown-forwarder".to_owned())
            .spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    let triggered = shutdown.load(Ordering::SeqCst)
                        || mcp_http
                            .as_deref()
                            .is_some_and(StreamableHttpHandle::is_shutdown);
                    if triggered && session.request_host_shutdown() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(25));
                }
            })
            .ok();
        ShutdownForwarderGuard { stop_flag, worker }
    }
}

impl BrowserAppSession {
    /// Binds and starts any combination of loopback Streamable-HTTP MCP and loopback CDP servers
    /// sharing this live [`BrowserAppSession`] (retaining `RedbTabManager`, vaults, bookmarks,
    /// history, and UI state) without consuming or dropping any subsystem.
    ///
    /// If binding the second listener fails, the first listener is dropped and shut down cleanly.
    ///
    /// # Errors
    /// Returns [`LiveTransportError::McpHttp`] or [`LiveTransportError::Cdp`] if binding either
    /// listener fails or if a non-loopback bind address is supplied.
    pub fn start_live_transports(
        self: &Arc<Self>,
        mcp_http: Option<StreamableHttpConfig>,
        cdp: Option<CdpServerConfig>,
    ) -> Result<LiveTransportHandles, LiveTransportError> {
        let mcp_handle = match mcp_http {
            Some(cfg) => {
                let host: Arc<dyn OrchestratorHost> = self.clone();
                Some(Arc::new(StreamableHttpServer::bind_host(host, cfg)?))
            }
            None => None,
        };
        let cdp_handle = match cdp {
            Some(cfg) => {
                let host: Arc<dyn OrchestratorHost> = self.clone();
                Some(CdpServer::bind_host(host, cfg)?)
            }
            None => None,
        };
        Ok(LiveTransportHandles {
            session: Arc::clone(self),
            shutdown: Arc::new(AtomicBool::new(false)),
            mcp_http: mcp_handle,
            cdp: cdp_handle,
        })
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and returns its live
    /// [`SharedStateOrchestrator<PureRustWebEngine>`] wrapped in `Arc<Mutex<_>>`.
    ///
    /// Prefer [`Self::into_live_session`] when serving live transports so `RedbTabManager`,
    /// vaults, bookmarks, history, and UI state remain alive and synchronized.
    #[must_use]
    pub fn into_shared_orchestrator(
        self,
    ) -> Arc<Mutex<SharedStateOrchestrator<PureRustWebEngine>>> {
        Arc::new(Mutex::new(self.orchestrator))
    }

    /// Binds and starts a loopback-only Pure-Rust Streamable-HTTP MCP `2026-07-28` server
    /// (`POST`/`GET` SSE/`DELETE /mcp`) backed by a shared [`BrowserAppSession`] retaining the
    /// full [`BrowserApp`].
    ///
    /// Preserves fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and
    /// secret redaction.
    ///
    /// # Errors
    /// Returns [`HttpTransportError::NonLoopbackBindDenied`] if `config.bind_addr` is not
    /// loopback, or [`HttpTransportError::Io`] if binding or thread spawning fails.
    pub fn serve_mcp_http(
        self,
        config: StreamableHttpConfig,
    ) -> Result<StreamableHttpHandle, HttpTransportError> {
        let host: Arc<dyn OrchestratorHost> = self.into_live_session();
        StreamableHttpServer::bind_host(host, config)
    }

    /// Binds and starts a loopback-only Pure-Rust CDP HTTP discovery and RFC 6455 WebSocket
    /// server (`/json/version`, `/json/list`, `/devtools/page/{tab_id}`) backed by a shared
    /// [`BrowserAppSession`] retaining the full [`BrowserApp`].
    ///
    /// Preserves fail-closed loopback binding, `TrustLevel` clamping, `TaintFirewall`, and
    /// secret redaction.
    ///
    /// # Errors
    /// Returns [`CdpServerError::NonLoopbackBindDenied`] if `config.bind_addr` is not loopback,
    /// or [`CdpServerError::Io`] if binding or thread spawning fails.
    pub fn serve_cdp(self, config: CdpServerConfig) -> Result<CdpServerHandle, CdpServerError> {
        let host: Arc<dyn OrchestratorHost> = self.into_live_session();
        CdpServer::bind_host(host, config)
    }

    /// Binds and starts any combination of loopback Streamable-HTTP MCP and loopback CDP servers
    /// sharing a single live [`BrowserAppSession`] (retaining `RedbTabManager`, vaults, bookmarks,
    /// history, and UI state).
    ///
    /// If binding the second listener fails, the first listener is dropped and shut down cleanly.
    ///
    /// # Errors
    /// Returns [`LiveTransportError::McpHttp`] or [`LiveTransportError::Cdp`] if binding either
    /// listener fails or if a non-loopback bind address is supplied.
    pub fn start_live_transports(
        self,
        mcp_http: Option<StreamableHttpConfig>,
        cdp: Option<CdpServerConfig>,
    ) -> Result<LiveTransportHandles, LiveTransportError> {
        let session = self.into_live_session();
        session.start_live_transports(mcp_http, cdp)
    }
}
