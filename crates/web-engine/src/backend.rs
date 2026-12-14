//! Pure-Rust web engine backend traits ([`WebEngineBackend`], [`AsyncWebEngineBackend`],
//! [`WebEngineFactory`]), concrete implementations ([`PureRustWebEngine`],
//! [`AsyncPureRustWebEngine`], [`SyncToAsyncEngine`]), deterministic test doubles
//! ([`MockWebEngine`], [`AsyncMockWebEngine`]), SSRF-hardened [`EngineNavigationPolicy`], and
//! viewport-clipped [`SetOfMarkOverlay`] visual grounding.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::adblock::{BlockDecision, ContentBlocker, NoopContentBlocker};
use crate::capture::{
    CaptureError, GranularScreenshotRequest, GranularScreenshotResult, GranularVideoRequest,
    ResolvedCaptureGeometry, render_granular_screenshot,
};
use crate::diagnostics::{
    CompatibilityAnalyzer, CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory,
};
use crate::dom::{DomDocument, MAX_DOM_DEPTH};
use crate::js::{JsPageContext, JsRuntime};
use crate::layout::{LayoutViewport, compute_layout_with_scale};
use crate::recorder::{
    CaptureOutcome, RecordingError, VideoRecordingConfig, ViewportRecorder, ViewportRecording,
};
use crate::render::{
    AutoFallbackRenderer, CpuSoftwareRenderer, RenderMode, RenderedFrame, ScreenshotRenderer,
};
use crate::semantic::{
    AriaRole, BoundingBox, NodeId, NodeIdRegistry, SemanticDiff, SemanticGraph, SemanticNode,
    extract_semantic_graph_from_dom,
};
use crate::translation::{
    TranslatedPageResult, TranslationAudience, TranslationTargetLanguage, WebPageTranslationEngine,
};
#[cfg(any(not(feature = "wasmi"), test))]
use crate::wasm::ValidatingWasmRuntime;
#[cfg(feature = "wasmi")]
use crate::wasm::WasmiRuntime;
use crate::wasm::{WasmExecutionLimits, WasmRuntime, WasmRuntimeKind};

/// Errors produced by a [`WebEngineBackend`] implementation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    /// Navigation to a target URL was rejected by policy, blocked, or failed to load.
    #[error("navigation failed for {url}: {reason}")]
    NavigationFailed {
        /// Target URL (or `"<redacted>"` when blocked by SSRF/navigation policy).
        url: String,
        /// Human-readable reason explaining why navigation failed.
        reason: String,
    },

    /// A network or document request was blocked by an active content-blocking rule.
    #[error("request blocked for {url} by rule {rule}")]
    RequestBlocked {
        /// Request URL that matched the blocking rule.
        url: String,
        /// Filter rule or identifier that blocked the request.
        rule: String,
    },

    /// JavaScript evaluation failed due to a syntax error, runtime exception, limit breach, or disabled runtime.
    #[error("script evaluation failed: {0}")]
    ScriptError(String),

    /// WebAssembly module validation or execution failed.
    #[error("WebAssembly execution failed: {0}")]
    WasmError(String),

    /// Web page translation failed due to an invalid language tag, policy limit breach, or translator error.
    #[error("translation failed: {0}")]
    TranslationError(String),
}

/// Canonical error type alias for the `web-engine` crate.
pub type WebEngineError = EngineError;

/// Result of attempting to validate or execute a WebAssembly module via [`WebEngineBackend::execute_wasm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmExecutionResult {
    /// `true` when a Wasm runtime backend executed the module; `false` when only validated.
    pub executed: bool,
    /// Size of the validated WebAssembly binary in bytes.
    pub module_size_bytes: usize,
    /// Optional stringified output from module execution.
    pub output: Option<String>,
    /// Optional structured compatibility diagnostic emitted when no Wasm runtime is attached.
    pub diagnostic: Option<CompatibilityDiagnostic>,
}

fn validate_wasm_magic(module_bytes: &[u8]) -> Result<(), EngineError> {
    if module_bytes.len() < 4 || &module_bytes[..4] != b"\0asm" {
        return Err(EngineError::WasmError(
            "invalid WebAssembly module: missing \\0asm magic header".to_owned(),
        ));
    }
    Ok(())
}

fn unsupported_wasm_diagnostic() -> CompatibilityDiagnostic {
    CompatibilityDiagnostic {
        category: WebFeatureCategory::WebAssembly,
        severity: CompatibilitySeverity::Unsupported,
        feature: "WebAssembly.instantiate".to_owned(),
        message: "WebAssembly module validated (\\0asm), but no Pure-Rust Wasm runtime backend is attached yet."
            .to_owned(),
    }
}

fn push_diagnostic_dedup(
    diagnostics: &mut Vec<CompatibilityDiagnostic>,
    diag: CompatibilityDiagnostic,
) {
    if !diagnostics.iter().any(|d| {
        d.category == diag.category && d.severity == diag.severity && d.feature == diag.feature
    }) {
        diagnostics.push(diag);
    }
}

/// Self-contained Pure-Rust engine-level URL and SSRF navigation policy.
///
/// Enforces scheme allowlists (`http://`, `https://`, and exact `about:blank` by default),
/// blocks private/loopback/metadata/CGNAT/ULA/IPv4-mapped-IPv6 targets, and optionally allows
/// canonicalized `file://` paths contained within explicitly allowlisted directories.
///
/// # Examples
///
/// ```rust
/// use std::net::{IpAddr, Ipv4Addr};
/// use web_engine::{EngineNavigationPolicy, PureRustWebEngine, WebEngineBackend};
///
/// let policy = EngineNavigationPolicy::default();
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))).is_ok());
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::LOCALHOST)).is_err());
/// assert!(policy.validate_resolved_ip(&IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))).is_err());
///
/// let mut engine = PureRustWebEngine::new().with_navigation_policy(policy);
/// assert!(engine.navigate("http://127.0.0.1/admin").is_err());
/// assert!(engine.navigate("https://example.org").is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineNavigationPolicy {
    /// Whether exact `about:blank` navigation is permitted.
    pub allow_about_blank: bool,
    /// Blocks loopback, RFC1918, link-local/metadata, CGNAT, ULA, and IPv4-mapped IPv6 targets.
    pub block_private_networks: bool,
    /// Optional explicit allowlisted local directories for `file://` navigation (empty by default).
    pub allowed_file_roots: Vec<PathBuf>,
}

impl Default for EngineNavigationPolicy {
    fn default() -> Self {
        Self {
            allow_about_blank: true,
            block_private_networks: true,
            allowed_file_roots: Vec::new(),
        }
    }
}

enum ValidatedTarget {
    AboutBlank,
    Network(String),
    LocalFile {
        url: String,
        canonical_path: PathBuf,
    },
}

impl EngineNavigationPolicy {
    /// Configures explicit allowlisted local directories for `file://` navigation.
    #[must_use]
    pub fn with_allowed_file_roots(mut self, roots: Vec<PathBuf>) -> Self {
        self.allowed_file_roots = roots;
        self
    }

    /// Validates a resolved socket [`IpAddr`] against private/loopback/link-local/metadata ranges.
    pub fn validate_resolved_ip(&self, ip: &IpAddr) -> Result<(), EngineError> {
        if !self.block_private_networks {
            return Ok(());
        }
        let forbidden = match ip {
            IpAddr::V4(v4) => is_forbidden_ipv4(*v4),
            IpAddr::V6(v6) => is_forbidden_ipv6(*v6),
        };
        if forbidden {
            return Err(EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "URL targets a forbidden private, loopback, or link-local IP address"
                    .to_owned(),
            });
        }
        Ok(())
    }

    fn blocked(reason: &str) -> EngineError {
        EngineError::NavigationFailed {
            url: "<redacted>".to_owned(),
            reason: reason.to_owned(),
        }
    }

    fn validate_url(&self, raw: &str) -> Result<ValidatedTarget, EngineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(Self::blocked("URL cannot be empty"));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Self::blocked(
                "URL must not contain control characters or whitespace",
            ));
        }

        if trimmed.eq_ignore_ascii_case("about:blank") {
            if self.allow_about_blank {
                return Ok(ValidatedTarget::AboutBlank);
            }
            return Err(Self::blocked(
                "about:blank navigation is disabled by policy",
            ));
        }

        let Some((scheme_raw, after_scheme)) = trimmed.split_once(':') else {
            return Err(Self::blocked("URL is missing a scheme"));
        };
        let scheme = scheme_raw.to_ascii_lowercase();

        if scheme == "file" {
            return self.validate_file_url(after_scheme);
        }

        if scheme != "http" && scheme != "https" {
            return Err(Self::blocked("URL uses a disallowed scheme"));
        }

        let Some(rest) = after_scheme.strip_prefix("//") else {
            return Err(Self::blocked("URL is missing authority separator"));
        };

        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() {
            return Err(Self::blocked("URL is missing a host"));
        }
        if authority.contains('\\') {
            return Err(Self::blocked("URL authority contains invalid characters"));
        }
        if authority.contains('@') {
            return Err(Self::blocked("URL authority must not contain userinfo"));
        }

        if let Some(after_open) = authority.strip_prefix('[') {
            let Some((ipv6_str, remainder)) = after_open.split_once(']') else {
                return Err(Self::blocked("URL has an unterminated IPv6 literal"));
            };
            if !remainder.is_empty() {
                let Some(port_str) = remainder.strip_prefix(':') else {
                    return Err(Self::blocked("URL has an invalid IPv6 host/port separator"));
                };
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(Self::blocked("URL has an invalid port"));
                }
            }
            if ipv6_str.contains('%') {
                return Err(Self::blocked("URL uses a zone-scoped IPv6 address"));
            }
            let ip = ipv6_str
                .parse::<Ipv6Addr>()
                .map_err(|_| Self::blocked("URL has an invalid IPv6 address"))?;
            self.validate_resolved_ip(&IpAddr::V6(ip))?;
            return Ok(ValidatedTarget::Network(trimmed.to_owned()));
        }

        let host = match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                    || port_str.parse::<u16>().is_err()
                {
                    return Err(Self::blocked(
                        "URL has an invalid port or unbracketed IPv6 host",
                    ));
                }
                h
            }
            None => authority,
        };

        if host.is_empty() || host.contains([':', '[', ']', '%']) {
            return Err(Self::blocked("URL has an invalid host"));
        }

        let normalized = host.to_ascii_lowercase();
        let normalized = normalized.trim_end_matches('.');
        if normalized.is_empty() {
            return Err(Self::blocked("URL has an empty host"));
        }

        if self.block_private_networks && is_forbidden_hostname(normalized) {
            return Err(Self::blocked(
                "URL targets a forbidden internal or loopback hostname",
            ));
        }

        if let Ok(ipv4) = normalized.parse::<Ipv4Addr>() {
            self.validate_resolved_ip(&IpAddr::V4(ipv4))?;
            return Ok(ValidatedTarget::Network(trimmed.to_owned()));
        }

        if normalized.split('.').any(str::is_empty) {
            return Err(Self::blocked("URL contains an empty domain label"));
        }

        if normalized.rsplit('.').next().is_some_and(|last_label| {
            last_label
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_digit())
        }) {
            return Err(Self::blocked("URL uses a non-canonical numeric host"));
        }

        Ok(ValidatedTarget::Network(trimmed.to_owned()))
    }

    fn validate_file_url(&self, after_scheme: &str) -> Result<ValidatedTarget, EngineError> {
        if self.allowed_file_roots.is_empty() {
            return Err(Self::blocked("file:// navigation is disabled by policy"));
        }

        let parsed_path = parse_file_url_path(after_scheme, cfg!(windows))?;
        let canonical_path = std::fs::canonicalize(Path::new(&parsed_path)).map_err(|_| {
            Self::blocked("file:// target does not exist or cannot be canonicalized")
        })?;
        let normalized_target = normalize_canonical_path(&canonical_path, cfg!(windows))?;

        let contained = self.allowed_file_roots.iter().any(|root| {
            std::fs::canonicalize(root)
                .ok()
                .and_then(|canonical_root| {
                    normalize_canonical_path(&canonical_root, cfg!(windows)).ok()
                })
                .is_some_and(|normalized_root| normalized_target.starts_with(&normalized_root))
        });

        if !contained {
            return Err(Self::blocked(
                "file:// target escapes allowlisted directories",
            ));
        }

        let url = format_canonical_file_url(&normalized_target, cfg!(windows))?;
        Ok(ValidatedTarget::LocalFile {
            url,
            canonical_path,
        })
    }
}

/// Returns `true` if `s` starts with an ASCII Windows drive prefix (`<letter>:/` or `<letter>:\`).
fn is_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Parses the portion of a `file:` URL after the `file:` scheme into a local filesystem path.
///
/// Enforces fail-closed authority checks (only empty authority `file:///...` or exact
/// `file://localhost/...` are permitted), blocks UNC/network share and device namespace forms
/// (`file://server/share`, `file:////server/share`, `file://localhost//server/share`), and when
/// `windows_semantics` is `true`, enforces RFC 8089 Windows drive-letter paths (`/C:/...`).
fn parse_file_url_path(after_scheme: &str, windows_semantics: bool) -> Result<String, EngineError> {
    let Some(rest) = after_scheme.strip_prefix("//") else {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL must use standard file:///path syntax",
        ));
    };

    let path_part = if rest.starts_with('/') {
        rest
    } else {
        let Some((authority, _)) = rest.split_once('/') else {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must not specify a remote host",
            ));
        };
        if !authority.eq_ignore_ascii_case("localhost") {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must not specify a remote host",
            ));
        }
        &rest[authority.len()..]
    };

    if path_part.starts_with("//") {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL must not target a UNC or network share path",
        ));
    }
    if path_part.contains(['?', '#', '\\', '\0']) {
        return Err(EngineNavigationPolicy::blocked(
            "file:// URL contains invalid path characters",
        ));
    }

    if windows_semantics {
        let stripped = path_part.strip_prefix('/').ok_or_else(|| {
            EngineNavigationPolicy::blocked(
                "file:// URL must use standard file:///C:/path syntax on Windows",
            )
        })?;
        if !is_windows_drive_prefix(stripped) {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL must specify an absolute Windows drive path",
            ));
        }
        // Reject additional colons after `<drive>:` to block NTFS Alternate Data Streams (ADS).
        if stripped[2..].contains(':') {
            return Err(EngineNavigationPolicy::blocked(
                "file:// URL contains invalid path characters",
            ));
        }
        return Ok(stripped.replace('/', "\\"));
    }

    Ok(path_part.to_owned())
}

/// Strips the Windows `\\?\` verbatim drive prefix while rejecting UNC and device namespace paths.
fn strip_windows_verbatim_prefix(path: &str) -> Result<&str, EngineError> {
    if let Some(stripped) = path.strip_prefix(r"\\?\") {
        if stripped.len() >= 4 && stripped[..4].eq_ignore_ascii_case(r"UNC\") {
            return Err(EngineNavigationPolicy::blocked(
                "file:// target must not resolve to a UNC network path",
            ));
        }
        if !is_windows_drive_prefix(stripped) {
            return Err(EngineNavigationPolicy::blocked(
                "file:// target must resolve to a local drive path",
            ));
        }
        return Ok(stripped);
    }

    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err(EngineNavigationPolicy::blocked(
            "file:// target must not resolve to a UNC network path",
        ));
    }

    Ok(path)
}

/// Normalizes a canonicalized filesystem path for consistent root containment checks.
fn normalize_canonical_path(path: &Path, windows_semantics: bool) -> Result<PathBuf, EngineError> {
    if !windows_semantics {
        return Ok(path.to_path_buf());
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| EngineNavigationPolicy::blocked("file:// target path is not valid UTF-8"))?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    Ok(PathBuf::from(stripped))
}

/// Formats a normalized canonical filesystem path as a valid RFC 8089 `file:///` URL.
fn format_canonical_file_url(path: &Path, windows_semantics: bool) -> Result<String, EngineError> {
    if !windows_semantics {
        return Ok(format!("file://{}", path.display()));
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| EngineNavigationPolicy::blocked("file:// target path is not valid UTF-8"))?;
    let stripped = strip_windows_verbatim_prefix(path_str)?;
    let normalized = stripped.replace('\\', "/");
    Ok(format!("file:///{normalized}"))
}

fn is_forbidden_hostname(normalized: &str) -> bool {
    normalized == "localhost"
        || normalized.ends_with(".localhost")
        || normalized == "local"
        || normalized.ends_with(".local")
        || normalized == "internal"
        || normalized.ends_with(".internal")
        || normalized == "ip6-localhost"
        || normalized == "ip6-loopback"
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_this_network = octets[0] == 0;
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_reserved = octets[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_this_network
        || is_cgnat
        || is_reserved
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    let first_segment = ip.segments()[0];
    let is_unique_local = (first_segment & 0xfe00) == 0xfc00;
    let is_link_local = (first_segment & 0xffc0) == 0xfe80;

    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        return is_forbidden_ipv4(v4);
    }

    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_unique_local || is_link_local
}

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent DOM injection when
/// interpolating untrusted text into fallback HTML markup.
fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            other => escaped.push(other),
        }
    }
    escaped
}

/// Single Set-of-Mark visual grounding label linking a numeric mark ID to a semantic node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetOfMarkItem {
    /// 1-based sequential overlay badge index rendered for visual grounding.
    pub mark_id: u32,
    /// Stable [`NodeId`] of the corresponding node in the active [`SemanticGraph`].
    pub node_id: NodeId,
    /// Viewport-clipped logical bounding box of the interactive element.
    pub bounds: BoundingBox,
    /// Canonical [`AriaRole`] of the interactive element.
    #[serde(default)]
    pub role: AriaRole,
    /// Accessible label or text content associated with the element.
    #[serde(default)]
    pub label: String,
}

/// Visual grounding overlay containing indexed, viewport-clipped bounding boxes for interactive elements.
///
/// # Examples
///
/// ```rust
/// use web_engine::{AriaRole, PureRustWebEngine, WebEngineBackend};
///
/// let mut engine = PureRustWebEngine::new();
/// engine.load_html(
///     "https://example.org",
///     r#"<html><body>
///         <button style="width: 140px; height: 40px;">Continue</button>
///         <a href="/docs">Docs</a>
///     </body></html>"#,
/// );
///
/// let overlay = engine.capture_set_of_mark(1280, 720);
/// assert_eq!(overlay.viewport_width, 1280);
/// assert_eq!(overlay.viewport_height, 720);
/// assert_eq!(overlay.items.len(), 2);
/// assert!(overlay.items.iter().any(|item| item.role == AriaRole::Button && item.label == "Continue"));
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SetOfMarkOverlay {
    /// Logical viewport width in CSS pixels used when clipping mark boxes.
    pub viewport_width: u32,
    /// Logical viewport height in CSS pixels used when clipping mark boxes.
    pub viewport_height: u32,
    /// Ordered list of visible interactive [`SetOfMarkItem`] entries within the viewport.
    pub items: Vec<SetOfMarkItem>,
}

/// Typed DOM/semantic mutation recorded during script execution or host updates.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DomMutation {
    /// Inserts a new [`SemanticNode`] under `parent_id` at an optional 0-based child `index`.
    InsertNode {
        /// Parent [`NodeId`], or `None` to insert as a top-level/root node.
        parent_id: Option<NodeId>,
        /// Optional insertion position in `parent.children` (appends if `None` or out of bounds).
        index: Option<usize>,
        /// New [`SemanticNode`] to insert.
        node: SemanticNode,
    },
    /// Removes `node_id` (and its unreferenced descendants) and detaches it from its parent.
    RemoveNode {
        /// Identifier of the node to remove.
        node_id: NodeId,
    },
    /// Sets or removes (`value: None`) an attribute on `node_id`.
    SetAttribute {
        /// Identifier of the target node.
        node_id: NodeId,
        /// Attribute name (e.g. `"aria-expanded"`, `"disabled"`, `"style"`).
        name: String,
        /// Attribute value, or `None` to remove the attribute.
        value: Option<String>,
    },
    /// Replaces the accessible text content of `node_id`.
    SetText {
        /// Identifier of the target node.
        node_id: NodeId,
        /// Updated accessible text content.
        text: String,
    },
    /// Moves an existing node `node_id` under `new_parent_id` at an optional 0-based `index`.
    MoveNode {
        /// Identifier of the node to move.
        node_id: NodeId,
        /// Destination parent [`NodeId`].
        new_parent_id: NodeId,
        /// Optional insertion position in `new_parent.children` (appends if `None` or out of bounds).
        index: Option<usize>,
    },
}

/// Synchronous mutation journal recording [`DomMutation`] entries for incremental [`SemanticGraph`] sync.
pub trait MutationJournal: Send + Sync {
    /// Appends a [`DomMutation`] to the pending journal queue.
    fn record(&mut self, mutation: DomMutation);

    /// Drains and returns all pending [`DomMutation`] entries in FIFO order.
    fn drain(&mut self) -> Vec<DomMutation>;

    /// Returns the number of pending unflushed mutations.
    fn pending_len(&self) -> usize;

    /// Returns `true` when no pending mutations are queued.
    fn is_empty(&self) -> bool {
        self.pending_len() == 0
    }
}

/// Default in-memory FIFO [`MutationJournal`] implementation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InMemoryMutationJournal {
    entries: Vec<DomMutation>,
}

impl InMemoryMutationJournal {
    /// Creates an empty [`InMemoryMutationJournal`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl MutationJournal for InMemoryMutationJournal {
    fn record(&mut self, mutation: DomMutation) {
        self.entries.push(mutation);
    }

    fn drain(&mut self) -> Vec<DomMutation> {
        std::mem::take(&mut self.entries)
    }

    fn pending_len(&self) -> usize {
        self.entries.len()
    }
}

impl SemanticGraph {
    /// Applies a single [`DomMutation`] directly to this [`SemanticGraph`], marking only affected
    /// nodes and their ancestor chains dirty and recomputing those ancestor Merkle hashes.
    ///
    /// Returns `true` if the mutation modified the graph, or `false` if the target node was absent
    /// or the move would create a cycle.
    pub fn apply_mutation(&mut self, mutation: &DomMutation) -> bool {
        let changed = self.apply_mutation_no_flush(mutation);
        if changed {
            let _ = self.recompute_dirty_hashes();
        }
        changed
    }

    /// Applies a batch of [`DomMutation`] entries in order and recomputes dirty ancestor Merkle
    /// hashes once at the end, returning the number of mutations that modified the graph.
    pub fn apply_mutations(&mut self, mutations: &[DomMutation]) -> usize {
        let mut applied = 0usize;
        for mutation in mutations {
            if self.apply_mutation_no_flush(mutation) {
                applied += 1;
            }
        }
        if applied > 0 {
            let _ = self.recompute_dirty_hashes();
        }
        applied
    }

    fn is_ancestor_of(&self, potential_ancestor: NodeId, target: NodeId) -> bool {
        let mut cursor = Some(target);
        let mut steps = 0usize;
        let mut visited = HashSet::new();
        while let Some(curr) = cursor {
            if curr == potential_ancestor {
                return true;
            }
            if steps > MAX_DOM_DEPTH || !visited.insert(curr) {
                break;
            }
            cursor = self.parent_of(curr);
            steps += 1;
        }
        false
    }

    fn apply_mutation_no_flush(&mut self, mutation: &DomMutation) -> bool {
        match mutation {
            DomMutation::InsertNode {
                parent_id,
                index,
                node,
            } => {
                let inserted_id = node.id;
                if let Some(pid) = parent_id
                    && !self.nodes.contains_key(pid)
                {
                    return false;
                }
                self.upsert_node(node.clone());
                if let Some(pid) = *parent_id {
                    if let Some(mut parent) = self.nodes.get(&pid).cloned() {
                        parent.children.retain(|&c| c != inserted_id);
                        let pos = index
                            .map(|i| i.min(parent.children.len()))
                            .unwrap_or(parent.children.len());
                        parent.children.insert(pos, inserted_id);
                        self.upsert_node(parent);
                    }
                } else if self.root_id.is_none() {
                    self.root_id = Some(inserted_id);
                }
                true
            }
            DomMutation::RemoveNode { node_id } => {
                if !self.nodes.contains_key(node_id) {
                    return false;
                }
                if let Some(pid) = self.parent_of(*node_id)
                    && let Some(mut parent) = self.nodes.get(&pid).cloned()
                {
                    parent.children.retain(|&c| c != *node_id);
                    self.upsert_node(parent);
                }
                let mut stack = vec![(*node_id, 0usize)];
                let mut visited = HashSet::new();
                while let Some((curr, depth)) = stack.pop() {
                    if depth > MAX_DOM_DEPTH || !visited.insert(curr) {
                        continue;
                    }
                    if let Some(removed) = self.remove_node(curr) {
                        for child_id in removed.children {
                            stack.push((child_id, depth + 1));
                        }
                    }
                }
                if self.root_id == Some(*node_id) {
                    self.root_id = None;
                }
                if self.focused_id == Some(*node_id) {
                    self.focused_id = None;
                }
                true
            }
            DomMutation::SetAttribute {
                node_id,
                name,
                value,
            } => {
                let Some(mut node) = self.nodes.get(node_id).cloned() else {
                    return false;
                };
                match value {
                    Some(v) => {
                        node.attributes.insert(name.clone(), v.clone());
                    }
                    None => {
                        node.attributes.remove(name);
                    }
                }
                self.upsert_node(node);
                true
            }
            DomMutation::SetText { node_id, text } => {
                let Some(mut node) = self.nodes.get(node_id).cloned() else {
                    return false;
                };
                node.text = text.clone();
                self.upsert_node(node);
                true
            }
            DomMutation::MoveNode {
                node_id,
                new_parent_id,
                index,
            } => {
                if !self.nodes.contains_key(node_id) || !self.nodes.contains_key(new_parent_id) {
                    return false;
                }
                if node_id == new_parent_id || self.is_ancestor_of(*node_id, *new_parent_id) {
                    return false;
                }
                if let Some(old_pid) = self.parent_of(*node_id)
                    && old_pid != *new_parent_id
                    && let Some(mut old_parent) = self.nodes.get(&old_pid).cloned()
                {
                    old_parent.children.retain(|&c| c != *node_id);
                    self.upsert_node(old_parent);
                }
                if let Some(mut new_parent) = self.nodes.get(new_parent_id).cloned() {
                    new_parent.children.retain(|&c| c != *node_id);
                    let pos = index
                        .map(|i| i.min(new_parent.children.len()))
                        .unwrap_or(new_parent.children.len());
                    new_parent.children.insert(pos, *node_id);
                    self.upsert_node(new_parent);
                }
                true
            }
        }
    }
}

/// Modular trait encapsulating concrete Pure-Rust web engines (`html5ever` + `taffy` + `boa_engine`).
///
/// # Examples
///
/// ```rust
/// use web_engine::{PureRustWebEngine, WebEngineBackend};
///
/// let mut engine = PureRustWebEngine::new();
/// engine.load_html(
///     "https://example.org/app",
///     r#"<html><head><title>Demo</title></head><body><button>Save</button></body></html>"#,
/// );
///
/// // Synchronize initial snapshot and verify adblock toggle & Wasm magic validation.
/// let initial_diff = engine.sync_mutations();
/// assert!(!initial_diff.is_empty());
///
/// engine.set_adblock_enabled(false);
/// assert!(!engine.adblock_enabled());
///
/// let wasm = engine.execute_wasm(b"\0asm\x01\x00\x00\x00").expect("valid wasm header");
/// assert_eq!(wasm.executed, cfg!(feature = "wasmi"));
/// assert_eq!(wasm.module_size_bytes, 8);
/// ```
pub trait WebEngineBackend: Send + Sync {
    /// Navigates the active engine instance to `url`.
    fn navigate(&mut self, url: &str) -> Result<(), EngineError>;

    /// Returns the currently loaded URL.
    fn current_url(&self) -> &str;

    /// Extracts the current DOM/ARIA [`SemanticGraph`].
    fn extract_semantic_graph(&self) -> SemanticGraph;

    /// Evaluates a script snippet and returns a stringified result.
    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError>;

    /// Generates a Set-of-Mark overlay for interactive elements within the current viewport.
    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay;

    /// Returns any structured compatibility diagnostics collected during page load.
    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic>;

    /// Synchronizes pending DOM/layout mutations and returns an incremental [`SemanticDiff`].
    fn sync_mutations(&mut self) -> SemanticDiff {
        let current = self.extract_semantic_graph();
        let empty = SemanticGraph::new(&current.url, &current.title);
        empty.diff(&current)
    }

    /// Records a [`DomMutation`] into the backend's mutation journal for incremental playback.
    fn record_mutation(&mut self, _mutation: DomMutation) {}

    /// Applies a batch of [`DomMutation`] entries to the backend and returns the resulting
    /// incremental [`SemanticDiff`].
    fn apply_mutations(&mut self, mutations: Vec<DomMutation>) -> SemanticDiff {
        for mutation in mutations {
            self.record_mutation(mutation);
        }
        self.sync_mutations()
    }

    /// Enables or disables runtime adblock / content-blocking enforcement.
    fn set_adblock_enabled(&mut self, _enabled: bool) {}

    /// Returns whether runtime adblock / content-blocking is currently enabled.
    fn adblock_enabled(&self) -> bool {
        false
    }

    /// Validates and executes a WebAssembly binary module (`\0asm` magic header required).
    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        validate_wasm_magic(module_bytes)?;
        Ok(WasmExecutionResult {
            executed: false,
            module_size_bytes: module_bytes.len(),
            output: None,
            diagnostic: Some(unsupported_wasm_diagnostic()),
        })
    }

    /// Renders the current viewport to a PNG [`RenderedFrame`] using the GPU-free
    /// [`CpuSoftwareRenderer`], optionally overlaying Set-of-Mark visual grounding badges.
    fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
        let viewport = LayoutViewport::default();
        let graph = self.extract_semantic_graph();
        let som = include_som.then(|| self.capture_set_of_mark(viewport.width, viewport.height));
        CpuSoftwareRenderer::new().render_png(&graph, som.as_ref(), viewport)
    }

    /// Captures the current viewport as a video frame into an active [`ViewportRecorder`] at
    /// `elapsed_ms` milliseconds since recording start.
    fn record_viewport_frame_into(
        &mut self,
        recorder: &mut ViewportRecorder,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        recorder.capture_frame(self, elapsed_ms)
    }
}

/// Concrete 100% Pure-Rust [`WebEngineBackend`] combining `html5ever` DOM/CSS parsing,
/// `taffy` layout bounding boxes, `boa_engine` JavaScript execution, optional `adblock`
/// filtering, recursive Merkle `SemanticDiff` tracking, and explicit compatibility diagnostics.
pub struct PureRustWebEngine {
    url: String,
    viewport_width: u32,
    viewport_height: u32,
    scale_factor: f32,
    font_scale: f32,
    dom: DomDocument,
    graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    node_id_registry: NodeIdRegistry,
    mutation_journal: InMemoryMutationJournal,
    diagnostics: Vec<CompatibilityDiagnostic>,
    js_runtime: Box<dyn JsRuntime>,
    wasm_runtime: Box<dyn WasmRuntime>,
    wasm_limits: WasmExecutionLimits,
    content_blocker: Box<dyn ContentBlocker>,
    adblock_enabled: bool,
    navigation_policy: EngineNavigationPolicy,
    viewport_recorder: ViewportRecorder,
    active_granular_video: Option<GranularVideoRequest>,
}

impl Default for PureRustWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PureRustWebEngine {
    /// Creates a new [`PureRustWebEngine`] positioned at `about:blank` with a 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(feature = "js")]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::BoaJsRuntime::new());
        #[cfg(not(feature = "js"))]
        let js_runtime: Box<dyn JsRuntime> = Box::new(crate::js::DisabledJsRuntime);

        let dom =
            DomDocument::parse_html("<html><head><title>Blank</title></head><body></body></html>");
        let viewport = LayoutViewport::default();
        let bounds = compute_layout_with_scale(&dom, viewport);
        let graph = extract_semantic_graph_from_dom("about:blank", &dom, &bounds);
        let node_id_registry = NodeIdRegistry::from_graph(&graph);

        #[cfg(feature = "wasmi")]
        let wasm_runtime: Box<dyn WasmRuntime> = Box::new(WasmiRuntime::new());
        #[cfg(not(feature = "wasmi"))]
        let wasm_runtime: Box<dyn WasmRuntime> = Box::new(ValidatingWasmRuntime::new());

        Self {
            url: "about:blank".to_owned(),
            viewport_width: viewport.width,
            viewport_height: viewport.height,
            scale_factor: viewport.scale_factor,
            font_scale: viewport.font_scale,
            dom,
            graph,
            last_snapshot: None,
            node_id_registry,
            mutation_journal: InMemoryMutationJournal::new(),
            diagnostics: Vec::new(),
            js_runtime,
            wasm_runtime,
            wasm_limits: WasmExecutionLimits::default(),
            content_blocker: Box::new(NoopContentBlocker),
            adblock_enabled: true,
            navigation_policy: EngineNavigationPolicy::default(),
            viewport_recorder: ViewportRecorder::new(),
            active_granular_video: None,
        }
    }

    /// Configures whether adblock content-blocking is enabled at runtime.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures a custom [`ContentBlocker`] (e.g., `AdblockContentBlocker` when `adblock` feature is enabled).
    #[must_use]
    pub fn with_content_blocker(mut self, blocker: Box<dyn ContentBlocker>) -> Self {
        self.content_blocker = blocker;
        self
    }

    /// Configures a custom [`JsRuntime`].
    #[must_use]
    pub fn with_js_runtime(mut self, runtime: Box<dyn JsRuntime>) -> Self {
        self.js_runtime = runtime;
        self
    }

    /// Configures a custom pluggable [`WasmRuntime`] (e.g., a Pure-Rust `wasmi` interpreter or
    /// deterministic test double).
    #[must_use]
    pub fn with_wasm_runtime(mut self, runtime: Box<dyn WasmRuntime>) -> Self {
        self.wasm_runtime = runtime;
        self
    }

    /// Configures deterministic [`WasmExecutionLimits`] enforced when executing WebAssembly modules.
    #[must_use]
    pub fn with_wasm_limits(mut self, limits: WasmExecutionLimits) -> Self {
        self.wasm_limits = limits;
        self
    }

    /// Updates the deterministic [`WasmExecutionLimits`] enforced on subsequent
    /// [`WebEngineBackend::execute_wasm`] calls.
    pub fn set_wasm_limits(&mut self, limits: WasmExecutionLimits) {
        self.wasm_limits = limits;
    }

    /// Returns the currently configured [`WasmExecutionLimits`].
    #[must_use]
    pub const fn wasm_limits(&self) -> WasmExecutionLimits {
        self.wasm_limits
    }

    /// Returns the [`WasmRuntimeKind`] of the active pluggable [`WasmRuntime`].
    #[must_use]
    pub fn wasm_runtime_kind(&self) -> WasmRuntimeKind {
        self.wasm_runtime.runtime_kind()
    }

    /// Returns the active [`LayoutViewport`] metrics (logical dimensions, display DPI scale
    /// factor, and accessibility font scale).
    #[must_use]
    pub const fn viewport_metrics(&self) -> LayoutViewport {
        LayoutViewport {
            width: self.viewport_width,
            height: self.viewport_height,
            scale_factor: self.scale_factor,
            font_scale: self.font_scale,
        }
    }

    /// Updates the logical viewport dimensions while preserving the active display scale factor
    /// and font scale, recomputing layout bounding boxes when dimensions change.
    pub fn set_viewport(&mut self, width: u32, height: u32) {
        self.set_viewport_metrics(width, height, self.scale_factor, self.font_scale);
    }

    /// Updates the logical viewport dimensions, display pixel density `scale_factor`, and text
    /// zoom `font_scale`, recomputing cached layout and Set-of-Mark bounds when any metric changes.
    ///
    /// Non-finite or out-of-range values are sanitized via [`LayoutViewport::new`] (`width`/`height >= 1`,
    /// `scale_factor` in `[1.0, 10.0]`, and `font_scale` in `[0.5, 3.0]`).
    pub fn set_viewport_metrics(
        &mut self,
        width: u32,
        height: u32,
        scale_factor: f32,
        font_scale: f32,
    ) {
        let next = LayoutViewport::new(width, height, scale_factor, font_scale);
        if self.viewport_metrics() == next {
            return;
        }
        self.viewport_width = next.width;
        self.viewport_height = next.height;
        self.scale_factor = next.scale_factor;
        self.font_scale = next.font_scale;
        let bounds = compute_layout_with_scale(&self.dom, next);
        self.graph = extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
    }

    /// Checks whether a subresource request should be blocked by the configured [`ContentBlocker`].
    #[must_use]
    pub fn check_request(&self, request_url: &str, request_type: &str) -> BlockDecision {
        if !self.adblock_enabled {
            return BlockDecision::allow();
        }
        self.content_blocker
            .check_request(request_url, &self.url, request_type)
    }

    /// Loads raw HTML directly for `url`, updating DOM, computed styles, layout bounds,
    /// semantic graph (reconciling stable [`NodeId`] values on same-URL updates), and
    /// compatibility diagnostics.
    pub fn load_html(&mut self, url: &str, html: &str) {
        let same_url = self.url == url;
        self.url = url.to_owned();
        let dom = DomDocument::parse_html(html);
        let diagnostics = CompatibilityAnalyzer::analyze_document(&dom);
        let bounds = compute_layout_with_scale(&dom, self.viewport_metrics());
        let extracted = extract_semantic_graph_from_dom(url, &dom, &bounds);
        let graph = if same_url {
            self.node_id_registry.reconcile_graph(&extracted)
        } else {
            self.node_id_registry = NodeIdRegistry::from_graph(&extracted);
            extracted
        };

        self.dom = dom;
        self.graph = graph;
        let _ = self.mutation_journal.drain();
        self.js_runtime.reset();
        self.diagnostics = diagnostics;
    }

    /// Flushes all pending [`DomMutation`] entries from the internal [`InMemoryMutationJournal`]
    /// into the active [`SemanticGraph`] and recomputes dirty ancestor Merkle hashes.
    pub fn flush_mutations(&mut self) -> usize {
        let pending = self.mutation_journal.drain();
        if pending.is_empty() {
            return 0;
        }
        self.graph.apply_mutations(&pending)
    }

    /// Returns the number of unflushed [`DomMutation`] records currently in the journal.
    #[must_use]
    pub fn pending_mutations_len(&self) -> usize {
        self.mutation_journal.pending_len()
    }

    /// Returns a reference to the parsed [`DomDocument`].
    #[must_use]
    pub fn dom(&self) -> &DomDocument {
        &self.dom
    }

    /// Computes an incremental [`SemanticDiff`] relative to the previous snapshot and advances
    /// the stored snapshot watermark. Returns `None` on the very first call (when no baseline
    /// snapshot existed yet; callers should fetch the full [`SemanticGraph`] first).
    pub fn take_semantic_diff(&mut self) -> Option<SemanticDiff> {
        let prev = self.last_snapshot.replace(self.graph.clone())?;
        Some(prev.diff(&self.graph))
    }

    /// Starts an agent-requested GPU-free viewport video recording session on this engine.
    pub fn start_viewport_recording(
        &mut self,
        config: VideoRecordingConfig,
    ) -> Result<(), RecordingError> {
        self.viewport_recorder.start(config)
    }

    /// Returns `true` if a viewport video recording session is currently active on this engine.
    #[must_use]
    pub const fn is_recording_viewport(&self) -> bool {
        self.viewport_recorder.is_active()
    }

    /// Captures the current viewport state as a video frame at `elapsed_ms` milliseconds into the
    /// engine's active recording session.
    pub fn capture_recording_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, RecordingError> {
        let include_som = self
            .viewport_recorder
            .active_config()
            .ok_or(RecordingError::NotActive)?
            .include_set_of_mark;
        let semantic_root_hash = self.graph.merkle_root_hash();
        let frame = self.render_viewport_png(include_som)?;
        self.viewport_recorder.capture_rendered_frame(
            &self.url,
            semantic_root_hash,
            frame,
            elapsed_ms,
        )
    }

    /// Stops the active viewport video recording session and returns the finalized
    /// [`ViewportRecording`].
    pub fn stop_viewport_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        let recording = self.viewport_recorder.stop()?;
        self.active_granular_video = None;
        Ok(recording)
    }

    /// Captures a granular Pure-Rust PNG screenshot with the requested device profile,
    /// orientation, aspect ratio, dimensions, quality, optional Set-of-Mark overlay, crop region,
    /// and zoom scale without mutating the engine's active viewport metrics.
    pub fn capture_granular_screenshot(
        &self,
        request: &GranularScreenshotRequest,
    ) -> Result<GranularScreenshotResult, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let (screenshot, _root_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        Ok(screenshot)
    }

    /// Starts a granular viewport video recording session configured with device profile,
    /// orientation, aspect ratio, quality, crop, zoom, FPS (`1..=60`), and container format.
    pub fn start_granular_video_recording(
        &mut self,
        request: GranularVideoRequest,
    ) -> Result<ResolvedCaptureGeometry, CaptureError> {
        let geometry = request.resolve_geometry()?;
        let config = request.to_recording_config()?;
        self.viewport_recorder.start(config)?;
        self.active_granular_video = Some(request);
        Ok(geometry)
    }

    /// Captures a single granular video frame at `elapsed_ms` milliseconds using the active
    /// [`GranularVideoRequest`] started via [`Self::start_granular_video_recording`].
    pub fn record_granular_video_frame(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<CaptureOutcome, CaptureError> {
        let request = self
            .active_granular_video
            .ok_or(RecordingError::NotActive)?;
        let geometry = request.resolve_geometry()?;
        let (screenshot, semantic_root_hash) =
            self.render_granular_for_geometry(&geometry, request.include_set_of_mark)?;
        let outcome = self.viewport_recorder.capture_granular_screenshot(
            &self.url,
            semantic_root_hash,
            screenshot,
            elapsed_ms,
        )?;
        Ok(outcome)
    }

    /// Stops the active granular video recording session and returns the encoded
    /// [`ViewportRecording`].
    pub fn stop_granular_video_recording(&mut self) -> Result<ViewportRecording, RecordingError> {
        self.stop_viewport_recording()
    }

    /// Returns the active [`GranularVideoRequest`] if a granular video recording is running.
    #[must_use]
    pub const fn active_granular_video_request(&self) -> Option<&GranularVideoRequest> {
        self.active_granular_video.as_ref()
    }

    fn render_granular_for_geometry(
        &self,
        geometry: &ResolvedCaptureGeometry,
        include_som: bool,
    ) -> Result<(GranularScreenshotResult, u64), CaptureError> {
        let renderer = CpuSoftwareRenderer::new();
        if geometry.viewport == self.viewport_metrics() {
            let som = include_som.then(|| {
                build_set_of_mark_overlay(
                    &self.graph,
                    geometry.viewport.width,
                    geometry.viewport.height,
                )
            });
            let result =
                render_granular_screenshot(&renderer, &self.graph, som.as_ref(), geometry)?;
            Ok((result, self.graph.merkle_root_hash()))
        } else {
            let bounds = compute_layout_with_scale(&self.dom, geometry.viewport);
            let graph = extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
            let som = include_som.then(|| {
                build_set_of_mark_overlay(&graph, geometry.viewport.width, geometry.viewport.height)
            });
            let result = render_granular_screenshot(&renderer, &graph, som.as_ref(), geometry)?;
            Ok((result, graph.merkle_root_hash()))
        }
    }

    /// Translates the engine's current [`SemanticGraph`] via `translation_engine`, enforcing
    /// exact English (`en`) for AI agents and any validated BCP-47 language for human users
    /// without mutating the active page graph.
    pub fn translate_semantic_graph(
        &self,
        translation_engine: &WebPageTranslationEngine,
        audience: TranslationAudience,
        requested_target_language: &TranslationTargetLanguage,
        source_lang_hint: Option<&str>,
    ) -> Result<TranslatedPageResult, EngineError> {
        translation_engine.translate_graph(
            &self.graph,
            audience,
            requested_target_language,
            source_lang_hint,
        )
    }
}

impl WebEngineBackend for PureRustWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let target = self.navigation_policy.validate_url(url)?;

        match target {
            ValidatedTarget::AboutBlank => {
                self.load_html(
                    "about:blank",
                    "<html><head><title>Blank</title></head><body></body></html>",
                );
                Ok(())
            }
            ValidatedTarget::LocalFile {
                url: canonical_url,
                canonical_path,
            } => {
                let content = std::fs::read_to_string(&canonical_path).map_err(|e| {
                    EngineError::NavigationFailed {
                        url: "<redacted>".to_owned(),
                        reason: format!("failed to read local file: {e}"),
                    }
                })?;
                self.load_html(&canonical_url, &content);
                Ok(())
            }
            ValidatedTarget::Network(validated_url) => {
                if self.adblock_enabled {
                    let decision =
                        self.content_blocker
                            .check_request(&validated_url, &self.url, "document");
                    if decision.blocked {
                        return Err(EngineError::NavigationFailed {
                            url: validated_url,
                            reason: format!(
                                "blocked by content blocker ({})",
                                decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
                            ),
                        });
                    }
                }

                // For remote URLs when no network fetcher is injected yet, initialize a minimal
                // document shell at `url` with HTML-escaped text so untrusted URLs cannot inject
                // DOM elements into `SemanticGraph`.
                let escaped = escape_html(&validated_url);
                let fallback_html = format!(
                    "<html><head><title>Page: {escaped}</title></head><body><main><h1>{escaped}</h1></main></body></html>"
                );
                self.load_html(&validated_url, &fallback_html);
                Ok(())
            }
        }
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.graph.clone()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        let ctx = JsPageContext {
            url: self.url.clone(),
            title: self.graph.title.clone(),
        };
        let extra_diags = CompatibilityAnalyzer::analyze_script(script);
        for diag in extra_diags {
            if !self
                .diagnostics
                .iter()
                .any(|d| d.category == diag.category && d.feature == diag.feature)
            {
                self.diagnostics.push(diag);
            }
        }
        let result = self
            .js_runtime
            .eval_with_journal(script, &ctx, &mut self.mutation_journal)?;
        let _ = self.flush_mutations();
        Ok(result)
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        if viewport_width == self.viewport_width && viewport_height == self.viewport_height {
            return build_set_of_mark_overlay(&self.graph, viewport_width, viewport_height);
        }
        let target_viewport = LayoutViewport::new(
            viewport_width,
            viewport_height,
            self.scale_factor,
            self.font_scale,
        );
        let bounds = compute_layout_with_scale(&self.dom, target_viewport);
        let graph = extract_semantic_graph_from_dom(&self.url, &self.dom, &bounds);
        build_set_of_mark_overlay(&graph, viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }

    fn sync_mutations(&mut self) -> SemanticDiff {
        let _ = self.flush_mutations();
        let prev = self
            .last_snapshot
            .replace(self.graph.clone())
            .unwrap_or_else(|| SemanticGraph::new(&self.url, &self.graph.title));
        prev.diff(&self.graph)
    }

    fn record_mutation(&mut self, mutation: DomMutation) {
        self.mutation_journal.record(mutation);
    }

    fn set_adblock_enabled(&mut self, enabled: bool) {
        self.adblock_enabled = enabled;
    }

    fn adblock_enabled(&self) -> bool {
        self.adblock_enabled
    }

    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        let report = self
            .wasm_runtime
            .execute_module(module_bytes, &self.wasm_limits)?;
        let has_unsupported = report
            .diagnostics
            .iter()
            .any(|d| d.severity == CompatibilitySeverity::Unsupported);
        for diag in &report.diagnostics {
            push_diagnostic_dedup(&mut self.diagnostics, diag.clone());
        }
        Ok(WasmExecutionResult {
            executed: report.runtime_kind == WasmRuntimeKind::PureRustInterpreter
                && !has_unsupported,
            module_size_bytes: report.module_bytes,
            output: report.output,
            diagnostic: report.diagnostics.into_iter().next(),
        })
    }

    fn render_viewport_png(&self, include_som: bool) -> Result<RenderedFrame, EngineError> {
        let viewport = self.viewport_metrics();
        let som = include_som.then(|| self.capture_set_of_mark(viewport.width, viewport.height));
        CpuSoftwareRenderer::new().render_png(&self.graph, som.as_ref(), viewport)
    }
}

fn build_set_of_mark_overlay(
    graph: &SemanticGraph,
    viewport_width: u32,
    viewport_height: u32,
) -> SetOfMarkOverlay {
    let mut items = Vec::new();
    let mut mark_id = 1;
    let vw = viewport_width as f32;
    let vh = viewport_height as f32;

    for node in graph.nodes.values() {
        if !node.role.is_interactive() || node.is_hidden() {
            continue;
        }
        let Some(bounds) = node.bounds else {
            continue;
        };
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            continue;
        }
        let x1 = bounds.x.max(0.0);
        let y1 = bounds.y.max(0.0);
        let x2 = (bounds.x + bounds.width).min(vw);
        let y2 = (bounds.y + bounds.height).min(vh);
        if x2 > x1 && y2 > y1 {
            items.push(SetOfMarkItem {
                mark_id,
                node_id: node.id,
                bounds: BoundingBox {
                    x: x1,
                    y: y1,
                    width: x2 - x1,
                    height: y2 - y1,
                },
                role: node.role.clone(),
                label: node.text.clone(),
            });
            mark_id += 1;
        }
    }

    SetOfMarkOverlay {
        viewport_width,
        viewport_height,
        items,
    }
}

/// Lightweight in-memory Pure-Rust [`WebEngineBackend`] used for deterministic boundary tests.
#[derive(Debug, Clone)]
pub struct MockWebEngine {
    url: String,
    graph: SemanticGraph,
    last_snapshot: Option<SemanticGraph>,
    mutation_journal: InMemoryMutationJournal,
    script_mutation_queue: Vec<Vec<DomMutation>>,
    diagnostics: Vec<CompatibilityDiagnostic>,
    adblock_enabled: bool,
    adblock_rules: Vec<String>,
    navigation_policy: EngineNavigationPolicy,
}

impl Default for MockWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MockWebEngine {
    /// Creates a new [`MockWebEngine`] positioned at `about:blank`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            url: "about:blank".to_owned(),
            graph: SemanticGraph::new("about:blank", "Blank"),
            last_snapshot: None,
            mutation_journal: InMemoryMutationJournal::new(),
            script_mutation_queue: Vec::new(),
            diagnostics: Vec::new(),
            adblock_enabled: true,
            adblock_rules: Vec::new(),
            navigation_policy: EngineNavigationPolicy::default(),
        }
    }

    /// Queues a batch of [`DomMutation`] entries to be played back on the next
    /// [`WebEngineBackend::evaluate_script`] invocation.
    pub fn queue_script_mutations(&mut self, mutations: Vec<DomMutation>) {
        self.script_mutation_queue.push(mutations);
    }

    /// Flushes all pending [`DomMutation`] entries from the internal journal into the mock graph.
    pub fn flush_mutations(&mut self) -> usize {
        let pending = self.mutation_journal.drain();
        if pending.is_empty() {
            return 0;
        }
        self.graph.apply_mutations(&pending)
    }

    /// Returns the number of unflushed [`DomMutation`] entries currently queued in the journal.
    #[must_use]
    pub fn pending_mutations_len(&self) -> usize {
        self.mutation_journal.pending_len()
    }

    /// Configures whether adblock request filtering is enabled.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures substring URL block rules evaluated when adblock is enabled.
    #[must_use]
    pub fn with_adblock_rules(mut self, rules: Vec<String>) -> Self {
        self.adblock_rules = rules;
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Replaces the current mock semantic graph (useful for deterministic testing).
    pub fn set_graph(&mut self, graph: SemanticGraph) {
        self.url = graph.url.clone();
        self.graph = graph;
    }

    /// Appends a structured compatibility diagnostic.
    pub fn push_diagnostic(&mut self, diagnostic: CompatibilityDiagnostic) {
        self.diagnostics.push(diagnostic);
    }
}

impl WebEngineBackend for MockWebEngine {
    fn navigate(&mut self, url: &str) -> Result<(), EngineError> {
        let validated_url = match self.navigation_policy.validate_url(url)? {
            ValidatedTarget::AboutBlank => "about:blank".to_owned(),
            ValidatedTarget::Network(u) | ValidatedTarget::LocalFile { url: u, .. } => u,
        };
        if self.adblock_enabled
            && let Some(rule) = self
                .adblock_rules
                .iter()
                .find(|rule| !rule.is_empty() && validated_url.contains(rule.as_str()))
        {
            return Err(EngineError::RequestBlocked {
                url: validated_url,
                rule: rule.clone(),
            });
        }
        self.url = validated_url.clone();
        let mut graph = SemanticGraph::new(validated_url.clone(), format!("Page: {validated_url}"));
        graph.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: format!("Loaded {validated_url}"),
            attributes: BTreeMap::new(),
            children: vec![NodeId(2)],
            bounds: Some(BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 1280.0,
                height: 720.0,
            }),
        });
        graph.upsert_node(SemanticNode {
            id: NodeId(2),
            role: AriaRole::Button,
            text: "Continue".to_owned(),
            attributes: BTreeMap::new(),
            children: Vec::new(),
            bounds: Some(BoundingBox {
                x: 24.0,
                y: 64.0,
                width: 120.0,
                height: 40.0,
            }),
        });
        graph.root_id = Some(NodeId(1));
        graph.rebuild_hash_cache();
        self.graph = graph;
        let _ = self.mutation_journal.drain();
        Ok(())
    }

    fn current_url(&self) -> &str {
        &self.url
    }

    fn extract_semantic_graph(&self) -> SemanticGraph {
        self.graph.clone()
    }

    fn evaluate_script(&mut self, script: &str) -> Result<String, EngineError> {
        if script.trim().is_empty() {
            return Err(EngineError::ScriptError(
                "script cannot be empty".to_owned(),
            ));
        }
        if !self.script_mutation_queue.is_empty() {
            let batch = self.script_mutation_queue.remove(0);
            for mutation in batch {
                self.mutation_journal.record(mutation);
            }
        }
        let _ = self.flush_mutations();
        Ok(format!("mock_eval({script})"))
    }

    fn capture_set_of_mark(&self, viewport_width: u32, viewport_height: u32) -> SetOfMarkOverlay {
        build_set_of_mark_overlay(&self.graph, viewport_width, viewport_height)
    }

    fn diagnostics(&self) -> Vec<CompatibilityDiagnostic> {
        self.diagnostics.clone()
    }

    fn sync_mutations(&mut self) -> SemanticDiff {
        let _ = self.flush_mutations();
        let prev = self
            .last_snapshot
            .replace(self.graph.clone())
            .unwrap_or_else(|| SemanticGraph::new(&self.url, &self.graph.title));
        prev.diff(&self.graph)
    }

    fn record_mutation(&mut self, mutation: DomMutation) {
        self.mutation_journal.record(mutation);
    }

    fn set_adblock_enabled(&mut self, enabled: bool) {
        self.adblock_enabled = enabled;
    }

    fn adblock_enabled(&self) -> bool {
        self.adblock_enabled
    }

    fn execute_wasm(&mut self, module_bytes: &[u8]) -> Result<WasmExecutionResult, EngineError> {
        validate_wasm_magic(module_bytes)?;
        let diag = unsupported_wasm_diagnostic();
        push_diagnostic_dedup(&mut self.diagnostics, diag.clone());
        Ok(WasmExecutionResult {
            executed: false,
            module_size_bytes: module_bytes.len(),
            output: None,
            diagnostic: Some(diag),
        })
    }
}

/// Boxed `Send` future alias keeping [`AsyncWebEngineBackend`] object-safe with zero external
/// async runtime dependencies.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Acquires a [`Mutex`] guard, recovering cleanly from poisoned locks without panicking.
fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runtime-agnostic, object-safe asynchronous web engine backend trait.
///
/// All operations take `&self` and return a [`BoxFuture`] so each tab can own an isolated engine
/// instance and be polled concurrently by any Pure-Rust executor without coupling `web-engine` to
/// a specific async runtime.
///
/// # Examples
///
/// ```rust
/// use std::task::{Context, Poll, Waker};
/// use web_engine::{
///     AsyncMockWebEngineFactory, AsyncWebEngineBackend, WebEngineFactory,
/// };
///
/// let factory = AsyncMockWebEngineFactory::new();
/// let engine = factory.create_engine(1);
/// let mut cx = Context::from_waker(Waker::noop());
///
/// let mut nav = engine.navigate("https://example.org/tab-1");
/// match nav.as_mut().poll(&mut cx) {
///     Poll::Ready(Ok(())) => {}
///     other => panic!("expected immediate navigation success, got {other:?}"),
/// }
///
/// let mut url_fut = engine.current_url();
/// match url_fut.as_mut().poll(&mut cx) {
///     Poll::Ready(url) => assert_eq!(url.as_deref(), Some("https://example.org/tab-1")),
///     Poll::Pending => panic!("expected immediate current_url resolution"),
/// }
/// ```
pub trait AsyncWebEngineBackend: Send + Sync {
    /// Navigates this engine instance to `url`.
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>>;

    /// Returns the currently loaded URL, or `None` when no URL is loaded.
    fn current_url(&self) -> BoxFuture<'_, Option<String>>;

    /// Extracts the current DOM/ARIA [`SemanticGraph`].
    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph>;

    /// Evaluates a JavaScript snippet and returns its stringified result.
    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>>;

    /// Generates a viewport-clipped [`SetOfMarkOverlay`] for interactive elements.
    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay>;

    /// Returns structured compatibility diagnostics collected for the current page.
    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>>;

    /// Applies a batch of [`DomMutation`] entries to the engine and returns the number of
    /// mutations processed.
    ///
    /// The default implementation is a no-op returning `Ok(0)` for backends that do not accept
    /// externally injected DOM mutations.
    fn sync_mutations(
        &self,
        _mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        Box::pin(async move { Ok(0) })
    }

    /// Renders the current viewport to a PNG [`RenderedFrame`] using [`AutoFallbackRenderer`] for
    /// the requested [`RenderMode`], optionally overlaying Set-of-Mark visual grounding badges.
    fn render_viewport_png(
        &self,
        mode: RenderMode,
        include_som: bool,
    ) -> BoxFuture<'_, Result<RenderedFrame, EngineError>> {
        Box::pin(async move {
            let graph = self.extract_semantic_graph().await;
            let som = if include_som {
                Some(self.capture_set_of_mark().await)
            } else {
                None
            };
            let viewport = som
                .as_ref()
                .map_or_else(LayoutViewport::default, |overlay| {
                    LayoutViewport::from_dimensions(overlay.viewport_width, overlay.viewport_height)
                });
            AutoFallbackRenderer::new(mode).render_png(&graph, som.as_ref(), viewport)
        })
    }
}

/// Factory trait constructing an isolated [`AsyncWebEngineBackend`] instance per tab.
///
/// Accepts a numeric `tab_key: u64` so `web-engine` remains a leaf crate with zero dependency on
/// `browser-core`.
pub trait WebEngineFactory: Send + Sync {
    /// Concrete [`AsyncWebEngineBackend`] created for each tab.
    type Engine: AsyncWebEngineBackend;

    /// Creates a fresh, isolated engine instance for the tab identified by `tab_key`.
    fn create_engine(&self, tab_key: u64) -> Self::Engine;
}

/// Isolated, per-tab asynchronous mock engine backed by a per-instance `std::sync::Mutex<MockWebEngine>`.
///
/// The internal lock is acquired only briefly during synchronous state access, is never held
/// across an `.await` point, and recovers cleanly from poisoned locks without panicking.
#[derive(Debug)]
pub struct AsyncMockWebEngine {
    inner: Mutex<MockWebEngine>,
    viewport: LayoutViewport,
}

impl Default for AsyncMockWebEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncMockWebEngine {
    /// Creates a new [`AsyncMockWebEngine`] positioned at `about:blank` with a 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self::from_engine(MockWebEngine::new())
    }

    /// Wraps an existing [`MockWebEngine`] in an isolated [`AsyncMockWebEngine`].
    #[must_use]
    pub fn from_engine(engine: MockWebEngine) -> Self {
        Self {
            inner: Mutex::new(engine),
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the logical viewport dimensions used by [`AsyncWebEngineBackend::capture_set_of_mark`].
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }

    /// Configures the engine-level [`EngineNavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(self, policy: EngineNavigationPolicy) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_navigation_policy(policy);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Configures whether adblock request filtering is enabled.
    #[must_use]
    pub fn with_adblock(self, enabled: bool) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_adblock(enabled);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Configures substring URL block rules evaluated when adblock is enabled.
    #[must_use]
    pub fn with_adblock_rules(self, rules: Vec<String>) -> Self {
        let engine = self
            .inner
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .with_adblock_rules(rules);
        Self {
            inner: Mutex::new(engine),
            viewport: self.viewport,
        }
    }

    /// Executes a short synchronous closure against the underlying [`MockWebEngine`].
    pub fn with_inner<R>(&self, f: impl FnOnce(&mut MockWebEngine) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.inner);
        f(&mut guard)
    }
}

impl AsyncWebEngineBackend for AsyncMockWebEngine {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.navigate(&url)
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            let url = guard.current_url();
            (!url.is_empty()).then(|| url.to_owned())
        })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.extract_semantic_graph()
        })
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let script = script.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.evaluate_script(&script)
        })
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        let viewport = self.viewport;
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_set_of_mark(viewport.width, viewport.height)
        })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.diagnostics()
        })
    }

    fn sync_mutations(
        &self,
        mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        let mutations = mutations.to_vec();
        Box::pin(async move {
            if mutations.is_empty() {
                return Ok(0);
            }
            let mut guard = lock_unpoisoned(&self.inner);
            for mutation in mutations {
                guard.record_mutation(mutation);
            }
            Ok(guard.flush_mutations())
        })
    }
}

/// [`WebEngineFactory`] that produces isolated [`AsyncMockWebEngine`] instances for each tab.
#[derive(Debug, Clone)]
pub struct AsyncMockWebEngineFactory {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    adblock_rules: Vec<String>,
    viewport: LayoutViewport,
}

impl Default for AsyncMockWebEngineFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncMockWebEngineFactory {
    /// Creates an [`AsyncMockWebEngineFactory`] with default policy, adblock enabled, and a
    /// 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self {
            navigation_policy: EngineNavigationPolicy::default(),
            adblock_enabled: true,
            adblock_rules: Vec::new(),
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the [`EngineNavigationPolicy`] applied to every created tab engine.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures whether adblock request filtering is enabled on created tab engines.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures substring URL block rules applied to every created tab engine.
    #[must_use]
    pub fn with_adblock_rules(mut self, rules: Vec<String>) -> Self {
        self.adblock_rules = rules;
        self
    }

    /// Configures the logical viewport dimensions applied to every created tab engine.
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }
}

impl WebEngineFactory for AsyncMockWebEngineFactory {
    type Engine = AsyncMockWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        AsyncMockWebEngine::new()
            .with_navigation_policy(self.navigation_policy.clone())
            .with_adblock(self.adblock_enabled)
            .with_adblock_rules(self.adblock_rules.clone())
            .with_viewport(self.viewport.width, self.viewport.height)
    }
}

/// Generic adapter wrapping any synchronous [`WebEngineBackend`] in a per-instance
/// `std::sync::Mutex<E>` so it implements [`AsyncWebEngineBackend`] with zero shared global lock.
///
/// The internal lock is acquired only for brief synchronous operations, is never held across an
/// `.await` boundary, and recovers cleanly from poisoned locks without panicking.
pub struct SyncToAsyncEngine<E: WebEngineBackend> {
    inner: Mutex<E>,
    viewport: LayoutViewport,
}

impl<E: WebEngineBackend> fmt::Debug for SyncToAsyncEngine<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncToAsyncEngine")
            .field("backend", &std::any::type_name::<E>())
            .field("viewport", &self.viewport)
            .finish()
    }
}

impl<E: WebEngineBackend + Default> Default for SyncToAsyncEngine<E> {
    fn default() -> Self {
        Self::new(E::default())
    }
}

impl<E: WebEngineBackend> SyncToAsyncEngine<E> {
    /// Wraps a synchronous [`WebEngineBackend`] instance in a [`SyncToAsyncEngine`].
    #[must_use]
    pub fn new(engine: E) -> Self {
        Self {
            inner: Mutex::new(engine),
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the logical viewport dimensions used by [`AsyncWebEngineBackend::capture_set_of_mark`].
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }

    /// Executes a short synchronous closure against the wrapped [`WebEngineBackend`].
    pub fn with_inner<R>(&self, f: impl FnOnce(&mut E) -> R) -> R {
        let mut guard = lock_unpoisoned(&self.inner);
        f(&mut guard)
    }
}

impl<E: WebEngineBackend> AsyncWebEngineBackend for SyncToAsyncEngine<E> {
    fn navigate(&self, url: &str) -> BoxFuture<'_, Result<(), EngineError>> {
        let url = url.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.navigate(&url)
        })
    }

    fn current_url(&self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            let url = guard.current_url();
            (!url.is_empty()).then(|| url.to_owned())
        })
    }

    fn extract_semantic_graph(&self) -> BoxFuture<'_, SemanticGraph> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.extract_semantic_graph()
        })
    }

    fn evaluate_script(&self, script: &str) -> BoxFuture<'_, Result<String, EngineError>> {
        let script = script.to_owned();
        Box::pin(async move {
            let mut guard = lock_unpoisoned(&self.inner);
            guard.evaluate_script(&script)
        })
    }

    fn capture_set_of_mark(&self) -> BoxFuture<'_, SetOfMarkOverlay> {
        let viewport = self.viewport;
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.capture_set_of_mark(viewport.width, viewport.height)
        })
    }

    fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        Box::pin(async move {
            let guard = lock_unpoisoned(&self.inner);
            guard.diagnostics()
        })
    }

    fn sync_mutations(
        &self,
        mutations: &[DomMutation],
    ) -> BoxFuture<'_, Result<usize, EngineError>> {
        let mutations = mutations.to_vec();
        Box::pin(async move {
            let count = mutations.len();
            if count == 0 {
                return Ok(0);
            }
            let mut guard = lock_unpoisoned(&self.inner);
            let _ = guard.apply_mutations(mutations);
            Ok(count)
        })
    }
}

/// Asynchronous per-tab Pure-Rust web engine wrapping [`PureRustWebEngine`] via
/// [`SyncToAsyncEngine`].
///
/// Each instance owns an independent DOM tree, layout cache, mutation journal, and (when the `js`
/// feature is enabled) its own persistent `BoaJsRuntime` worker thread with zero shared global
/// lock.
pub type AsyncPureRustWebEngine = SyncToAsyncEngine<PureRustWebEngine>;

/// [`WebEngineFactory`] that produces isolated [`AsyncPureRustWebEngine`] instances for each tab.
#[derive(Debug, Clone)]
pub struct AsyncPureRustWebEngineFactory {
    navigation_policy: EngineNavigationPolicy,
    adblock_enabled: bool,
    viewport: LayoutViewport,
}

impl Default for AsyncPureRustWebEngineFactory {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncPureRustWebEngineFactory {
    /// Creates an [`AsyncPureRustWebEngineFactory`] with default policy, adblock enabled, and a
    /// 1280x720 viewport.
    #[must_use]
    pub fn new() -> Self {
        Self {
            navigation_policy: EngineNavigationPolicy::default(),
            adblock_enabled: true,
            viewport: LayoutViewport::default(),
        }
    }

    /// Configures the [`EngineNavigationPolicy`] applied to every created tab engine.
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: EngineNavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Configures whether adblock request filtering is enabled on created tab engines.
    #[must_use]
    pub fn with_adblock(mut self, enabled: bool) -> Self {
        self.adblock_enabled = enabled;
        self
    }

    /// Configures the logical viewport dimensions applied to every created tab engine.
    #[must_use]
    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.viewport = LayoutViewport::from_dimensions(width, height);
        self
    }
}

impl WebEngineFactory for AsyncPureRustWebEngineFactory {
    type Engine = AsyncPureRustWebEngine;

    fn create_engine(&self, _tab_key: u64) -> Self::Engine {
        let mut engine = PureRustWebEngine::new()
            .with_navigation_policy(self.navigation_policy.clone())
            .with_adblock(self.adblock_enabled);
        engine.set_viewport(self.viewport.width, self.viewport.height);
        SyncToAsyncEngine::new(engine).with_viewport(self.viewport.width, self.viewport.height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::WebFeatureCategory;

    #[test]
    fn mock_engine_navigates_and_builds_set_of_mark() {
        let mut engine = MockWebEngine::new();
        engine
            .navigate("https://rust-lang.org")
            .expect("navigation should succeed");

        assert_eq!(engine.current_url(), "https://rust-lang.org");
        let graph = engine.extract_semantic_graph();
        assert_eq!(graph.nodes.len(), 2);

        let som = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som.items.len(), 1);
        assert_eq!(som.items[0].mark_id, 1);
        assert_eq!(som.items[0].node_id, NodeId(2));
        assert_eq!(som.items[0].role, AriaRole::Button);
        assert_eq!(som.items[0].label, "Continue");
    }

    #[test]
    fn pure_rust_engine_parses_html_emits_som_diffs_and_diagnostics() {
        let mut engine = PureRustWebEngine::new();
        let html_v1 = r#"<!doctype html>
        <html>
          <head>
            <title>Checkout</title>
            <style>.legacy { display: -webkit-box; }</style>
          </head>
          <body>
            <main>
              <h1>Order Summary</h1>
              <a href="/cart">Back to Cart</a>
              <button style="width: 160px; height: 44px;">Pay Now</button>
            </main>
          </body>
        </html>"#;

        engine.load_html("https://shop.example.org/checkout", html_v1);
        assert!(engine.take_semantic_diff().is_none());

        let som = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som.items.len(), 2);
        assert!(
            som.items
                .iter()
                .any(|i| i.role == AriaRole::Button && i.label == "Pay Now")
        );
        assert!(
            som.items
                .iter()
                .any(|i| i.role == AriaRole::Link && i.label == "Back to Cart")
        );

        let diags = engine.diagnostics();
        assert!(
            diags
                .iter()
                .any(|d| d.category == WebFeatureCategory::NonStandardCss)
        );

        let html_v2 = html_v1.replace("Pay Now", "Processing...");
        engine.load_html("https://shop.example.org/checkout", &html_v2);
        let diff = engine
            .take_semantic_diff()
            .expect("second snapshot should emit incremental diff");
        assert!(!diff.is_empty());
        assert!(diff.modified.iter().any(|n| n.text == "Processing..."));
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_evaluates_js_with_boa() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org",
            "<html><head><title>JS Page</title></head><body></body></html>",
        );
        let res = engine
            .evaluate_script("document.title + ':' + (6 * 7)")
            .expect("boa eval should succeed");
        assert_eq!(res, "JS Page:42");
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_persists_js_state_and_closures_and_resets_on_navigation() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org/page-a",
            "<html><head><title>Page A</title></head><body></body></html>",
        );

        // Global state persists across consecutive evaluate_script calls.
        assert_eq!(
            engine
                .evaluate_script("globalThis.x = 41")
                .expect("setting globalThis.x should succeed"),
            "41"
        );
        assert_eq!(
            engine
                .evaluate_script("globalThis.x + 1")
                .expect("reading globalThis.x should succeed"),
            "42"
        );

        // Closures and functions persist across consecutive evaluations in the same document.
        engine
            .evaluate_script(
                "function makeCounter(start) { let n = start; return () => ++n; } globalThis.counter = makeCounter(10);",
            )
            .expect("defining closure should succeed");
        assert_eq!(
            engine.evaluate_script("globalThis.counter()").unwrap(),
            "11"
        );
        assert_eq!(
            engine.evaluate_script("globalThis.counter()").unwrap(),
            "12"
        );

        // Adversarial scripts fail cleanly and leave the persistent realm healthy.
        assert!(matches!(
            engine.evaluate_script("while (true) {}"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("(function f() { return f(); })()"),
            Err(EngineError::ScriptError(_))
        ));
        assert_eq!(
            engine
                .evaluate_script("globalThis.counter()")
                .expect("realm should remain healthy after adversarial scripts"),
            "13"
        );

        // Calling load_html resets the JS realm so state never leaks across pages.
        engine.load_html(
            "https://example.org/page-b",
            "<html><head><title>Page B</title></head><body></body></html>",
        );
        assert_eq!(
            engine.evaluate_script("typeof globalThis.x").unwrap(),
            "undefined"
        );
        assert_eq!(
            engine.evaluate_script("typeof globalThis.counter").unwrap(),
            "undefined"
        );
        assert_eq!(engine.evaluate_script("document.title").unwrap(), "Page B");

        // Top-level navigate also resets the JS realm.
        engine
            .evaluate_script("globalThis.secret = 'leak'")
            .unwrap();
        assert_eq!(engine.evaluate_script("globalThis.secret").unwrap(), "leak");
        engine
            .navigate("https://example.org/page-c")
            .expect("navigation should succeed");
        assert_eq!(
            engine.evaluate_script("typeof globalThis.secret").unwrap(),
            "undefined"
        );
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_enforces_default_js_limits_on_adversarial_scripts() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://example.org/\"quoted\"'single'\\\u{2028}\u{2029}",
            "<html><head><title>Adversarial</title></head><body></body></html>",
        );

        assert!(matches!(
            engine.evaluate_script("while (true) {}"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("(function f() { return f(); })()"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("({ toString() { while (true) {} } })"),
            Err(EngineError::ScriptError(_))
        ));
        assert!(matches!(
            engine.evaluate_script("({ [Symbol.toPrimitive]() { while (true) {} } })"),
            Err(EngineError::ScriptError(_))
        ));

        let oversized = "1+".repeat(crate::js::JsExecutionLimits::DEFAULT_MAX_SCRIPT_BYTES);
        assert!(matches!(
            engine.evaluate_script(&oversized),
            Err(EngineError::ScriptError(_))
        ));
    }

    #[cfg(not(feature = "js"))]
    #[test]
    fn pure_rust_engine_uses_disabled_js_runtime_without_js_feature() {
        let mut engine = PureRustWebEngine::new();
        let err = engine.evaluate_script("1 + 1").unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }

    #[test]
    fn pure_rust_engine_supports_custom_disabled_js_runtime() {
        let mut engine =
            PureRustWebEngine::new().with_js_runtime(Box::new(crate::js::DisabledJsRuntime));
        let err = engine.evaluate_script("1 + 1").unwrap_err();
        assert!(matches!(err, EngineError::ScriptError(_)));
    }

    #[test]
    fn engines_block_ssrf_and_dangerous_schemes_without_mutating_state() {
        let mut pure = PureRustWebEngine::new();
        let mut mock = MockWebEngine::new();

        let forbidden_urls = [
            "http://169.254.169.254/ssrf-marker",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://172.16.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "http://service.local/",
            "http://metadata.google.internal/",
            "file:///tmp/ssrf-marker",
            "javascript:void(0)",
            "data:text/html,<button>Injected</button>",
            "http://example.com@127.0.0.1/",
        ];

        for bad_url in forbidden_urls {
            assert!(
                matches!(
                    pure.navigate(bad_url),
                    Err(EngineError::NavigationFailed { .. })
                ),
                "PureRustWebEngine::navigate must reject '{bad_url}'"
            );
            assert_eq!(pure.current_url(), "about:blank");

            assert!(
                matches!(
                    mock.navigate(bad_url),
                    Err(EngineError::NavigationFailed { .. })
                ),
                "MockWebEngine::navigate must reject '{bad_url}'"
            );
            assert_eq!(mock.current_url(), "about:blank");
        }
    }

    #[test]
    fn pure_rust_engine_escapes_html_in_fallback_markup_preventing_dom_injection() {
        let mut engine = PureRustWebEngine::new();
        let payload_url =
            "https://example.org/?q=<button>Injected</button><script>alert(1)</script>&a=\"b\"'c'";
        engine
            .navigate(payload_url)
            .expect("public https URL should navigate");

        let graph = engine.extract_semantic_graph();
        assert!(
            !graph.nodes.values().any(|n| n.role == AriaRole::Button),
            "HTML-bearing URL must not inject interactive Button nodes into SemanticGraph"
        );
        assert!(
            graph.title.contains("<button>Injected</button>"),
            "escaped text should decode as plain title text, got: {}",
            graph.title
        );
        let som = engine.capture_set_of_mark(1280, 720);
        assert!(
            som.items.is_empty(),
            "no injected interactive Set-of-Mark items should appear"
        );
    }

    fn path_to_file_url(path: &Path) -> String {
        let raw = path.to_string_lossy();
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
        let normalized = trimmed.replace('\\', "/");
        if normalized.starts_with('/') {
            format!("file://{normalized}")
        } else {
            format!("file:///{normalized}")
        }
    }

    #[test]
    fn pure_rust_engine_enforces_canonical_file_root_containment_when_enabled() {
        let base = std::env::temp_dir().join(format!(
            "rust_browser_engine_file_root_test_{}",
            std::process::id()
        ));
        let allowed_dir = base.join("allowed");
        let outside_dir = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&allowed_dir).expect("create allowed dir");
        std::fs::create_dir_all(&outside_dir).expect("create outside dir");

        let allowed_file = allowed_dir.join("page.html");
        let outside_file = outside_dir.join("secret.html");
        std::fs::write(
            &allowed_file,
            "<html><head><title>Local OK</title></head><body><h1>Safe Local</h1></body></html>",
        )
        .expect("write allowed file");
        std::fs::write(&outside_file, "<html><body>TOP SECRET</body></html>")
            .expect("write outside file");

        let policy =
            EngineNavigationPolicy::default().with_allowed_file_roots(vec![allowed_dir.clone()]);
        let mut engine = PureRustWebEngine::new().with_navigation_policy(policy);

        // Allowed file inside root loads cleanly and produces an idempotent RFC 8089 file:/// URL
        let ok_url = path_to_file_url(&allowed_file);
        engine
            .navigate(&ok_url)
            .expect("allowlisted local file should load");
        assert_eq!(engine.extract_semantic_graph().title, "Local OK");
        let canonical_url = engine.current_url().to_owned();
        assert!(
            canonical_url.starts_with("file:///"),
            "expected canonical file:/// URL, got: {canonical_url}"
        );
        engine
            .navigate(&canonical_url)
            .expect("canonical file:/// URL should be idempotent");
        assert_eq!(engine.current_url(), canonical_url);

        // RFC 8089 file://localhost/... for an allowlisted local file loads cleanly
        let localhost_url = ok_url.replacen("file:///", "file://localhost/", 1);
        engine
            .navigate(&localhost_url)
            .expect("allowlisted file://localhost/ URL should load");
        assert_eq!(engine.extract_semantic_graph().title, "Local OK");

        // Path traversal escaping root is blocked
        let traversal_url = format!("{}/../outside/secret.html", path_to_file_url(&allowed_dir));
        assert!(matches!(
            engine.navigate(&traversal_url),
            Err(EngineError::NavigationFailed { .. })
        ));
        assert_eq!(engine.extract_semantic_graph().title, "Local OK");

        // Direct outside file is blocked
        let outside_url = path_to_file_url(&outside_file);
        assert!(matches!(
            engine.navigate(&outside_url),
            Err(EngineError::NavigationFailed { .. })
        ));
        assert_eq!(engine.extract_semantic_graph().title, "Local OK");

        // Remote host, UNC network shares, and non-localhost authorities are blocked
        for blocked in [
            "file://evil.example/etc/passwd",
            "file://server/share/page.html",
            "file:////server/share/page.html",
            "file://localhost//server/share/page.html",
            "file://localhost:80/etc/passwd",
            "file://127.0.0.1/etc/passwd",
        ] {
            assert!(
                matches!(
                    engine.navigate(blocked),
                    Err(EngineError::NavigationFailed { .. })
                ),
                "expected '{blocked}' to be blocked"
            );
        }

        // Symlink escaping root is blocked
        #[cfg(unix)]
        {
            let link_path = allowed_dir.join("escape.html");
            std::os::unix::fs::symlink(&outside_file, &link_path).expect("create symlink");
            let symlink_url = path_to_file_url(&link_path);
            assert!(matches!(
                engine.navigate(&symlink_url),
                Err(EngineError::NavigationFailed { .. })
            ));
            assert_eq!(engine.extract_semantic_graph().title, "Local OK");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn windows_file_url_parsing_normalizes_drive_paths_and_rejects_unc_or_malformed() {
        // Valid RFC 8089 Windows drive-letter file:// URLs
        assert_eq!(
            parse_file_url_path("///C:/Users/alice/index.html", true).unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("///c:/Users/alice/index.html", true).unwrap(),
            r"c:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("//localhost/C:/Users/alice/index.html", true).unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            parse_file_url_path("//LOCALHOST/D:/docs/readme.md", true).unwrap(),
            r"D:\docs\readme.md"
        );
        assert_eq!(parse_file_url_path("///C:/", true).unwrap(), r"C:\");

        // Rejected UNC shares, device paths, non-localhost authorities, drive-relative paths, ADS, and backslashes
        for rejected in [
            "//server/share/file.txt",
            "////server/share/file.txt",
            "//localhost//server/share/file.txt",
            "////?/C:/Windows/win.ini",
            "////./PhysicalDrive0",
            "//127.0.0.1/C:/file.txt",
            "//localhost:80/C:/file.txt",
            "//localhost",
            "/C:/Users/alice/index.html",
            "///C:relative/file.txt",
            "///C:",
            "///1:/Users/alice/index.html",
            "///Windows/System32/cmd.exe",
            "///C:/allowed/index.html:Zone.Identifier",
            r"///C:\Users\alice\index.html",
            "///C:/allowed/index.html?query=1",
            "///C:/allowed/index.html#frag",
            "///C:/allowed/index.html\0",
        ] {
            assert!(
                matches!(
                    parse_file_url_path(rejected, true),
                    Err(EngineError::NavigationFailed { .. })
                ),
                "expected Windows file URL suffix '{rejected}' to be rejected"
            );
        }
    }

    #[test]
    fn windows_verbatim_prefix_normalization_and_url_formatting() {
        assert_eq!(
            strip_windows_verbatim_prefix(r"\\?\C:\Users\alice\index.html").unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            strip_windows_verbatim_prefix(r"C:\Users\alice\index.html").unwrap(),
            r"C:\Users\alice\index.html"
        );
        assert_eq!(
            normalize_canonical_path(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
            PathBuf::from(r"C:\Users\alice\index.html")
        );
        assert_eq!(
            format_canonical_file_url(Path::new(r"\\?\C:\Users\alice\index.html"), true).unwrap(),
            "file:///C:/Users/alice/index.html"
        );
        assert_eq!(
            format_canonical_file_url(Path::new("/tmp/allowed/index.html"), false).unwrap(),
            "file:///tmp/allowed/index.html"
        );

        for rejected in [
            r"\\?\UNC\server\share\secret.txt",
            r"\\?\unc\server\share\secret.txt",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\file.txt",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\file.txt",
            r"\\.\PhysicalDrive0",
            r"\\server\share\secret.txt",
            "//server/share/secret.txt",
        ] {
            assert!(
                matches!(
                    strip_windows_verbatim_prefix(rejected),
                    Err(EngineError::NavigationFailed { .. })
                ),
                "expected Windows canonical path '{rejected}' to be rejected"
            );
        }
    }

    #[test]
    fn capture_set_of_mark_reuses_cached_layout_and_recomputes_on_viewport_mismatch() {
        let mut engine = PureRustWebEngine::new();
        let html = r#"<!doctype html>
        <html>
          <head><title>Viewport Cache</title></head>
          <body>
            <button>Primary Action Button With Very Long Label For Width Clamping</button>
            <div style="height: 400px;">Spacer</div>
            <a href="/footer">Footer Link</a>
          </body>
        </html>"#;

        engine.load_html("https://example.org/viewport", html);

        // Cache hit: matching viewport (1280x720) reuses cached `self.graph` directly.
        let cached_som = engine.capture_set_of_mark(1280, 720);
        assert_eq!(cached_som.viewport_width, 1280);
        assert_eq!(cached_som.viewport_height, 720);
        assert_eq!(cached_som.items.len(), 2);
        let expected_from_graph = build_set_of_mark_overlay(&engine.graph, 1280, 720);
        assert_eq!(cached_som, expected_from_graph);
        let wide_button_width = cached_som.items[0].bounds.width;
        assert!(wide_button_width > 200.0);

        // Cache miss: requesting a smaller viewport recomputes layout for 200x150
        // without mutating the engine's cached viewport or graph.
        let resized_som = engine.capture_set_of_mark(200, 150);
        assert_eq!(resized_som.viewport_width, 200);
        assert_eq!(resized_som.viewport_height, 150);
        assert_eq!(resized_som.items.len(), 1);
        assert!(resized_som.items[0].bounds.width <= 200.0);
        assert!(resized_som.items[0].bounds.width < wide_button_width);

        // Cached viewport remains unchanged after an ad-hoc resized capture.
        assert_eq!(engine.viewport_width, 1280);
        assert_eq!(engine.viewport_height, 720);
        assert_eq!(engine.capture_set_of_mark(1280, 720), cached_som);

        // Updating viewport via `set_viewport` refreshes the cache for 200x150.
        engine.set_viewport(200, 150);
        let after_resize_som = engine.capture_set_of_mark(200, 150);
        assert_eq!(after_resize_som, resized_som);
        assert_eq!(
            after_resize_som,
            build_set_of_mark_overlay(&engine.graph, 200, 150)
        );
    }

    #[test]
    fn capture_set_of_mark_clips_to_viewport_excludes_hidden_and_marks_all_interactive_roles() {
        use crate::semantic::AriaStates;

        let mut engine = MockWebEngine::new();
        let mut graph = SemanticGraph::new("https://example.org/som", "SoM");

        // Partially visible on left/top edge -> clipped to (0, 0, 60, 30)
        graph.upsert_node(
            SemanticNode::new(NodeId(1), AriaRole::CheckBox, "Agree").with_bounds(BoundingBox {
                x: -40.0,
                y: -10.0,
                width: 100.0,
                height: 40.0,
            }),
        );
        // Partially visible on right/bottom edge of 400x300 -> clipped to (350, 270, 50, 30)
        graph.upsert_node(
            SemanticNode::new(NodeId(2), AriaRole::Radio, "Option A").with_bounds(BoundingBox {
                x: 350.0,
                y: 270.0,
                width: 120.0,
                height: 60.0,
            }),
        );
        // Fully visible ComboBox and Tab
        graph.upsert_node(
            SemanticNode::new(NodeId(3), AriaRole::ComboBox, "Country").with_bounds(BoundingBox {
                x: 20.0,
                y: 80.0,
                width: 140.0,
                height: 32.0,
            }),
        );
        graph.upsert_node(
            SemanticNode::new(NodeId(4), AriaRole::Tab, "General").with_bounds(BoundingBox {
                x: 20.0,
                y: 120.0,
                width: 90.0,
                height: 28.0,
            }),
        );
        // Off-screen (negative) -> excluded
        graph.upsert_node(
            SemanticNode::new(NodeId(5), AriaRole::Button, "Scrolled Above").with_bounds(
                BoundingBox {
                    x: 10.0,
                    y: -80.0,
                    width: 100.0,
                    height: 40.0,
                },
            ),
        );
        // Off-screen (beyond viewport) -> excluded
        graph.upsert_node(
            SemanticNode::new(NodeId(6), AriaRole::Button, "Below Fold").with_bounds(BoundingBox {
                x: 10.0,
                y: 320.0,
                width: 100.0,
                height: 40.0,
            }),
        );
        // Hidden interactive node -> excluded
        graph.upsert_node(
            SemanticNode::new(NodeId(7), AriaRole::Button, "Hidden CTA")
                .with_bounds(BoundingBox {
                    x: 50.0,
                    y: 50.0,
                    width: 100.0,
                    height: 30.0,
                })
                .with_aria_states(&AriaStates {
                    hidden: true,
                    ..AriaStates::default()
                }),
        );

        engine.set_graph(graph);
        let som = engine.capture_set_of_mark(400, 300);

        assert_eq!(som.items.len(), 4);
        assert_eq!(som.items[0].role, AriaRole::CheckBox);
        assert_eq!(
            som.items[0].bounds,
            BoundingBox {
                x: 0.0,
                y: 0.0,
                width: 60.0,
                height: 30.0,
            }
        );
        assert_eq!(som.items[1].role, AriaRole::Radio);
        assert_eq!(
            som.items[1].bounds,
            BoundingBox {
                x: 350.0,
                y: 270.0,
                width: 50.0,
                height: 30.0,
            }
        );
        assert_eq!(som.items[2].role, AriaRole::ComboBox);
        assert_eq!(som.items[3].role, AriaRole::Tab);
    }

    #[test]
    fn sync_mutations_tracks_incremental_diffs_on_pure_and_mock_engines() {
        let mut pure = PureRustWebEngine::new();
        pure.load_html(
            "https://example.org/sync",
            "<html><body><button>Initial</button></body></html>",
        );
        let first = pure.sync_mutations();
        assert!(!first.added.is_empty());
        assert!(pure.sync_mutations().is_empty());

        pure.load_html(
            "https://example.org/sync",
            "<html><body><button>Updated</button></body></html>",
        );
        let second = pure.sync_mutations();
        assert!(second.modified.iter().any(|n| n.text == "Updated"));

        let mut mock = MockWebEngine::new();
        mock.navigate("https://example.org/a").expect("nav");
        let m1 = mock.sync_mutations();
        assert_eq!(m1.added.len(), 2);
        assert!(mock.sync_mutations().is_empty());

        let mut updated = mock.extract_semantic_graph();
        updated.upsert_node(SemanticNode::new(NodeId(2), AriaRole::Button, "Done"));
        mock.set_graph(updated);
        let m2 = mock.sync_mutations();
        assert_eq!(m2.modified.len(), 1);
        assert_eq!(m2.modified[0].text, "Done");
    }

    #[test]
    fn adblock_toggle_gates_and_bypasses_request_blocking() {
        let mut mock = MockWebEngine::new()
            .with_adblock(true)
            .with_adblock_rules(vec!["ads.example.com".to_owned()]);
        assert!(mock.adblock_enabled());
        assert!(matches!(
            mock.navigate("https://ads.example.com/banner"),
            Err(EngineError::RequestBlocked { .. })
        ));

        mock.set_adblock_enabled(false);
        assert!(!mock.adblock_enabled());
        mock.navigate("https://ads.example.com/banner")
            .expect("disabling adblock should bypass block rules");
        assert_eq!(mock.current_url(), "https://ads.example.com/banner");

        struct AlwaysBlock;
        impl ContentBlocker for AlwaysBlock {
            fn check_request(&self, _: &str, _: &str, _: &str) -> BlockDecision {
                BlockDecision::block("always-block")
            }
        }

        let mut pure = PureRustWebEngine::new().with_content_blocker(Box::new(AlwaysBlock));
        assert!(pure.adblock_enabled());
        assert!(
            pure.check_request("https://ads.example.com/x.js", "script")
                .blocked
        );
        assert!(pure.navigate("https://ads.example.com/page").is_err());

        pure.set_adblock_enabled(false);
        assert!(!pure.adblock_enabled());
        assert!(
            !pure
                .check_request("https://ads.example.com/x.js", "script")
                .blocked
        );
        pure.navigate("https://ads.example.com/page")
            .expect("disabling adblock on PureRustWebEngine should allow navigation");
    }

    #[test]
    fn execute_wasm_validates_magic_header_and_records_unsupported_diagnostic() {
        let valid_wasm = b"\0asm\x01\x00\x00\x00";

        let mut pure =
            PureRustWebEngine::new().with_wasm_runtime(Box::new(ValidatingWasmRuntime::new()));
        assert!(matches!(
            pure.execute_wasm(b""),
            Err(EngineError::WasmError(_))
        ));
        assert!(matches!(
            pure.execute_wasm(b"not-wasm"),
            Err(EngineError::WasmError(_))
        ));
        let pure_res = pure
            .execute_wasm(valid_wasm)
            .expect("valid wasm magic header should return structured result");
        assert!(!pure_res.executed);
        assert_eq!(pure_res.module_size_bytes, valid_wasm.len());
        assert!(pure.diagnostics().iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
        }));

        let mut mock = MockWebEngine::new();
        assert!(matches!(
            mock.execute_wasm(b"\0as"),
            Err(EngineError::WasmError(_))
        ));
        let mock_res = mock
            .execute_wasm(valid_wasm)
            .expect("valid wasm magic header should return structured result");
        assert!(!mock_res.executed);
        assert_eq!(mock_res.module_size_bytes, valid_wasm.len());
        assert!(mock.diagnostics().iter().any(|d| {
            d.category == WebFeatureCategory::WebAssembly
                && d.severity == CompatibilitySeverity::Unsupported
        }));
    }

    #[test]
    fn pure_rust_engine_supports_custom_wasm_runtime_and_limits() {
        use crate::wasm::{WasmBinaryKind, WasmExecutionReport, detect_wasm_binary_kind};

        struct MockInterpreterRuntime;

        impl WasmRuntime for MockInterpreterRuntime {
            fn runtime_kind(&self) -> WasmRuntimeKind {
                WasmRuntimeKind::PureRustInterpreter
            }

            fn execute_module(
                &self,
                wasm_bytes: &[u8],
                limits: &WasmExecutionLimits,
            ) -> Result<WasmExecutionReport, EngineError> {
                if wasm_bytes.len() > limits.max_module_bytes {
                    return Err(EngineError::WasmError("module exceeds limit".to_owned()));
                }
                let kind = detect_wasm_binary_kind(wasm_bytes)?;
                assert_eq!(kind, WasmBinaryKind::CoreModule);
                Ok(WasmExecutionReport {
                    kind,
                    runtime_kind: self.runtime_kind(),
                    module_bytes: wasm_bytes.len(),
                    output: Some("42".to_owned()),
                    diagnostics: Vec::new(),
                })
            }
        }

        let mut engine =
            PureRustWebEngine::new().with_wasm_runtime(Box::new(MockInterpreterRuntime));
        assert_eq!(
            engine.wasm_runtime_kind(),
            WasmRuntimeKind::PureRustInterpreter
        );

        let res = engine
            .execute_wasm(b"\0asm\x01\x00\x00\x00")
            .expect("custom interpreter runtime should execute core module");
        assert!(res.executed);
        assert_eq!(res.module_size_bytes, 8);
        assert_eq!(res.output.as_deref(), Some("42"));
        assert!(res.diagnostic.is_none());

        engine.set_wasm_limits(WasmExecutionLimits::default().with_max_module_bytes(8));
        assert_eq!(engine.wasm_limits().max_module_bytes, 8);
        assert!(matches!(
            engine.execute_wasm(b"\0asm\x01\x00\x00\x00\x00"),
            Err(EngineError::WasmError(_))
        ));
    }

    #[test]
    fn mock_engine_evaluate_script_plays_back_dom_mutation_journal_and_emits_incremental_diff() {
        let mut mock = MockWebEngine::new();
        mock.navigate("https://app.example.org/form")
            .expect("nav should succeed");
        let _ = mock.sync_mutations(); // establish baseline snapshot

        // Queue InsertNode, SetAttribute, SetText, and MoveNode via MutationJournal playback.
        let mut feedback_panel = SemanticNode::new(NodeId(10), AriaRole::Region, "Feedback");
        feedback_panel
            .attributes
            .insert("id".to_owned(), "feedback".to_owned());
        let alert_node = SemanticNode::new(NodeId(11), AriaRole::Alert, "Saving...");

        mock.queue_script_mutations(vec![
            DomMutation::InsertNode {
                parent_id: Some(NodeId(1)),
                index: None,
                node: feedback_panel,
            },
            DomMutation::InsertNode {
                parent_id: Some(NodeId(10)),
                index: None,
                node: alert_node,
            },
            DomMutation::SetText {
                node_id: NodeId(2),
                text: "Submitting...".to_owned(),
            },
            DomMutation::SetAttribute {
                node_id: NodeId(2),
                name: "disabled".to_owned(),
                value: Some("true".to_owned()),
            },
        ]);

        let out = mock
            .evaluate_script("submitForm()")
            .expect("script eval should succeed");
        assert!(out.contains("submitForm()"));
        assert_eq!(mock.pending_mutations_len(), 0);

        let diff1 = mock.sync_mutations();
        assert_eq!(diff1.added.len(), 2);
        assert!(diff1.added.iter().any(|n| n.id == NodeId(10)));
        assert!(diff1.added.iter().any(|n| n.id == NodeId(11)));
        assert!(
            diff1
                .modified
                .iter()
                .any(|n| n.id == NodeId(2) && n.text == "Submitting...")
        );

        // MoveNode and RemoveNode via apply_mutations.
        let diff2 = mock.apply_mutations(vec![
            DomMutation::MoveNode {
                node_id: NodeId(11),
                new_parent_id: NodeId(1),
                index: Some(0),
            },
            DomMutation::RemoveNode {
                node_id: NodeId(10),
            },
        ]);
        assert_eq!(diff2.removed, vec![NodeId(10)]);
        let graph = mock.extract_semantic_graph();
        assert!(graph.nodes.contains_key(&NodeId(11)));
        assert_eq!(graph.nodes[&NodeId(1)].children.first(), Some(&NodeId(11)));
        assert!(!graph.nodes.contains_key(&NodeId(10)));
    }

    #[test]
    fn pure_rust_engine_applies_mutation_journal_and_updates_ancestor_hashes() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://app.example.org/items",
            "<html><head><title>Items</title></head><body><main><button id=\"go\">Go</button></main></body></html>",
        );
        let _ = engine.sync_mutations();

        let btn_id = engine
            .extract_semantic_graph()
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some("go"))
            .expect("button should exist")
            .id;

        engine.record_mutation(DomMutation::SetText {
            node_id: btn_id,
            text: "Running".to_owned(),
        });
        assert_eq!(engine.pending_mutations_len(), 1);

        let diff = engine.sync_mutations();
        assert_eq!(engine.pending_mutations_len(), 0);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].id, btn_id);
        assert_eq!(diff.modified[0].text, "Running");
    }

    #[cfg(feature = "js")]
    #[test]
    fn pure_rust_engine_js_host_bindings_flush_mutations_into_semantic_graph() {
        let mut engine = PureRustWebEngine::new();
        engine.load_html(
            "https://app.example.org/js-dom",
            "<html><head><title>JS DOM</title></head><body><button id=\"cta\">Click</button></body></html>",
        );
        let _ = engine.sync_mutations();

        let btn_id = engine
            .extract_semantic_graph()
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some("cta"))
            .expect("cta button should exist")
            .id;

        let script = format!(
            "document.setText({}, 'Clicked'); document.setAttribute({}, 'aria-pressed', 'true'); 'ok'",
            btn_id.0, btn_id.0
        );
        let res = engine
            .evaluate_script(&script)
            .expect("script with host bindings should succeed");
        assert_eq!(res, "ok");

        let diff = engine.sync_mutations();
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].id, btn_id);
        assert_eq!(diff.modified[0].text, "Clicked");
        assert_eq!(
            diff.modified[0]
                .attributes
                .get("aria-pressed")
                .map(String::as_str),
            Some("true")
        );
    }

    #[test]
    fn pure_rust_engine_set_viewport_metrics_recomputes_layout_and_set_of_mark_bounds() {
        let mut engine = PureRustWebEngine::new();
        assert_eq!(
            engine.viewport_metrics(),
            LayoutViewport::new(1280, 720, 1.0, 1.0)
        );

        engine.load_html(
            "https://example.org/zoom",
            r#"<html><body>
                <h1>Zoom Test</h1>
                <button>Submit</button>
            </body></html>"#,
        );
        let som_1x = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som_1x.items.len(), 1);
        let btn_1x = som_1x.items[0].bounds;

        // Increasing scale_factor and font_scale with the same (width, height) must invalidate
        // and recompute cached layout & Set-of-Mark bounds immediately.
        engine.set_viewport_metrics(1280, 720, 2.0, 2.0);
        assert_eq!(
            engine.viewport_metrics(),
            LayoutViewport::new(1280, 720, 2.0, 2.0)
        );

        let som_2x = engine.capture_set_of_mark(1280, 720);
        assert_eq!(som_2x.items.len(), 1);
        let btn_2x = som_2x.items[0].bounds;
        assert!(btn_2x.height > btn_1x.height);
        assert!(btn_2x.width > btn_1x.width);

        // Calling backwards-compatible set_viewport preserves scale_factor and font_scale.
        engine.set_viewport(800, 600);
        assert_eq!(
            engine.viewport_metrics(),
            LayoutViewport::new(800, 600, 2.0, 2.0)
        );

        // Non-finite and out-of-range inputs are sanitized cleanly.
        engine.set_viewport_metrics(0, 0, f32::NAN, f32::INFINITY);
        assert_eq!(
            engine.viewport_metrics(),
            LayoutViewport::new(1, 1, 1.0, 1.0)
        );
    }

    fn poll_immediate<T>(mut fut: BoxFuture<'_, T>) -> T {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(value) => value,
            std::task::Poll::Pending => panic!("expected immediate BoxFuture resolution"),
        }
    }

    #[test]
    fn async_engine_traits_and_adapters_are_send_sync_and_object_safe() {
        fn assert_send_sync<T: Send + Sync>() {}

        assert_send_sync::<AsyncMockWebEngine>();
        assert_send_sync::<AsyncMockWebEngineFactory>();
        assert_send_sync::<SyncToAsyncEngine<PureRustWebEngine>>();
        assert_send_sync::<AsyncPureRustWebEngine>();
        assert_send_sync::<AsyncPureRustWebEngineFactory>();
        assert_send_sync::<Box<dyn AsyncWebEngineBackend>>();
        assert_send_sync::<std::sync::Arc<dyn AsyncWebEngineBackend>>();

        let boxed: Box<dyn AsyncWebEngineBackend> = Box::new(AsyncMockWebEngine::new());
        assert_eq!(
            poll_immediate(boxed.current_url()).as_deref(),
            Some("about:blank")
        );
    }

    #[test]
    fn async_mock_and_sync_to_async_recover_cleanly_from_poisoned_locks() {
        let mock = std::sync::Arc::new(AsyncMockWebEngine::new());
        let mock_clone = std::sync::Arc::clone(&mock);
        let _ = std::thread::spawn(move || {
            mock_clone.with_inner(|_| panic!("intentional poison for test"));
        })
        .join();
        assert!(mock.inner.is_poisoned());

        poll_immediate(mock.navigate("https://example.org/recovered"))
            .expect("poisoned AsyncMockWebEngine should recover cleanly");
        assert_eq!(
            poll_immediate(mock.current_url()).as_deref(),
            Some("https://example.org/recovered")
        );
        assert_eq!(poll_immediate(mock.extract_semantic_graph()).nodes.len(), 2);
        assert_eq!(
            poll_immediate(mock.evaluate_script("1 + 1")).expect("script eval"),
            "mock_eval(1 + 1)"
        );
        assert_eq!(poll_immediate(mock.capture_set_of_mark()).items.len(), 1);
        assert!(poll_immediate(mock.diagnostics()).is_empty());

        let pure = std::sync::Arc::new(AsyncPureRustWebEngine::default());
        let pure_clone = std::sync::Arc::clone(&pure);
        let _ = std::thread::spawn(move || {
            pure_clone.with_inner(|_| panic!("intentional poison for pure engine"));
        })
        .join();
        assert!(pure.inner.is_poisoned());

        poll_immediate(pure.navigate("https://example.org/pure-recovered"))
            .expect("poisoned AsyncPureRustWebEngine should recover cleanly");
        assert_eq!(
            poll_immediate(pure.current_url()).as_deref(),
            Some("https://example.org/pure-recovered")
        );
    }

    #[test]
    fn async_mock_engine_supports_sync_mutations_and_render_viewport_png() {
        let engine = AsyncMockWebEngine::new();
        poll_immediate(engine.navigate("https://example.org/async-mock"))
            .expect("navigate should succeed");

        let applied = poll_immediate(engine.sync_mutations(&[DomMutation::SetText {
            node_id: NodeId(2),
            text: "Updated Async".to_owned(),
        }]))
        .expect("sync_mutations should succeed");
        assert_eq!(applied, 1);

        let graph = poll_immediate(engine.extract_semantic_graph());
        assert_eq!(graph.nodes[&NodeId(2)].text, "Updated Async");

        let frame = poll_immediate(engine.render_viewport_png(RenderMode::Auto, true))
            .expect("render_viewport_png should succeed");
        assert_eq!(frame.width, 1280);
        assert_eq!(frame.height, 720);
        assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
        assert!(frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(frame.som_marker_count, 1);
    }

    #[test]
    fn concurrent_16_tab_isolation_across_async_mock_and_pure_rust_factories() {
        const TAB_COUNT: usize = 16;

        let mock_factory = AsyncMockWebEngineFactory::new();
        let mock_engines: Vec<AsyncMockWebEngine> = (0..TAB_COUNT)
            .map(|idx| mock_factory.create_engine(idx as u64 + 1))
            .collect();

        std::thread::scope(|scope| {
            for (idx, engine) in mock_engines.iter().enumerate() {
                scope.spawn(move || {
                    let url = format!("https://mock.example.org/tab-{idx}");
                    poll_immediate(engine.navigate(&url)).expect("mock navigate");
                    assert_eq!(
                        poll_immediate(engine.current_url()).as_deref(),
                        Some(url.as_str())
                    );
                    let graph = poll_immediate(engine.extract_semantic_graph());
                    assert_eq!(graph.url, url);
                    let res = poll_immediate(engine.evaluate_script(&format!("tab_{idx}")))
                        .expect("mock eval");
                    assert_eq!(res, format!("mock_eval(tab_{idx})"));
                });
            }
        });

        let pure_factory = AsyncPureRustWebEngineFactory::new();
        let pure_engines: Vec<AsyncPureRustWebEngine> = (0..TAB_COUNT)
            .map(|idx| pure_factory.create_engine(idx as u64 + 100))
            .collect();

        std::thread::scope(|scope| {
            for (idx, engine) in pure_engines.iter().enumerate() {
                scope.spawn(move || {
                    let url = format!("https://pure.example.org/tab-{idx}");
                    poll_immediate(engine.navigate(&url)).expect("pure navigate");
                    assert_eq!(
                        poll_immediate(engine.current_url()).as_deref(),
                        Some(url.as_str())
                    );
                    let graph = poll_immediate(engine.extract_semantic_graph());
                    assert_eq!(graph.url, url);

                    #[cfg(feature = "js")]
                    {
                        let setup = format!("globalThis.tabKey = {idx}; globalThis.tabKey");
                        assert_eq!(
                            poll_immediate(engine.evaluate_script(&setup)).expect("js set"),
                            idx.to_string()
                        );
                        assert_eq!(
                            poll_immediate(engine.evaluate_script("globalThis.tabKey"))
                                .expect("js read"),
                            idx.to_string()
                        );
                    }
                    #[cfg(not(feature = "js"))]
                    {
                        assert!(matches!(
                            poll_immediate(engine.evaluate_script("1 + 1")),
                            Err(EngineError::ScriptError(_))
                        ));
                    }
                });
            }
        });

        // Verify post-concurrency isolation: every tab still retains its own URL and state.
        for (idx, engine) in pure_engines.iter().enumerate() {
            let expected = format!("https://pure.example.org/tab-{idx}");
            assert_eq!(
                poll_immediate(engine.current_url()).as_deref(),
                Some(expected.as_str())
            );
            #[cfg(feature = "js")]
            assert_eq!(
                poll_immediate(engine.evaluate_script("globalThis.tabKey")).expect("js verify"),
                idx.to_string()
            );
        }
    }
}
