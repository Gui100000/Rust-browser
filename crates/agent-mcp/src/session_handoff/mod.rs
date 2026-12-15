//! Browser-hosted structured session handoff workspace for looped AI agents.
//!
//! Looped AI agents frequently operate across fresh context windows or restarted sessions while
//! continuing a long-running browser workflow. [`SessionHandoffWorkspace`] provides a bounded,
//! thread-safe, browser-hosted store where an outgoing agent session can save a validated,
//! secret-redacted [`HandoffPacket`] and the incoming session can load it as structured JSON or
//! as a `SKILL.md`-compatible Markdown brief.
//!
//! # Security Invariants
//!
//! 1. **Automatic Secret Scrubbing:** Every free-form text field in [`HandoffPacket`],
//!    [`HandoffTabContext`], and [`HandoffArtifactRef`] is passed through
//!    [`browser_core::audit::redact_sensitive_text`] (and [`browser_core::redact_action_log_text`])
//!    on save, on [`std::fmt::Debug`] formatting, and when rendering Markdown briefs.
//! 2. **Strict Taint Monotonicity:** [`HandoffPacket::taint_watermark`] defaults fail-closed to
//!    [`browser_core::TrustLevel::UntrustedWebContent`] during deserialization, is clamped to at
//!    most the saving caller's [`browser_core::TrustLevel`] (and never elevated when overwriting
//!    an existing packet ID), and can never elevate trust on load
//!    ([`HandoffPacket::effective_load_trust`] always returns `min(taint_watermark, consumer_trust)`).
//! 3. **Explicit Taint Banners:** Whenever `taint_watermark < TrustLevel::UserDirect`,
//!    [`SessionHandoffWorkspace::render_handoff_markdown`] emits a prominent security warning
//!    banner instructing the incoming session to treat packet contents as untrusted/external data.
//! 4. **Bounded Memory:** The workspace enforces deterministic caps on retained packets,
//!    identifier lengths, active tab records, artifact references, and checklist items.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{PoisonError, RwLock};

use browser_core::{
    TabId, TrustLevel, audit::redact_sensitive_text, current_utc_timestamp_ms,
    redact_action_log_text,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::rollback::ActionCheckpointId;

mod markdown;
pub use markdown::render_handoff_packet_markdown;

/// Current schema version for [`HandoffPacket`] serialization and Markdown rendering.
pub const HANDOFF_PACKET_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of [`HandoffPacket`] records retained in a [`SessionHandoffWorkspace`].
pub const DEFAULT_MAX_HANDOFF_PACKETS: usize = 64;

/// Hard upper bound on [`HandoffPacket`] records retained in a [`SessionHandoffWorkspace`].
pub const HARD_MAX_HANDOFF_PACKETS: usize = 512;

/// Maximum permitted byte length for a [`SessionHandoffId`].
pub const MAX_HANDOFF_ID_LEN: usize = 128;

/// Maximum number of [`HandoffTabContext`] entries allowed in a single [`HandoffPacket`].
pub const MAX_HANDOFF_TABS: usize = 64;

/// Maximum number of [`HandoffArtifactRef`] entries allowed in a single [`HandoffPacket`].
pub const MAX_HANDOFF_ARTIFACTS: usize = 128;

/// Maximum number of checklist items allowed per list field (`completed_steps`, `pending_steps`,
/// `verified_facts`, `open_blockers`) in a single [`HandoffPacket`].
pub const MAX_HANDOFF_LIST_ITEMS: usize = 256;

const MAX_DEBUG_FIELD_CHARS: usize = 160;

/// Built-in `SKILL.md`-compatible guidance explaining how looped AI agents should structure,
/// save, verify, and consume browser-hosted session handoff packets.
pub const LOOPED_AGENT_HANDOFF_SKILL_MD: &str = r#"---
name: looped-agent-session-handoff
version: 3.0.0
description: Structure, save, verify, and consume browser-hosted session handoff packets across looped AI agent sessions without leaking secrets or elevating taint.
audience: agent
---

# Looped AI Agent Session Handoff Skill (v3 — Dec 2026)

Use the browser-hosted `SessionHandoffWorkspace` whenever an autonomous agent session approaches its context budget, pauses for restart, or hands off a multi-step browser workflow to a fresh session.

## 1. Live Loopback Transports & Tool Surface
- **`--mcp-stdio`**: 41-tool canonical catalog over JSON-RPC stdio with server-side `ActorIdentity` binding and fail-closed `max_trust_level` ceiling.
- **`--mcp-http <ADDR>`**: Streamable-HTTP MCP `2026-07-28` with DNS-rebinding `Host`/`Origin` & `Content-Type` CSRF guards and SSE **Zero-Token Sleep** during `WaitingForHuman`.
- **`--remote-debugging-port <PORT>`**: RFC 6455 CDP WebSocket server exposing 7 governed CDP commands under the same Zero-Token Sleep and circuit-breaker invariants.

## 2. Pure-Rust Runtime, Rendering, Media, Persistence & Accessibility Context
- Record active opt-in capabilities when relevant to continuation: `net` (`rustls` + `rustls-rustcrypto`, HTTP `GET`/`POST`/`PUT`/`DELETE`, RFC 6265 cookies, Brotli/gzip, charset decoding), `vector-render` (`vello_cpu` + `parley` + CSS visual styling), `persistence` (`redb`), `desktop-keyring`, `media` (`symphonia 0.6`), `ocr`/`candle` seams, and `wasmi 2.0` (`AggregateStoreLimiter` + `fuel_consumed`).
- **Translation & Accessibility Parity**: `translate_page` enforces exact `en` (`DefaultEnglish`) for AI agents with `UserDirect`-only `AgentTranslationOverride` (`OriginalLanguage` or custom BCP-47); semantic extraction maintains W3C AccName / `lang` / `AccessKit` / Android `AccessibilityNodeProvider` parity.

## 3. Structuring a `HandoffPacket`
Before ending the current session, assemble a concise, verifiable `HandoffPacket`:
- **`objective` / `completed_steps` / `pending_steps`**: State exact user goals, verified completed actions, and ordered remaining steps.
- **`verified_facts` / `open_blockers`**: Capture DOM/tool-verified facts, `WaitingForHuman` blockers, active **`TabContextMode`** (`DualIsolated` vs `UnifiedShared`) plus any **`Human -> Agent`** copied context, active **`AgentTranslationOverride`** (`DefaultEnglish`, `OriginalLanguage`, or custom BCP-47), and any **`human_message`** directives from bidirectional 1,000-char pre-authorization decisions.
- **`active_tabs`**: Record each tab's `tab_id`, `url`, `title`, `semantic_merkle_root`, and `last_checkpoint_id`.
- **`artifacts`**: Reference exported logs, normalized bundles, exact-copy **`> 10,000`-char** auto-exported handoff artifacts, post-capture edited media exports (**`edit_captured_media`** / **`export_captured_media`**), and **`inspect_file_metadata`** **SHA-256** + extension-spoofing verification reports.
- **`next_session_prompt` / `taint_watermark`**: Provide actionable next-session instructions and preserve the lowest `TrustLevel` (`untrusted_web_content` < `external_tool_output` < `user_direct` < `trusted_system`).

## 4. Saving & Hardened Security Governance (`handoff_workspace_save`)
- Never embed raw secrets, tokens, or cookies; `redact_sensitive_text` scrubs fields automatically, and `MultiAgentBridge` enforces secret redaction, text-only chat (**10,000-char** cap, **1 msg/sec** rate limit, **permanent spam ban** on violations), and `UserDirect`-only `ban`/`silence` moderation.
- `SessionHandoffWorkspace` enforces fail-closed trust-tier boundaries on save, delete, and cleanup: elevating trust fails with `TaintEscalationDenied`, lower-trust overwrites fail with `TrustDowngradeOverwriteDenied`, lower-trust deletes/clears fail with `TrustBoundaryDeleteDenied`, and lower-trust eviction floods fail with `EvictionTrustBoundaryDenied`.
- Respect hardened tool boundaries across sessions: fail-closed `exact_copy_text` confinement (`UserDirect`-only `export_dir` override, no `..` traversal), `pre_auth_check` untrusted-grant & actor-spoofing protection, and linear single-use `TerminalApprovalToken` with SHA-256 verification.

## 5. Verifying & Consuming (`handoff_workspace_load` / `handoff_workspace_list`)
- Read back via `handoff_workspace_load` (omitting `handoff_id` loads latest) to verify tabs, artifacts, redaction, and `TAINT WARNING` banners whenever `taint_watermark < user_direct`.
- Treat `effective_trust` (`min(packet.taint_watermark, caller_trust)`) as a hard ceiling; re-verify live `semantic_merkle_root` and URL before resuming `pending_steps`, and delete completed packets with `handoff_workspace_delete`.
"#;

const fn default_untrusted_trust_level() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

const fn default_schema_version() -> u32 {
    HANDOFF_PACKET_SCHEMA_VERSION
}

/// Scrubs credentials, bearer tokens, cookies, URL userinfo, API keys, and JWTs from handoff text.
#[must_use]
fn scrub_handoff_text(input: &str) -> String {
    let base = redact_sensitive_text(input);
    redact_action_log_text(&base)
}

fn truncate_for_debug(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Errors returned by [`SessionHandoffWorkspace`] validation and mutation operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SessionHandoffError {
    /// Provided [`SessionHandoffId`] violated length or character hygiene constraints.
    #[error("invalid session handoff id: {0}")]
    InvalidHandoffId(String),

    /// A required packet field was empty or whitespace-only.
    #[error("handoff packet field `{0}` must not be empty")]
    EmptyField(&'static str),

    /// A bounded collection field exceeded its maximum allowed entry count.
    #[error("handoff packet field `{field}` exceeded maximum allowed count of {max}")]
    LimitExceeded {
        /// Name of the field that exceeded its bound.
        field: &'static str,
        /// Maximum permitted item count for the field.
        max: usize,
    },

    /// Packet declared an unsupported `schema_version`.
    #[error("unsupported handoff packet schema_version {found} (supported: {supported})")]
    UnsupportedSchemaVersion {
        /// Schema version found in the packet.
        found: u32,
        /// Schema version supported by this build.
        supported: u32,
    },

    /// Attempted to overwrite an existing packet with a higher [`TrustLevel`] than previously recorded.
    #[error(
        "taint escalation denied: cannot elevate packet watermark from {existing:?} to {requested:?}"
    )]
    TaintEscalationDenied {
        /// Previously recorded watermark on the packet.
        existing: TrustLevel,
        /// Higher watermark requested by the caller.
        requested: TrustLevel,
    },

    /// Attempted to overwrite a higher-trust packet from a lower [`TrustLevel`].
    #[error(
        "trust boundary denied: cannot overwrite {existing:?} packet from lower-trust {requested:?}"
    )]
    TrustDowngradeOverwriteDenied {
        /// Trust watermark of the existing stored packet.
        existing: TrustLevel,
        /// Lower trust watermark requested by the caller.
        requested: TrustLevel,
    },

    /// Attempted to delete or clear a higher-trust packet from a lower [`TrustLevel`].
    #[error(
        "trust boundary denied: cannot delete {existing:?} packet from lower-trust {requested:?}"
    )]
    TrustBoundaryDeleteDenied {
        /// Highest trust watermark of the protected packet(s).
        existing: TrustLevel,
        /// Lower trust level of the caller attempting deletion.
        requested: TrustLevel,
    },

    /// Workspace is at capacity and all retained packets have a higher [`TrustLevel`] than the caller.
    #[error(
        "trust boundary denied: workspace full of packets more trusted than {requested:?}; refusing eviction"
    )]
    EvictionTrustBoundaryDenied {
        /// Trust watermark of the packet that could not evict a higher-trust entry.
        requested: TrustLevel,
    },

    /// Requested [`SessionHandoffId`] was not found in the workspace.
    #[error("session handoff packet `{0}` not found")]
    PacketNotFound(SessionHandoffId),
}

/// Stable identifier for a [`HandoffPacket`] stored in [`SessionHandoffWorkspace`].
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionHandoffId(pub String);

impl SessionHandoffId {
    /// Constructs a new [`SessionHandoffId`].
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the identifier is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn validate_non_empty(&self) -> Result<(), SessionHandoffError> {
        if self.0.is_empty() {
            return Err(SessionHandoffError::InvalidHandoffId(
                "handoff_id must not be empty".to_owned(),
            ));
        }
        if self.0.len() > MAX_HANDOFF_ID_LEN {
            return Err(SessionHandoffError::InvalidHandoffId(format!(
                "handoff_id exceeds maximum length of {MAX_HANDOFF_ID_LEN} bytes"
            )));
        }
        if self
            .0
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
        {
            return Err(SessionHandoffError::InvalidHandoffId(
                "handoff_id must not contain whitespace, path separators, or control characters"
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Display for SessionHandoffId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SessionHandoffId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SessionHandoffId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SessionHandoffId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

/// Snapshot of an open browser tab attached to a [`HandoffPacket`].
///
/// Implements a redacted [`fmt::Debug`] representation so sensitive URL query parameters or
/// embedded credentials never leak into diagnostic logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffTabContext {
    /// Identifier of the browser tab.
    pub tab_id: TabId,
    /// Last known URL loaded in the tab (redacted on save, debug, and render).
    pub url: String,
    /// Last known document title of the tab (redacted on save, debug, and render).
    #[serde(default)]
    pub title: String,
    /// Last observed semantic graph Merkle root hash for staleness verification.
    #[serde(default)]
    pub semantic_merkle_root: Option<u64>,
    /// Most recent [`ActionCheckpointId`] recorded on this tab, if any.
    #[serde(default)]
    pub last_checkpoint_id: Option<ActionCheckpointId>,
}

impl HandoffTabContext {
    /// Returns a cloned copy with all free-form text fields scrubbed for sensitive tokens.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            tab_id: self.tab_id,
            url: scrub_handoff_text(&self.url),
            title: scrub_handoff_text(&self.title),
            semantic_merkle_root: self.semantic_merkle_root,
            last_checkpoint_id: self.last_checkpoint_id,
        }
    }
}

impl fmt::Debug for HandoffTabContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe = self.redacted();
        f.debug_struct("HandoffTabContext")
            .field("tab_id", &safe.tab_id)
            .field("url", &truncate_for_debug(&safe.url, MAX_DEBUG_FIELD_CHARS))
            .field(
                "title",
                &truncate_for_debug(&safe.title, MAX_DEBUG_FIELD_CHARS),
            )
            .field("semantic_merkle_root", &safe.semantic_merkle_root)
            .field("last_checkpoint_id", &safe.last_checkpoint_id)
            .finish()
    }
}

/// Reference to a workspace artifact (exported log, normalized document, screenshot, or note)
/// carried across agent sessions inside a [`HandoffPacket`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffArtifactRef {
    /// Artifact category (e.g., `"action_log"`, `"normalized_bundle"`, `"screenshot"`, `"report"`).
    pub kind: String,
    /// Local path or `browser://` / `https://` URI pointing to the artifact (redacted).
    pub path_or_uri: String,
    /// Short human- and agent-readable summary of the artifact contents (redacted).
    #[serde(default)]
    pub summary: String,
}

impl HandoffArtifactRef {
    /// Returns a cloned copy with all free-form text fields scrubbed for sensitive tokens.
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            kind: scrub_handoff_text(&self.kind),
            path_or_uri: scrub_handoff_text(&self.path_or_uri),
            summary: scrub_handoff_text(&self.summary),
        }
    }
}

impl fmt::Debug for HandoffArtifactRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe = self.redacted();
        f.debug_struct("HandoffArtifactRef")
            .field("kind", &safe.kind)
            .field(
                "path_or_uri",
                &truncate_for_debug(&safe.path_or_uri, MAX_DEBUG_FIELD_CHARS),
            )
            .field(
                "summary",
                &truncate_for_debug(&safe.summary, MAX_DEBUG_FIELD_CHARS),
            )
            .finish()
    }
}

/// Structured, validated, secret-scrubbed session handoff packet stored by
/// [`SessionHandoffWorkspace`].
///
/// Implements a redacted [`fmt::Debug`] representation and fails closed to
/// [`TrustLevel::UntrustedWebContent`] when `taint_watermark` is omitted during deserialization.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffPacket {
    /// Unique identifier for this handoff packet (auto-assigned if empty on save).
    #[serde(default)]
    pub handoff_id: SessionHandoffId,
    /// UTC creation timestamp in milliseconds since Unix epoch (auto-stamped if `0` on save).
    #[serde(default)]
    pub created_at_ms: u64,
    /// Identifier of the outgoing agent session that produced this packet.
    #[serde(default)]
    pub source_session_id: String,
    /// Identifier of the outgoing agent that produced this packet.
    #[serde(default)]
    pub source_agent_id: String,
    /// Primary workflow objective and completion criteria.
    pub objective: String,
    /// Concrete steps already completed and verified.
    #[serde(default)]
    pub completed_steps: Vec<String>,
    /// Ordered remaining steps for the next session.
    #[serde(default)]
    pub pending_steps: Vec<String>,
    /// Verified factual observations grounded in browser state or tool outputs.
    #[serde(default)]
    pub verified_facts: Vec<String>,
    /// Open blockers, pending human approvals, or unresolved errors.
    #[serde(default)]
    pub open_blockers: Vec<String>,
    /// Snapshots of active browser tabs relevant to this workflow.
    #[serde(default)]
    pub active_tabs: Vec<HandoffTabContext>,
    /// References to supporting artifacts created during the session.
    #[serde(default)]
    pub artifacts: Vec<HandoffArtifactRef>,
    /// Direct prompt / starting instructions for the incoming agent session.
    #[serde(default)]
    pub next_session_prompt: String,
    /// Minimum [`TrustLevel`] provenance watermark across all data incorporated into this packet.
    ///
    /// Fails closed to [`TrustLevel::UntrustedWebContent`] when omitted during deserialization.
    #[serde(default = "default_untrusted_trust_level")]
    pub taint_watermark: TrustLevel,
    /// Schema version of this packet (defaults to [`HANDOFF_PACKET_SCHEMA_VERSION`]).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
}

impl HandoffPacket {
    /// Constructs a new [`HandoffPacket`] with the required `objective` and explicit
    /// `taint_watermark`, stamped with the current UTC millisecond timestamp and
    /// [`HANDOFF_PACKET_SCHEMA_VERSION`].
    #[must_use]
    pub fn new(
        source_session_id: impl Into<String>,
        source_agent_id: impl Into<String>,
        objective: impl Into<String>,
        taint_watermark: TrustLevel,
    ) -> Self {
        Self {
            handoff_id: SessionHandoffId::default(),
            created_at_ms: current_utc_timestamp_ms(),
            source_session_id: source_session_id.into(),
            source_agent_id: source_agent_id.into(),
            objective: objective.into(),
            completed_steps: Vec::new(),
            pending_steps: Vec::new(),
            verified_facts: Vec::new(),
            open_blockers: Vec::new(),
            active_tabs: Vec::new(),
            artifacts: Vec::new(),
            next_session_prompt: String::new(),
            taint_watermark,
            schema_version: HANDOFF_PACKET_SCHEMA_VERSION,
        }
    }

    /// Returns a cloned copy with all free-form text fields scrubbed via
    /// [`browser_core::audit::redact_sensitive_text`] and [`browser_core::redact_action_log_text`].
    #[must_use]
    pub fn redacted(&self) -> Self {
        Self {
            handoff_id: self.handoff_id.clone(),
            created_at_ms: self.created_at_ms,
            source_session_id: scrub_handoff_text(&self.source_session_id),
            source_agent_id: scrub_handoff_text(&self.source_agent_id),
            objective: scrub_handoff_text(&self.objective),
            completed_steps: self
                .completed_steps
                .iter()
                .map(|s| scrub_handoff_text(s))
                .collect(),
            pending_steps: self
                .pending_steps
                .iter()
                .map(|s| scrub_handoff_text(s))
                .collect(),
            verified_facts: self
                .verified_facts
                .iter()
                .map(|s| scrub_handoff_text(s))
                .collect(),
            open_blockers: self
                .open_blockers
                .iter()
                .map(|s| scrub_handoff_text(s))
                .collect(),
            active_tabs: self
                .active_tabs
                .iter()
                .map(HandoffTabContext::redacted)
                .collect(),
            artifacts: self
                .artifacts
                .iter()
                .map(HandoffArtifactRef::redacted)
                .collect(),
            next_session_prompt: scrub_handoff_text(&self.next_session_prompt),
            taint_watermark: self.taint_watermark,
            schema_version: self.schema_version,
        }
    }

    /// Computes the monotonic effective [`TrustLevel`] when a consumer at `consumer_trust` loads
    /// this packet (`min(self.taint_watermark, consumer_trust)`).
    ///
    /// Guarantees that untrusted web content or external tool output recorded in a handoff packet
    /// can never be elevated to [`TrustLevel::UserDirect`] or [`TrustLevel::TrustedSystem`] on load.
    #[must_use]
    pub fn effective_load_trust(&self, consumer_trust: TrustLevel) -> TrustLevel {
        self.taint_watermark.min(consumer_trust)
    }

    /// Renders this packet into a redacted, `SKILL.md`-compatible Markdown handoff brief.
    #[must_use]
    pub fn render_markdown(&self) -> String {
        render_handoff_packet_markdown(self)
    }
}

impl fmt::Debug for HandoffPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let safe = self.redacted();
        f.debug_struct("HandoffPacket")
            .field("handoff_id", &safe.handoff_id)
            .field("created_at_ms", &safe.created_at_ms)
            .field("source_session_id", &safe.source_session_id)
            .field("source_agent_id", &safe.source_agent_id)
            .field(
                "objective",
                &truncate_for_debug(&safe.objective, MAX_DEBUG_FIELD_CHARS),
            )
            .field("completed_steps_len", &safe.completed_steps.len())
            .field("pending_steps_len", &safe.pending_steps.len())
            .field("verified_facts_len", &safe.verified_facts.len())
            .field("open_blockers_len", &safe.open_blockers.len())
            .field("active_tabs", &safe.active_tabs)
            .field("artifacts", &safe.artifacts)
            .field(
                "next_session_prompt",
                &truncate_for_debug(&safe.next_session_prompt, MAX_DEBUG_FIELD_CHARS),
            )
            .field("taint_watermark", &safe.taint_watermark)
            .field("schema_version", &safe.schema_version)
            .finish()
    }
}

#[derive(Debug)]
struct WorkspaceState {
    packets: VecDeque<HandoffPacket>,
    registered_artifacts: VecDeque<HandoffArtifactRef>,
    max_packets: usize,
    next_seq: u64,
}

/// Thread-safe, bounded browser-hosted workspace storing validated [`HandoffPacket`] records for
/// looped AI agent sessions.
///
/// # Examples
///
/// ```rust
/// use agent_mcp::{HandoffPacket, SessionHandoffWorkspace};
/// use browser_core::TrustLevel;
///
/// let workspace = SessionHandoffWorkspace::new();
/// let mut packet = HandoffPacket::new(
///     "session-1",
///     "planner-agent",
///     "Verify checkout summary and await human confirmation",
///     TrustLevel::ExternalToolOutput,
/// );
/// packet.pending_steps.push("Confirm totals with user".to_owned());
///
/// let saved = workspace.save_packet(packet).expect("packet saves");
/// let loaded = workspace.load_latest().expect("latest packet exists");
/// assert_eq!(loaded.handoff_id, saved.handoff_id);
///
/// let md = workspace.render_handoff_markdown(&loaded);
/// assert!(md.contains("TAINT WARNING"));
/// ```
#[derive(Debug)]
pub struct SessionHandoffWorkspace {
    state: RwLock<WorkspaceState>,
}

impl Default for SessionHandoffWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionHandoffWorkspace {
    /// Creates an empty [`SessionHandoffWorkspace`] with [`DEFAULT_MAX_HANDOFF_PACKETS`] capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_HANDOFF_PACKETS)
    }

    /// Creates an empty [`SessionHandoffWorkspace`] bounded to `max_packets` entries (clamped to
    /// `1..=HARD_MAX_HANDOFF_PACKETS`).
    #[must_use]
    pub fn with_capacity(max_packets: usize) -> Self {
        let bounded = max_packets.clamp(1, HARD_MAX_HANDOFF_PACKETS);
        Self {
            state: RwLock::new(WorkspaceState {
                packets: VecDeque::with_capacity(bounded.min(DEFAULT_MAX_HANDOFF_PACKETS)),
                registered_artifacts: VecDeque::new(),
                max_packets: bounded,
                next_seq: 1,
            }),
        }
    }

    /// Returns the maximum number of packets retained by this workspace.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .max_packets
    }

    /// Returns the number of packets currently retained in this workspace.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .packets
            .len()
    }

    /// Returns `true` when no packets are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Validates, scrubs secrets from, and saves `packet` into the workspace.
    ///
    /// - Auto-assigns a monotonic [`SessionHandoffId`] (`handoff-{n}`) if `packet.handoff_id` is
    ///   empty.
    /// - Auto-stamps `created_at_ms` if `0`.
    /// - Enforces strict trust-tier integrity on overwrite: elevating `taint_watermark` fails closed
    ///   with [`SessionHandoffError::TaintEscalationDenied`], and overwriting a higher-trust packet
    ///   from a lower trust tier fails closed with
    ///   [`SessionHandoffError::TrustDowngradeOverwriteDenied`].
    /// - Evicts the oldest packet with `taint_watermark <= packet.taint_watermark` when at capacity,
    ///   failing closed with [`SessionHandoffError::EvictionTrustBoundaryDenied`] if all stored
    ///   packets have higher trust.
    pub fn save_packet(
        &self,
        mut packet: HandoffPacket,
    ) -> Result<HandoffPacket, SessionHandoffError> {
        if packet.schema_version == 0 {
            packet.schema_version = HANDOFF_PACKET_SCHEMA_VERSION;
        }
        if packet.schema_version != HANDOFF_PACKET_SCHEMA_VERSION {
            return Err(SessionHandoffError::UnsupportedSchemaVersion {
                found: packet.schema_version,
                supported: HANDOFF_PACKET_SCHEMA_VERSION,
            });
        }

        if packet.objective.trim().is_empty() {
            return Err(SessionHandoffError::EmptyField("objective"));
        }
        if packet.completed_steps.len() > MAX_HANDOFF_LIST_ITEMS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "completed_steps",
                max: MAX_HANDOFF_LIST_ITEMS,
            });
        }
        if packet.pending_steps.len() > MAX_HANDOFF_LIST_ITEMS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "pending_steps",
                max: MAX_HANDOFF_LIST_ITEMS,
            });
        }
        if packet.verified_facts.len() > MAX_HANDOFF_LIST_ITEMS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "verified_facts",
                max: MAX_HANDOFF_LIST_ITEMS,
            });
        }
        if packet.open_blockers.len() > MAX_HANDOFF_LIST_ITEMS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "open_blockers",
                max: MAX_HANDOFF_LIST_ITEMS,
            });
        }
        if packet.active_tabs.len() > MAX_HANDOFF_TABS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "active_tabs",
                max: MAX_HANDOFF_TABS,
            });
        }
        if packet.artifacts.len() > MAX_HANDOFF_ARTIFACTS {
            return Err(SessionHandoffError::LimitExceeded {
                field: "artifacts",
                max: MAX_HANDOFF_ARTIFACTS,
            });
        }

        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);

        if packet.handoff_id.is_empty() {
            let seq = guard.next_seq;
            guard.next_seq = guard.next_seq.saturating_add(1);
            packet.handoff_id = SessionHandoffId::new(format!("handoff-{seq}"));
        } else {
            packet.handoff_id.validate_non_empty()?;
        }

        if packet.created_at_ms == 0 {
            packet.created_at_ms = current_utc_timestamp_ms();
        }

        // Strict trust-tier integrity on overwrite: an existing packet ID can neither have its
        // taint watermark elevated nor be overwritten by a lower-trust caller.
        if let Some(existing_pos) = guard
            .packets
            .iter()
            .position(|existing| existing.handoff_id == packet.handoff_id)
        {
            let existing_watermark = guard.packets[existing_pos].taint_watermark;
            if packet.taint_watermark > existing_watermark {
                return Err(SessionHandoffError::TaintEscalationDenied {
                    existing: existing_watermark,
                    requested: packet.taint_watermark,
                });
            }
            if packet.taint_watermark < existing_watermark {
                return Err(SessionHandoffError::TrustDowngradeOverwriteDenied {
                    existing: existing_watermark,
                    requested: packet.taint_watermark,
                });
            }
            guard.packets.remove(existing_pos);
        }

        let safe = packet.redacted();
        if guard.packets.len() >= guard.max_packets {
            let evict_pos = guard
                .packets
                .iter()
                .position(|existing| existing.taint_watermark <= safe.taint_watermark)
                .ok_or(SessionHandoffError::EvictionTrustBoundaryDenied {
                    requested: safe.taint_watermark,
                })?;
            guard.packets.remove(evict_pos);
        }
        guard.packets.push_back(safe.clone());
        Ok(safe)
    }

    /// Saves `packet` while enforcing strict taint monotonicity against `caller_trust` by clamping
    /// `packet.taint_watermark` to `min(packet.taint_watermark, caller_trust)`.
    pub fn save_packet_with_trust(
        &self,
        mut packet: HandoffPacket,
        caller_trust: TrustLevel,
    ) -> Result<HandoffPacket, SessionHandoffError> {
        packet.taint_watermark = packet.taint_watermark.min(caller_trust);
        self.save_packet(packet)
    }

    /// Loads the most recently saved [`HandoffPacket`], if any.
    #[must_use]
    pub fn load_latest(&self) -> Option<HandoffPacket> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard.packets.back().map(HandoffPacket::redacted)
    }

    /// Loads a [`HandoffPacket`] by its [`SessionHandoffId`], if present.
    #[must_use]
    pub fn load_by_id(&self, handoff_id: &SessionHandoffId) -> Option<HandoffPacket> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .packets
            .iter()
            .find(|packet| &packet.handoff_id == handoff_id)
            .map(HandoffPacket::redacted)
    }

    /// Lists all retained [`HandoffPacket`] records in newest-first order.
    #[must_use]
    pub fn list_packets(&self) -> Vec<HandoffPacket> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .packets
            .iter()
            .rev()
            .map(HandoffPacket::redacted)
            .collect()
    }

    /// Deletes a stored packet by [`SessionHandoffId`], returning `true` if a packet was removed.
    pub fn delete_packet(&self, handoff_id: &SessionHandoffId) -> bool {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = guard
            .packets
            .iter()
            .position(|packet| &packet.handoff_id == handoff_id)
        {
            guard.packets.remove(pos);
            true
        } else {
            false
        }
    }

    /// Deletes a stored packet by [`SessionHandoffId`] while enforcing caller trust-tier bounds.
    ///
    /// Returns `Ok(false)` when no matching packet exists (without leaking trust metadata), and
    /// fails closed with [`SessionHandoffError::TrustBoundaryDeleteDenied`] when
    /// `caller_trust < packet.taint_watermark`.
    pub fn delete_packet_with_trust(
        &self,
        handoff_id: &SessionHandoffId,
        caller_trust: TrustLevel,
    ) -> Result<bool, SessionHandoffError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let Some(pos) = guard
            .packets
            .iter()
            .position(|packet| &packet.handoff_id == handoff_id)
        else {
            return Ok(false);
        };
        let existing = guard.packets[pos].taint_watermark;
        if caller_trust < existing {
            return Err(SessionHandoffError::TrustBoundaryDeleteDenied {
                existing,
                requested: caller_trust,
            });
        }
        guard.packets.remove(pos);
        Ok(true)
    }

    /// Clears all retained packets from the workspace, returning the number of packets removed.
    pub fn clear(&self) -> usize {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let removed = guard.packets.len();
        guard.packets.clear();
        removed
    }

    /// Atomically clears all retained packets when `caller_trust` dominates every stored packet's
    /// `taint_watermark`, returning the number of packets removed.
    ///
    /// Fails closed with [`SessionHandoffError::TrustBoundaryDeleteDenied`] (reporting the highest
    /// conflicting watermark) without deleting any packet if any stored packet has
    /// `taint_watermark > caller_trust`.
    pub fn clear_with_trust(&self, caller_trust: TrustLevel) -> Result<usize, SessionHandoffError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(highest) = guard
            .packets
            .iter()
            .map(|packet| packet.taint_watermark)
            .filter(|&watermark| watermark > caller_trust)
            .max()
        {
            return Err(SessionHandoffError::TrustBoundaryDeleteDenied {
                existing: highest,
                requested: caller_trust,
            });
        }
        let removed = guard.packets.len();
        guard.packets.clear();
        Ok(removed)
    }

    /// Registers a redacted [`HandoffArtifactRef`] (such as an auto-exported `> 10,000`-char
    /// exact-copy artifact) in this workspace's bounded artifact ledger (capped at
    /// [`MAX_HANDOFF_ARTIFACTS`]).
    pub fn register_artifact(&self, artifact: HandoffArtifactRef) -> HandoffArtifactRef {
        let safe = artifact.redacted();
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if guard.registered_artifacts.len() >= MAX_HANDOFF_ARTIFACTS {
            guard.registered_artifacts.pop_front();
        }
        guard.registered_artifacts.push_back(safe.clone());
        safe
    }

    /// Lists all workspace-registered [`HandoffArtifactRef`] entries in newest-first order.
    #[must_use]
    pub fn registered_artifacts(&self) -> Vec<HandoffArtifactRef> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        guard
            .registered_artifacts
            .iter()
            .rev()
            .map(HandoffArtifactRef::redacted)
            .collect()
    }

    /// Renders `packet` into a redacted, `SKILL.md`-compatible Markdown handoff brief with an
    /// explicit taint banner whenever `packet.taint_watermark < TrustLevel::UserDirect`.
    #[must_use]
    pub fn render_handoff_markdown(&self, packet: &HandoffPacket) -> String {
        render_handoff_packet_markdown(packet)
    }
}

#[cfg(test)]
mod tests {
    use browser_core::{
        InMemorySkillRegistry, SkillAudienceProfile, SkillRegistry, TrustLevel,
        parse_skill_markdown,
    };

    use super::LOOPED_AGENT_HANDOFF_SKILL_MD;

    #[test]
    fn looped_agent_handoff_skill_md_covers_v2_capabilities_and_trust_boundaries() {
        let skill = parse_skill_markdown(LOOPED_AGENT_HANDOFF_SKILL_MD)
            .expect("LOOPED_AGENT_HANDOFF_SKILL_MD must parse as valid SKILL.md");
        assert_eq!(skill.name, "looped-agent-session-handoff");
        assert_eq!(skill.audience, Some(SkillAudienceProfile::AiAgent));

        for required in [
            "TabContextMode",
            "DualIsolated",
            "UnifiedShared",
            "Human -> Agent",
            "AgentTranslationOverride",
            "DefaultEnglish",
            "OriginalLanguage",
            "BCP-47",
            "human_message",
            "1,000-char",
            "> 10,000",
            "edit_captured_media",
            "export_captured_media",
            "inspect_file_metadata",
            "SHA-256",
            "extension-spoofing",
            "10,000-char",
            "1 msg/sec",
            "permanent spam ban",
            "TaintEscalationDenied",
            "TrustDowngradeOverwriteDenied",
            "EvictionTrustBoundaryDenied",
            "handoff_workspace_save",
            "handoff_workspace_load",
            "handoff_workspace_delete",
        ] {
            assert!(
                skill.body.contains(required),
                "LOOPED_AGENT_HANDOFF_SKILL_MD missing `{required}`"
            );
        }
    }

    #[test]
    fn looped_agent_handoff_skill_md_v3_registers_and_covers_refreshed_capabilities() {
        assert!(
            LOOPED_AGENT_HANDOFF_SKILL_MD.contains("version: 3.0.0"),
            "LOOPED_AGENT_HANDOFF_SKILL_MD must declare version 3.0.0 in frontmatter"
        );

        let mut registry = InMemorySkillRegistry::new();
        let registered = registry
            .register_markdown(LOOPED_AGENT_HANDOFF_SKILL_MD, TrustLevel::TrustedSystem)
            .expect("LOOPED_AGENT_HANDOFF_SKILL_MD must register cleanly in SkillRegistry");
        assert_eq!(registered.name, "looped-agent-session-handoff");
        assert_eq!(registered.audience, Some(SkillAudienceProfile::AiAgent));

        let fetched = registry
            .get("looped-agent-session-handoff")
            .expect("registered skill must be retrievable by name");
        assert_eq!(fetched.name, registered.name);

        for required in [
            "--mcp-stdio",
            "41-tool",
            "ActorIdentity",
            "--mcp-http",
            "2026-07-28",
            "Host",
            "Origin",
            "Content-Type",
            "Zero-Token Sleep",
            "--remote-debugging-port",
            "RFC 6455",
            "7 governed CDP commands",
            "rustls-rustcrypto",
            "RFC 6265",
            "Brotli/gzip",
            "vector-render",
            "vello_cpu",
            "parley",
            "translate_page",
            "persistence",
            "redb",
            "desktop-keyring",
            "symphonia 0.6",
            "ocr",
            "candle",
            "wasmi 2.0",
            "AggregateStoreLimiter",
            "fuel_consumed",
            "TrustBoundaryDeleteDenied",
            "exact_copy_text",
            "pre_auth_check",
            "TerminalApprovalToken",
            "MultiAgentBridge",
            "ban",
            "silence",
            "W3C AccName",
            "AccessKit",
            "AccessibilityNodeProvider",
        ] {
            assert!(
                fetched.body.contains(required),
                "LOOPED_AGENT_HANDOFF_SKILL_MD v3 missing `{required}`"
            );
        }
    }
}
