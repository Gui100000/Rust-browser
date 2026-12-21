//! Shared-state orchestration layer for MCP (`2026-07-28`), CDP, and headless
//! LLM web grounding endpoints.
//!
//! Provides synchronous and asynchronous orchestrators alongside loopback
//! [`http_transport`] (Streamable-HTTP MCP), [`cdp_server`] (CDP HTTP discovery and
//! WebSocket), [`stdio_transport`] (JSON-RPC 2.0 stdio), [`wasi_runtime`] (WASI
//! sandboxing), [`multi_agent_bridge`], [`rollback`], and [`session_handoff`], while
//! enforcing Zero-Token Sleep, taint-firewall gating, and 3-action anti-loop circuit
//! breaking.
//!
//! # Example
//!
//! ```rust
//! use agent_mcp::{AgentError, McpServerInterface, McpToolCall, SharedStateOrchestrator};
//! use browser_core::{ControlMode, TrustLevel};
//! use web_engine::MockWebEngine;
//!
//! let mut orchestrator =
//!     SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
//!
//! // Trusted user-directed navigation succeeds and returns a semantic diff payload.
//! let response = orchestrator
//!     .handle_tool_call(McpToolCall::navigate(
//!         "https://www.rust-lang.org",
//!         TrustLevel::UserDirect,
//!     ))
//!     .expect("trusted navigation should succeed");
//! assert!(response.success);
//!
//! // Untrusted web content attempting navigation triggers fail-closed HITL gating
//! // and Zero-Token Sleep with a pending MCP elicitation request.
//! let err = orchestrator
//!     .handle_tool_call(McpToolCall::navigate(
//!         "https://example.org/next",
//!         TrustLevel::UntrustedWebContent,
//!     ))
//!     .expect_err("untrusted navigation must require human approval");
//! assert!(matches!(err, AgentError::HumanApprovalRequired(_)));
//! assert!(orchestrator.pending_elicitation().is_some());
//! assert!(!orchestrator.handoff().can_emit_agent_updates());
//!
//! // Resuming after human review clears the pending elicitation and restores agent mode.
//! let resumed = orchestrator
//!     .resume_from_human(Some(ControlMode::AutonomousAgent))
//!     .expect("human resume should succeed");
//! assert_eq!(resumed, ControlMode::AutonomousAgent);
//! assert!(orchestrator.pending_elicitation().is_none());
//! ```

#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

/// Runtime-agnostic asynchronous per-tab orchestrator for MCP, CDP, and headless grounding.
pub mod async_orchestrator;
/// Zero-dependency Pure-Rust loopback CDP HTTP discovery and RFC 6455 WebSocket server.
pub mod cdp_server;
/// Runtime-agnostic sans-I/O governance core shared by synchronous and asynchronous orchestrators.
pub(crate) mod governance_core;
/// Runtime-agnostic, cancellation-safe, zero-polling handoff wait gate and `BoxFuture` alias.
pub mod handoff_gate;
/// Zero-dependency Pure-Rust loopback Streamable-HTTP MCP `2026-07-28` server (`POST`/`GET` SSE/`DELETE`).
pub mod http_transport;
/// Safe multi-agent and agent-to-non-agentic-LLM collaboration bridge with real-time human inspection.
pub mod multi_agent_bridge;
/// Shared-state orchestrator coordinating MCP, CDP, grounding, per-tab isolation, and safety gates.
pub mod orchestrator;
/// Protocol error types, request/response envelopes, and MCP/CDP/grounding trait boundaries.
pub mod protocol;
/// Opt-in Pure-Rust `rmcp` + `tokio` transport shell for stdio and Streamable-HTTP MCP servers.
#[cfg(feature = "rmcp-transport")]
pub mod rmcp_transport;
/// Bounded, deterministic agent action checkpointing and human-directed rollback/restore.
pub mod rollback;
/// Browser-hosted structured session handoff workspace for looped AI agents.
pub mod session_handoff;
/// Bounded wire framing helpers for [`stdio_transport`].
pub(crate) mod stdio_framing;
/// Pure-Rust JSON-RPC 2.0 / MCP `2026-07-28` stdio transport server over `BufRead`/`Write`.
pub mod stdio_transport;
/// Pure-Rust WebAssembly/WASI sandbox adapters and bounded base64 decoding.
pub mod wasi_runtime;
/// Zero-dependency Pure-Rust FIPS 180-4 SHA-256 verification for WASI modules.
pub(crate) mod wasi_sha256;

pub use async_orchestrator::{AsyncSharedStateOrchestrator, AsyncTabSession};
pub use cdp_server::{
    CdpServer, CdpServerConfig, CdpServerError, CdpServerHandle, DEFAULT_CDP_WS_IDLE_TIMEOUT,
    DEFAULT_MAX_CDP_CONCURRENT_CONNECTIONS, HARD_MAX_CDP_FRAME_BYTES,
};
pub use governance_core::{
    CDP_PROTOCOL_VERSION, SubscriptionEventNotifier, TabContextInspection, TabTargetSnapshot,
};
pub use handoff_gate::{BoxFuture, HandoffGateEvent, HandoffWaitFuture, HandoffWaitGate};
pub use http_transport::{
    AsyncOrchestratorHost, DEFAULT_HTTP_SESSION_TTL, DEFAULT_MAX_HTTP_CONCURRENT_CONNECTIONS,
    DEFAULT_MAX_HTTP_SESSIONS, DEFAULT_SSE_KEEPALIVE_INTERVAL, HARD_MAX_HTTP_FRAME_BYTES,
    HARD_MAX_HTTP_SESSIONS, HttpTransportError, LaunchSecret, McpHttpSession, McpSessionStore,
    OrchestratorHost, SessionCreateError, StreamableHttpConfig, StreamableHttpHandle,
    StreamableHttpServer, validate_loopback_host_header, validate_loopback_host_header_for_port,
    validate_loopback_origin, validate_loopback_origin_for_port,
};
pub use multi_agent_bridge::{
    BridgeBanPersistenceBackend, BridgeChannelId, BridgeError, BridgeMessage, BridgeMessageRequest,
    DEFAULT_MAX_CONSECUTIVE_AGENT_TURNS, DEFAULT_MAX_HISTORY_MESSAGES, DEFAULT_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_PENDING_PER_CHANNEL, HARD_MAX_HISTORY_MESSAGES, HumanInspectionPolicy,
    HumanInterventionAction, HumanInterventionOutcome, LiveInspectionSnapshot,
    MAX_BRIDGE_CHAT_MESSAGE_CHARS, MAX_CAPABILITIES_PER_PARTICIPANT, MAX_CHANNEL_ID_LEN,
    MAX_DISPLAY_NAME_LEN, MAX_PARTICIPANT_ID_LEN, MIN_AGENT_MESSAGE_INTERVAL_MS,
    MessageInspectionState, MultiAgentBridge, ParticipantDescriptor, ParticipantRole,
    is_privileged_browser_capability,
};
pub use orchestrator::{
    MAX_ACTIVE_HANDOFF_TICKETS, MAX_SUBSCRIPTION_EVENTS, SharedStateOrchestrator,
};
pub use protocol::{
    AgentError, AsyncCdpBridge, AsyncGroundingEndpoint, AsyncMcpServerInterface,
    AttributedGroundingRequest, CdpBridge, CdpCommand, CdpResponse, ClientCapabilities,
    DEFAULT_MAX_JSONRPC_FRAME_BYTES, GroundingEndpoint, GroundingRequest, GroundingResponse,
    HandoffResolutionReceipt, HandoffTicket, InputRequestDescriptor, InputRequestMode,
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonRpcError, JsonRpcId, JsonRpcNotification,
    JsonRpcRequest, JsonRpcResponse, MAX_HANDOFF_WAIT_CAP_SECS, MCP_ERR_CIRCUIT_BREAKER_TRIPPED,
    MCP_ERR_HUMAN_APPROVAL_REQUIRED, MCP_ERR_POLICY_BLOCKED, MCP_ERR_TAINT_DENIED,
    MCP_ERR_ZERO_TOKEN_SLEEP, MCP_PROTOCOL_VERSION, McpElicitationCapability,
    McpElicitationRequest, McpJsonRpcDispatcher, McpResourceSubscription, McpResourcesCapability,
    McpServerCapabilities, McpServerInfo, McpServerInterface, McpToolCall, McpToolDefinition,
    McpToolOutcome, McpToolResponse, McpToolsCapability, SubscriptionEvent, SubscriptionEventKind,
    SubscriptionFilter, SyncOrchestratorAsyncAdapter, mcp_tool_catalog,
};
#[cfg(feature = "rmcp-transport")]
pub use rmcp_transport::{
    HostRmcpTarget, RmcpDispatchTarget, RmcpStreamableHttpHandle, RmcpStreamableHttpServer,
    rmcp_streamable_http_server_config, serve_rmcp_stdio, serve_rmcp_stdio_io,
};
pub use rollback::{
    ActionActor, ActionCheckpoint, ActionCheckpointId, ActionCheckpointSummary,
    ActionRollbackJournal, ActionSnapshot, DEFAULT_CHECKPOINT_CAPACITY_PER_TAB,
    MAX_ROLLBACK_REASON_LEN, RollbackError, RollbackNotice, RollbackReason, RollbackReceipt,
    RollbackReceiptSummary,
};
pub use session_handoff::{
    DEFAULT_MAX_HANDOFF_PACKETS, HANDOFF_PACKET_SCHEMA_VERSION, HARD_MAX_HANDOFF_PACKETS,
    HandoffArtifactRef, HandoffPacket, HandoffPersistenceBackend, HandoffTabContext,
    LOOPED_AGENT_HANDOFF_SKILL_MD, MAX_HANDOFF_ARTIFACTS, MAX_HANDOFF_ID_LEN,
    MAX_HANDOFF_LIST_ITEMS, MAX_HANDOFF_TABS, SessionHandoffError, SessionHandoffId,
    SessionHandoffWorkspace, render_handoff_packet_markdown,
};
pub use stdio_transport::{
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MCP_PROTOCOL_VERSION, HARD_MAX_FRAME_BYTES, JsonRpcFraming,
    StdioMcpServer, StdioTransportConfig, StdioTransportStats, serve_stdio_host,
    serve_stdio_with_handler,
};
#[cfg(feature = "wasmi")]
pub use wasi_runtime::WasmiWasiSandbox;
pub use wasi_runtime::{
    DEFAULT_MAX_WASI_OUTPUT_BYTES, DEFAULT_MAX_WASM_MODULE_BYTES, UnavailableWasiSandbox,
    decode_base64_bounded, default_wasi_sandbox, encode_base64,
};
