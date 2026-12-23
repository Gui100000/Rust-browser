//! Async Tokio + `rmcp` Streamable-HTTP MCP `2026-07-28` transport shell.
//!
//! Enforces every security invariant from [`crate::http_transport::StreamableHttpServer`]
//! (loopback-only binding, bound-port `Host` & `Origin` pinning, `LaunchSecret` bearer auth,
//! 128-bit `getrandom` CSPRNG `Mcp-Session-Id` tokens with non-evicting bounded capacity,
//! mandatory `Mcp-Session-Id` on all non-`initialize` requests, bounded `Content-Length` and
//! `Transfer-Encoding: chunked` POST decoding) while driving `GET /mcp` SSE streams and
//! `handoff_status` waits asynchronously on [`crate::HandoffWaitGate`] and
//! [`crate::SubscriptionEventNotifier`] with zero polling loops and zero locks held across
//! `.await`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod connection;
mod handlers;
mod server;
mod sse;

pub use server::{
    RmcpStreamableHttpHandle, RmcpStreamableHttpServer, rmcp_streamable_http_server_config,
};
