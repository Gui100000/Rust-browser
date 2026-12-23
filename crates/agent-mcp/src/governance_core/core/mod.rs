//! Core sans-I/O state, policy gates, and handoff lifecycle methods on [`super::GovernanceCore`].
//!
//! Split into focused submodules by responsibility:
//! - [`config`]: construction, sans-I/O snapshotting, runtime setters, and AI disclosure metadata.
//! - [`gates`]: URL/rights/BYOK validation, taint firewall, lifecycle hooks, and circuit breaker.
//! - [`handoff_tickets`]: handoff transition plans and ticket lifecycle/completion ledger.
//! - [`handoff_handlers`]: MCP `handoff_status`, `resume_handoff`, and handoff resource handlers.

mod config;
mod gates;
mod handoff_handlers;
mod handoff_tickets;

pub(crate) use handoff_tickets::SubscriptionClearPlan;
