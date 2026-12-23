//! Per-tab dual/secondary browser context isolation (default ON).
//!
//! Each browser tab defaults to [`TabContextMode::DualIsolated`], giving autonomous agents an
//! isolated [`AgentContextProfile`] with dedicated storage, OAuth/cookie, and vault partitions
//! plus isolated agent settings. The human operator ([`crate::taint::TrustLevel::UserDirect`]) may
//! inspect or edit any tab's agent settings, selectively copy individual items from Human -> Agent
//! with redacted audit metadata, or explicitly opt a tab into [`TabContextMode::UnifiedShared`] at
//! their own risk by recording a [`UnifiedSharedRiskAck`].
//!
//! # Un-bypassable Security Boundary Invariant
//!
//! Even when a tab is explicitly opted into [`TabContextMode::UnifiedShared`], strict terminal
//! security boundaries—specifically the sandboxed agent terminal and the human-in-the-loop
//! (HITL) gate before real-terminal promotion—**always** remain enforced. Both
//! [`SecondaryTabContext::is_terminal_sandbox_required`] and
//! [`SecondaryTabContext::is_hitl_terminal_promotion_required`] unconditionally return `true`, and
//! any attempt to disable them fails closed with [`crate::error::CoreError::TaintBlocked`].

mod context;
mod profile;
mod registry;

pub use self::context::{DEFAULT_COPY_AUDIT_CAPACITY, SecondaryTabContext};
pub use self::profile::{
    AgentContextProfile, CopiedCookieEntry, CopiedOAuthHandle, SelectiveCopyItem,
    SelectiveCopyRecord, TabContextMode, UnifiedSharedRiskAck,
};
pub use self::registry::TabContextRegistry;
