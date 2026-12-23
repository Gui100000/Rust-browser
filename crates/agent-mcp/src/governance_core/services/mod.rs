//! Shared governance services, subscription event log/notifier, per-tab governance state,
//! and sans-I/O pipeline types used by synchronous and asynchronous orchestrators.

mod core_state;
mod governance_services;
mod subscription;
mod tab_state;

#[cfg(test)]
mod tests;

pub use core_state::TabTargetSnapshot;
pub use subscription::SubscriptionEventNotifier;

pub(crate) use core_state::{
    ActiveHandoffEntry, CommittedGroundNav, CompletedHandoffRecord, GateOutcome, GovernanceCore,
    HandoffTriggerRequest, PendingTerminalHandoff, PreparedGround, PreparedNavigate,
    PreparedSemanticDiff, SansIoToolOutcome,
};
pub(crate) use governance_services::GovernanceServices;
pub(crate) use tab_state::TabGovernanceState;
