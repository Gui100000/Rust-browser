//! Agent Translation Override and Multi-Agent Text Chat Moderation UI command dispatch wiring
//! for [`BrowserApp`].
//!
//! Connects PR #182 `browser-ui` controls ([`TranslationOverrideCommand`] and
//! [`ChatModerationCommand`]) cleanly into [`BrowserApp`]'s translation override subsystem and
//! [`agent_mcp::MultiAgentBridge`] with strict [`TrustLevel::UserDirect`] gating and redacted
//! [`browser_core::AuditSink`] + [`browser_core::action_log::BrowserActionLogStore`] logging.

mod audit;
mod moderation;
mod moderation_dispatch;
mod translation;
mod types;

#[cfg(doc)]
use browser_core::TrustLevel;
#[cfg(doc)]
use browser_ui::{ChatModerationCommand, TranslationOverrideCommand};

#[cfg(doc)]
use crate::BrowserApp;

pub use types::{ChatModerationOutcome, TranslationOverrideOutcome};
