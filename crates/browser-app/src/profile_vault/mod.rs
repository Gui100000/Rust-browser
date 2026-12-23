//! Unified `profile.redb` governance persistence adapters and AEAD-encrypted OAuth/cookie vault
//! hydration & write-through helpers for [`BrowserApp`].
//!
//! Per Dual Supervision ruling `[T-20261219-01]`, all profile governance state (redacted action
//! logs, pre-authorization grants/revocations, looped-agent handoff packets, multi-agent bridge
//! bans, and `Argon2id` + `XChaCha20Poly1305` encrypted OAuth client secrets / authorized cookies)
//! lives inside the unified `profile.redb` database — never in a separate `governance.redb`.

mod adapters;
mod cipher;
mod hydration;
mod key_migration;
#[cfg(test)]
mod tests;

#[cfg(doc)]
use crate::BrowserApp;

pub(crate) use cipher::OAuthVaultCipher;
pub(crate) use hydration::{
    EPHEMERAL_OAUTH_VAULT_WARNING, attach_governance_and_oauth_vault,
    format_legacy_envelope_reauth_warning, rehydrate_oauth_vault_for_attached_store,
};
