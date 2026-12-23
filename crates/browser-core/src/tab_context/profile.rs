//! Per-tab agent profile, isolation mode, and selective-copy data models.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::audit::redact_sensitive_text;
use crate::tab::{StoragePartitionId, TabId};
use crate::taint::TrustLevel;

const fn always_true() -> bool {
    true
}

/// Isolation mode governing how an autonomous agent interacts with a tab's browser context.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabContextMode {
    /// Default ON: agent operates in an isolated secondary browser context per tab with
    /// dedicated settings, storage, OAuth/cookie, and vault partitions.
    #[default]
    DualIsolated,
    /// Explicit human opt-in at the operator's own risk: shares the tab's browsing context
    /// with the agent while still strictly enforcing terminal sandboxing and HITL promotion gates.
    UnifiedShared,
}

/// Explicit risk acknowledgment recorded when a human opts a tab into
/// [`TabContextMode::UnifiedShared`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnifiedSharedRiskAck {
    /// Provenance trust level of the operator who accepted the risk (always
    /// [`TrustLevel::UserDirect`]).
    pub acknowledged_by: TrustLevel,
    /// Non-empty, redacted human risk acknowledgment note.
    pub acknowledgment_note: String,
    /// UTC timestamp in milliseconds when the risk acknowledgment was recorded.
    pub acknowledged_at_ms: u64,
}

/// Metadata-only reference to a cookie partition entry selectively copied from Human -> Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiedCookieEntry {
    /// Target cookie domain (e.g., `"api.example.com"`).
    pub domain: String,
    /// Cookie name (e.g., `"session_hint"`).
    pub name: String,
    /// Source or destination cookie partition identifier.
    pub partition_id: String,
}

/// Metadata-only reference to an OAuth handle selectively copied from Human -> Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CopiedOAuthHandle {
    /// OAuth provider slug (e.g., `"github"`).
    pub provider_id: String,
    /// Opaque handle identifier referencing the authorized OAuth client/token entry.
    pub handle_id: String,
    /// Approved OAuth scopes associated with this handle.
    pub scopes: Vec<String>,
}

/// Individual item that a human operator ([`TrustLevel::UserDirect`]) may selectively copy
/// from the human browser context into a tab's isolated agent context.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectiveCopyItem {
    /// Copy a single key/value configuration setting into the agent profile.
    Setting {
        /// Setting key name.
        key: String,
        /// Setting value.
        value: String,
    },
    /// Copy a scoped cookie partition entry reference into the agent's cookie partition.
    CookiePartitionEntry {
        /// Cookie domain.
        domain: String,
        /// Cookie name.
        name: String,
        /// Cookie partition identifier.
        partition_id: String,
    },
    /// Copy an opaque OAuth handle reference into the agent's OAuth partition.
    OAuthHandleRef {
        /// OAuth provider identifier.
        provider_id: String,
        /// Opaque OAuth handle identifier.
        handle_id: String,
        /// Scopes permitted for this handle.
        scopes: Vec<String>,
    },
    /// Copy a single origin-scoped storage entry into the agent's storage partition.
    StorageEntry {
        /// Origin owning the storage entry (e.g., `"https://app.example.com"`).
        origin: String,
        /// Storage key name.
        key: String,
        /// Storage value.
        value: String,
    },
}

impl fmt::Debug for SelectiveCopyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Setting { key, value } => f
                .debug_struct("SelectiveCopyItem::Setting")
                .field("key", key)
                .field("value", &redact_sensitive_text(value))
                .finish(),
            Self::CookiePartitionEntry {
                domain,
                name,
                partition_id,
            } => f
                .debug_struct("SelectiveCopyItem::CookiePartitionEntry")
                .field("domain", domain)
                .field("name", name)
                .field("partition_id", partition_id)
                .finish(),
            Self::OAuthHandleRef {
                provider_id,
                handle_id: _,
                scopes,
            } => f
                .debug_struct("SelectiveCopyItem::OAuthHandleRef")
                .field("provider_id", provider_id)
                .field("handle_id", &"[REDACTED_HANDLE]")
                .field("scopes", scopes)
                .finish(),
            Self::StorageEntry { origin, key, .. } => f
                .debug_struct("SelectiveCopyItem::StorageEntry")
                .field("origin", origin)
                .field("key", key)
                .field("value", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Redacted audit metadata recorded whenever a human selectively copies an item from
/// Human -> Agent for a tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectiveCopyRecord {
    /// Tab whose agent context received the copied item.
    pub tab_id: TabId,
    /// Canonical snake-case kind of the copied item.
    pub item_kind: String,
    /// Redacted summary describing the copied item without leaking raw secret values.
    pub redacted_summary: String,
    /// Provenance trust level of the actor who performed the copy (always
    /// [`TrustLevel::UserDirect`]).
    pub copied_by: TrustLevel,
    /// UTC timestamp in milliseconds when the copy occurred.
    pub copied_at_ms: u64,
}

/// Isolated per-tab agent context profile holding dedicated partition identifiers, isolated
/// settings, selectively copied references, and the un-bypassable terminal sandbox invariant.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentContextProfile {
    /// Isolated key/value settings specific to the agent context for this tab.
    pub settings: BTreeMap<String, String>,
    /// Dedicated OAuth and cookie partition identifier isolated from the human tab context.
    pub oauth_cookie_partition_id: String,
    /// Dedicated DOM/storage partition identifier isolated from the human tab context.
    pub storage_partition_id: StoragePartitionId,
    /// Dedicated secret/vault partition identifier isolated from the human tab context.
    pub vault_partition_id: String,
    /// Cookie partition entry references explicitly copied from Human -> Agent.
    #[serde(default)]
    pub copied_cookies: BTreeMap<String, CopiedCookieEntry>,
    /// OAuth handle references explicitly copied from Human -> Agent.
    #[serde(default)]
    pub copied_oauth_handles: BTreeMap<String, CopiedOAuthHandle>,
    /// Origin-scoped storage entries explicitly copied from Human -> Agent (keyed by
    /// `"{origin}::{key}"`).
    #[serde(default)]
    pub copied_storage_entries: BTreeMap<String, String>,
    /// Un-bypassable invariant: agent terminal sandboxing is always enforced.
    #[serde(default = "always_true")]
    pub(super) terminal_sandbox_enforced: bool,
}

impl fmt::Debug for AgentContextProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentContextProfile")
            .field("settings_count", &self.settings.len())
            .field("oauth_cookie_partition_id", &self.oauth_cookie_partition_id)
            .field("storage_partition_id", &self.storage_partition_id)
            .field("vault_partition_id", &self.vault_partition_id)
            .field("copied_cookies_count", &self.copied_cookies.len())
            .field(
                "copied_oauth_handles_count",
                &self.copied_oauth_handles.len(),
            )
            .field(
                "copied_storage_entries_count",
                &self.copied_storage_entries.len(),
            )
            .field(
                "terminal_sandbox_enforced",
                &self.is_terminal_sandbox_required(),
            )
            .finish()
    }
}

impl AgentContextProfile {
    /// Creates a new isolated [`AgentContextProfile`] with deterministic per-tab partition IDs
    /// and `terminal_sandbox_enforced = true`.
    #[must_use]
    pub fn for_tab(tab_id: TabId) -> Self {
        Self {
            settings: BTreeMap::new(),
            oauth_cookie_partition_id: format!("agent-oauth-tab-{}", tab_id.0),
            storage_partition_id: StoragePartitionId(format!("agent-storage-tab-{}", tab_id.0)),
            vault_partition_id: format!("agent-vault-tab-{}", tab_id.0),
            copied_cookies: BTreeMap::new(),
            copied_oauth_handles: BTreeMap::new(),
            copied_storage_entries: BTreeMap::new(),
            terminal_sandbox_enforced: true,
        }
    }

    /// Unconditionally returns `true`: agent terminal sandboxing can never be disabled.
    #[must_use]
    pub const fn is_terminal_sandbox_required(&self) -> bool {
        let _ = self.terminal_sandbox_enforced;
        true
    }

    /// Unconditionally returns `true`: the HITL gate before real-terminal promotion can never be
    /// disabled.
    #[must_use]
    pub const fn is_hitl_terminal_promotion_required(&self) -> bool {
        true
    }
}
