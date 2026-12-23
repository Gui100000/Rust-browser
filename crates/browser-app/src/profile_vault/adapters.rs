//! Persistence adapters bridging [`RedbProfileStore`] into `agent-mcp` governance subsystems.

use std::collections::BTreeMap;
use std::sync::Arc;

use agent_mcp::{BridgeBanPersistenceBackend, HandoffPersistenceBackend};
use browser_core::RedbProfileStore;

/// Adapter bridging [`RedbProfileStore`] into [`agent_mcp::SessionHandoffWorkspace`].
pub(super) struct RedbHandoffBackend {
    pub(super) store: Arc<RedbProfileStore>,
}

impl HandoffPersistenceBackend for RedbHandoffBackend {
    fn put_packet_json(
        &self,
        handoff_id: &str,
        packet_json: &str,
        next_seq: u64,
    ) -> Result<(), String> {
        self.store
            .put_handoff_packet_json(handoff_id, packet_json, next_seq)
            .map_err(|err| err.to_string())
    }

    fn remove_packet(&self, handoff_id: &str) -> Result<bool, String> {
        self.store
            .remove_handoff_packet(handoff_id)
            .map_err(|err| err.to_string())
    }

    fn clear_packets(&self) -> Result<usize, String> {
        self.store
            .clear_handoff_packets()
            .map_err(|err| err.to_string())
    }

    fn load_packets_json(&self) -> Result<(Vec<String>, u64), String> {
        self.store
            .load_handoff_packets_json()
            .map_err(|err| err.to_string())
    }
}

/// Adapter bridging [`RedbProfileStore`] into [`agent_mcp::MultiAgentBridge`].
pub(super) struct RedbBridgeBanBackend {
    pub(super) store: Arc<RedbProfileStore>,
}

impl BridgeBanPersistenceBackend for RedbBridgeBanBackend {
    fn put_ban(&self, participant_id: &str, reason: &str) -> Result<(), String> {
        self.store
            .put_bridge_ban(participant_id, reason)
            .map_err(|err| err.to_string())
    }

    fn remove_ban(&self, participant_id: &str) -> Result<bool, String> {
        self.store
            .remove_bridge_ban(participant_id)
            .map_err(|err| err.to_string())
    }

    fn list_bans(&self) -> Result<BTreeMap<String, String>, String> {
        self.store.list_bridge_bans().map_err(|err| err.to_string())
    }
}
