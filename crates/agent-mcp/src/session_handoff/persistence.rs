//! Durable persistence hook for [`SessionHandoffWorkspace`] handoff packets.

use std::sync::{Arc, PoisonError};

use super::{HandoffPacket, SessionHandoffWorkspace};

/// Persistence callback interface for durable [`SessionHandoffWorkspace`] handoff packets.
///
/// Implemented by host applications (such as `browser-app` backed by the unified `profile.redb`
/// store) so looped-agent handoff packets survive browser restarts without adding disk storage
/// dependencies to `agent-mcp`.
pub trait HandoffPersistenceBackend: Send + Sync {
    /// Persists a serialized [`HandoffPacket`] JSON payload and the workspace's `next_seq`.
    fn put_packet_json(
        &self,
        handoff_id: &str,
        packet_json: &str,
        next_seq: u64,
    ) -> Result<(), String>;

    /// Removes a persisted handoff packet by `handoff_id`, returning `true` if one existed.
    fn remove_packet(&self, handoff_id: &str) -> Result<bool, String>;

    /// Clears all persisted handoff packets, returning the count removed.
    fn clear_packets(&self) -> Result<usize, String>;

    /// Loads all persisted handoff packet JSON payloads and the stored `next_seq`.
    fn load_packets_json(&self) -> Result<(Vec<String>, u64), String>;
}

impl SessionHandoffWorkspace {
    /// Attaches a durable [`HandoffPersistenceBackend`], hydrating previously persisted handoff
    /// packets and enabling write-through persistence on subsequent saves, deletes, and clears.
    ///
    /// Returns the number of persisted packets hydrated from the backend.
    pub fn attach_persistence(
        &self,
        backend: Arc<dyn HandoffPersistenceBackend>,
    ) -> Result<usize, String> {
        let (raw_packets, persisted_next_seq) = backend.load_packets_json()?;
        let mut parsed_packets = Vec::with_capacity(raw_packets.len());
        for raw in raw_packets {
            let packet: HandoffPacket = serde_json::from_str(&raw)
                .map_err(|err| format!("corrupted persisted handoff packet: {err}"))?;
            parsed_packets.push(packet.redacted());
        }
        let hydrated_count = parsed_packets.len();

        let (pre_existing, next_seq_snapshot) = {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            let existing: Vec<HandoffPacket> = guard.packets.drain(..).collect();
            let mut max_seq = persisted_next_seq.saturating_sub(1);

            for packet in parsed_packets {
                if let Some(seq) = packet
                    .handoff_id
                    .as_str()
                    .strip_prefix("handoff-")
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    max_seq = max_seq.max(seq);
                }
                if guard.packets.len() >= guard.max_packets {
                    guard.packets.pop_front();
                }
                guard.packets.push_back(packet);
            }

            let mut to_persist = Vec::new();
            for packet in existing {
                if !guard
                    .packets
                    .iter()
                    .any(|p| p.handoff_id == packet.handoff_id)
                {
                    if let Some(seq) = packet
                        .handoff_id
                        .as_str()
                        .strip_prefix("handoff-")
                        .and_then(|s| s.parse::<u64>().ok())
                    {
                        max_seq = max_seq.max(seq);
                    }
                    if guard.packets.len() >= guard.max_packets {
                        guard.packets.pop_front();
                    }
                    to_persist.push(packet.clone());
                    guard.packets.push_back(packet);
                }
            }

            guard.next_seq = guard
                .next_seq
                .max(persisted_next_seq.max(1))
                .max(max_seq.saturating_add(1));
            (to_persist, guard.next_seq)
        };

        for packet in &pre_existing {
            if let Ok(encoded) = serde_json::to_string(packet) {
                backend.put_packet_json(packet.handoff_id.as_str(), &encoded, next_seq_snapshot)?;
            }
        }

        *self
            .persistence
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(backend);
        Ok(hydrated_count)
    }

    pub(super) fn persist_saved_packet(&self, packet: &HandoffPacket, next_seq: u64) {
        let backend = self
            .persistence
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(backend) = backend
            && let Ok(encoded) = serde_json::to_string(packet)
        {
            let _ = backend.put_packet_json(packet.handoff_id.as_str(), &encoded, next_seq);
        }
    }

    pub(super) fn persist_removed_packet(&self, handoff_id: &str) {
        let backend = self
            .persistence
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(backend) = backend {
            let _ = backend.remove_packet(handoff_id);
        }
    }

    pub(super) fn persist_cleared_packets(&self) {
        let backend = self
            .persistence
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(backend) = backend {
            let _ = backend.clear_packets();
        }
    }
}
