//! [`SessionHandoffWorkspace`] inspection, trust-guarded deletion, and `browser-ui` projection
//! accessors for [`BrowserApp`].

use agent_mcp::{HandoffPacket, SessionHandoffError, SessionHandoffId, SessionHandoffWorkspace};
use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, TrustLevel};
use browser_ui::{HandoffPacketSummaryItem, HandoffWorkspaceSummaryModel};

use crate::BrowserApp;

fn project_packet_to_ui_summary(packet: &HandoffPacket) -> HandoffPacketSummaryItem {
    let safe = packet.redacted();
    let mut item = HandoffPacketSummaryItem::new(
        safe.handoff_id.as_str(),
        safe.objective,
        safe.taint_watermark,
    );
    item.source_agent_id = safe.source_agent_id;
    item.source_session_id = safe.source_session_id;
    item.created_at_ms = safe.created_at_ms;
    item.pending_steps_count = safe.pending_steps.len();
    item.open_blockers_count = safe.open_blockers.len();
    item.active_tabs_count = safe.active_tabs.len();
    item
}

fn actor_for_workspace_trust(trust: TrustLevel) -> ActorIdentity {
    match trust {
        TrustLevel::UserDirect | TrustLevel::TrustedSystem => ActorIdentity::Human,
        TrustLevel::ExternalToolOutput => ActorIdentity::AutonomousAgent {
            agent_id: "session-handoff".to_owned(),
        },
        TrustLevel::UntrustedWebContent => ActorIdentity::AnonymousUntrusted,
    }
}

impl BrowserApp {
    /// Returns a shared reference to the orchestrator's browser-hosted
    /// [`SessionHandoffWorkspace`].
    #[must_use]
    pub const fn session_handoff_workspace(&self) -> &SessionHandoffWorkspace {
        self.orchestrator.session_handoff_workspace()
    }

    /// Lists all retained redacted [`HandoffPacket`] records in newest-first order.
    #[must_use]
    pub fn list_handoff_packets(&self) -> Vec<HandoffPacket> {
        self.orchestrator.session_handoff_workspace().list_packets()
    }

    /// Loads a redacted [`HandoffPacket`] by its [`SessionHandoffId`], if present.
    #[must_use]
    pub fn load_handoff_packet(&self, handoff_id: &SessionHandoffId) -> Option<HandoffPacket> {
        self.orchestrator
            .session_handoff_workspace()
            .load_by_id(handoff_id)
    }

    /// Loads the most recently saved redacted [`HandoffPacket`], if any.
    #[must_use]
    pub fn load_latest_handoff_packet(&self) -> Option<HandoffPacket> {
        self.orchestrator.session_handoff_workspace().load_latest()
    }

    /// Deletes a stored handoff packet by [`SessionHandoffId`] while enforcing `caller_trust`
    /// trust-tier bounds, recording a redacted [`AuditRecord`], and re-synchronizing the
    /// `browser-ui` [`HandoffWorkspaceSummaryModel`].
    ///
    /// # Errors
    /// Returns [`SessionHandoffError::TrustBoundaryDeleteDenied`] if `caller_trust` is lower than
    /// the stored packet's `taint_watermark`.
    pub fn delete_handoff_packet(
        &mut self,
        handoff_id: &SessionHandoffId,
        caller_trust: TrustLevel,
    ) -> Result<bool, SessionHandoffError> {
        let result = self
            .orchestrator
            .session_handoff_workspace()
            .delete_packet_with_trust(handoff_id, caller_trust);
        match &result {
            Ok(removed) => {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    actor_for_workspace_trust(caller_trust),
                    caller_trust,
                    AuditEventKind::DataErased,
                    AuditOutcome::Allowed,
                    format!(
                        "handoff_workspace delete id={} removed={removed}",
                        handoff_id.as_str()
                    ),
                ));
                let _ = self.sync_handoff_workspace_ui();
            }
            Err(err) => {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    actor_for_workspace_trust(caller_trust),
                    caller_trust,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!(
                        "handoff_workspace delete denied id={} trust={caller_trust:?}",
                        handoff_id.as_str()
                    ),
                ));
            }
        }
        result
    }

    /// Atomically clears all retained handoff packets when `caller_trust` dominates every stored
    /// packet's `taint_watermark`, recording a redacted [`AuditRecord`] and re-synchronizing the
    /// `browser-ui` [`HandoffWorkspaceSummaryModel`].
    ///
    /// # Errors
    /// Returns [`SessionHandoffError::TrustBoundaryDeleteDenied`] if any stored packet has a
    /// higher `taint_watermark` than `caller_trust`.
    pub fn clear_handoff_packets(
        &mut self,
        caller_trust: TrustLevel,
    ) -> Result<usize, SessionHandoffError> {
        let result = self
            .orchestrator
            .session_handoff_workspace()
            .clear_with_trust(caller_trust);
        match &result {
            Ok(removed) => {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    actor_for_workspace_trust(caller_trust),
                    caller_trust,
                    AuditEventKind::DataErased,
                    AuditOutcome::Allowed,
                    format!("handoff_workspace clear removed={removed}"),
                ));
                let _ = self.sync_handoff_workspace_ui();
            }
            Err(err) => {
                self.orchestrator.audit_sink().record(AuditRecord::new(
                    actor_for_workspace_trust(caller_trust),
                    caller_trust,
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: err.to_string(),
                    },
                    format!("handoff_workspace clear denied trust={caller_trust:?}"),
                ));
            }
        }
        result
    }

    /// Projects all packets from [`Self::session_handoff_workspace`] into
    /// [`browser_ui::HeadlessUiShell::handoff_workspace`] and returns a snapshot of the updated
    /// [`HandoffWorkspaceSummaryModel`].
    pub fn sync_handoff_workspace_ui(&mut self) -> HandoffWorkspaceSummaryModel {
        let workspace = self.orchestrator.session_handoff_workspace();
        let capacity = workspace.capacity();
        let projected: Vec<HandoffPacketSummaryItem> = workspace
            .list_packets()
            .iter()
            .map(project_packet_to_ui_summary)
            .collect();
        let model = self.ui.handoff_workspace_mut();
        model.sync_packets(projected, capacity);
        model.clone()
    }
}
