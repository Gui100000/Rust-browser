use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent, TabId, TrustLevel,
};
use serde_json::json;
use web_engine::{EngineStateSnapshot, SemanticGraph};

use crate::protocol::{CdpResponse, SubscriptionEvent};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, TabGovernanceState, extract_origin,
};

impl GovernanceCore {
    /// Commits post-I/O state transitions for CDP `Page.navigate`, `Page.reload`, or
    /// `Page.navigateToHistoryEntry`, returning an optional [`SubscriptionEvent`] for callers
    /// to enqueue outside `GovernanceCore` / tab-state locks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_cdp_navigation(
        &self,
        services: &GovernanceServices,
        command_id: u64,
        method_label: &str,
        expected_url: &str,
        mode: ControlMode,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        stability_hash: u64,
        pre_engine_state: Option<EngineStateSnapshot>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<(CdpResponse, Option<SubscriptionEvent>)> {
        if current_url != expected_url
            && let Err(error) = self.enforce_rights_policy(&current_url, mode, None)
        {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);
        let diff = tab_state.compute_diff(&new_origin, &current_graph);
        let root_hash = current_graph.merkle_root_hash();
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id,
                url: current_url.clone(),
                root_hash,
            },
            tab_id,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.record_circuit_breaker(
            services,
            tab_id,
            tab_state,
            stability_hash,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        let action_actor = ActionActor::from_actor_and_mode(actor, mode);
        let pre_snapshot = tab_state
            .commit_navigation_with_hashes(
                current_url.clone(),
                new_origin,
                current_graph,
                root_hash,
                stability_hash,
                Some(diff.clone()),
            )
            .with_engine_state(pre_engine_state);
        let _ = rollback_journal.record_checkpoint(
            tab_id,
            action_actor,
            format!("cdp {method_label} -> {current_url}"),
            current_url.clone(),
            root_hash,
            pre_snapshot,
        );
        let subscription_event =
            can_emit.then_some(SubscriptionEvent::SemanticDiffAvailable { tab_id, diff });
        services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("cdp {method_label} to {current_url}"),
        );
        GateOutcome::Proceed((
            CdpResponse {
                id: command_id,
                result: json!({
                    "frameId": "main",
                    "tabId": tab_id,
                    "url": current_url,
                }),
            },
            subscription_event,
        ))
    }
}
