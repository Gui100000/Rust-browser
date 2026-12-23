use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome};
use web_engine::WebEngineFactory;

use crate::governance_core::audit_outcome_for_error;
use crate::handoff_gate::BoxFuture;
use crate::protocol::{
    AgentError, AttributedGroundingRequest, GroundingRequest, GroundingResponse,
};

use super::super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Executes a headless grounding request with explicit caller attribution and optional
    /// correlation ID for compliance audit logging.
    pub fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let effective_actor = actor.unwrap_or(ActorIdentity::AnonymousUntrusted);
            let trust = request.trust;
            let requested_tab = request.tab_id;
            let requested_url = request.url.clone();

            let result = self
                .ground_inner(request, &effective_actor, correlation_id.as_deref())
                .await;
            let (audit_tab, outcome, summary) = match &result {
                Ok((tab_id, resp)) => (
                    Some(*tab_id),
                    AuditOutcome::Allowed,
                    format!("grounding completed for {}", resp.url),
                ),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                    format!("grounding failed for {requested_url}"),
                ),
            };
            let active_mode = self.mode_for_tab(audit_tab);
            self.services.record_browser_action(
                "grounding",
                &effective_actor,
                active_mode,
                trust,
                audit_tab,
                "ground",
                Some(&requested_url),
                summary.clone(),
                correlation_id.as_deref(),
                result.as_ref().err(),
            );
            self.services.record_audit(
                effective_actor,
                trust,
                correlation_id.as_deref(),
                audit_tab,
                AuditEventKind::GroundingRequest,
                outcome,
                summary,
            );
            result.map(|(_, resp)| resp)
        })
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit caller actor identity and
    /// correlation metadata.
    pub fn ground_attributed(
        &self,
        request: AttributedGroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
    }
}
