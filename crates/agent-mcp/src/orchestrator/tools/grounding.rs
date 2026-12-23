use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, CoreError};
use web_engine::WebEngineBackend;

use crate::governance_core::{
    GovernanceCore, audit_outcome_for_error, evict_sync_engine_if_rights_blocked,
};
use crate::protocol::{
    AgentError, AttributedGroundingRequest, GroundingRequest, GroundingResponse,
};

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Executes a headless grounding request with explicit audit attribution metadata.
    pub fn ground_with_attribution(
        &mut self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> Result<GroundingResponse, AgentError> {
        let effective_actor = actor.unwrap_or_default();
        let trust = request.trust;
        let requested_tab = request.tab_id;
        let requested_url = request.url.clone();
        let result = self.ground_inner(request, &effective_actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match &result {
            Ok(resp) => format!("grounding completed for {}", resp.url),
            Err(_) => format!("grounding failed for {requested_url}"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        self.services.record_browser_action(
            "grounding",
            &effective_actor,
            self.current_control_mode(),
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
        result
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit actor and correlation metadata.
    pub fn ground_attributed(
        &mut self,
        request: AttributedGroundingRequest,
    ) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
    }

    fn ground_inner(
        &mut self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<GroundingResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(request.tab_id)?;
        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let prep_outcome = self.core.prepare_ground(
            &self.services,
            target_tab,
            mode,
            can_emit,
            &request,
            actor,
            correlation_id,
        );
        let prepared = self.unwrap_gate(prep_outcome)?;

        let cookie_partition = self.resolve_agent_cookie_partition(target_tab);
        let pre_engine_state = self.engine.capture_engine_state();
        self.sync_outbound_disclosure_header();
        let nav_res = self
            .engine
            .navigate_in_partition(prepared.validated_url.as_str(), Some(cookie_partition));
        self.engine.set_outbound_disclosure_header(None);
        nav_res?;
        let current_url = self.engine.current_url().to_owned();
        let current_graph = self.engine.extract_semantic_graph();
        let loaded_document = self.engine.last_loaded_document();

        let normalized_bundle = GovernanceCore::normalize_graph_for_ground(
            &*self.core.normalizer,
            &current_url,
            &current_graph,
            loaded_document.as_ref(),
        );
        let stability_hash = current_graph.stability_root_hash();

        let commit_outcome = {
            let tab = self
                .tabs
                .get_mut(&target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
            self.core.commit_ground_navigation(
                &self.services,
                &prepared,
                target_tab,
                &mut tab.gov,
                &mut self.rollback_journal,
                can_emit,
                current_url,
                current_graph,
                stability_hash,
                loaded_document.as_ref(),
                pre_engine_state,
                normalized_bundle,
                actor,
                request.trust,
                correlation_id,
            )
        };
        let committed = match self.unwrap_gate(commit_outcome) {
            Ok(committed) => committed,
            Err(err) => {
                let tab_gov = self.tabs.get_mut(&target_tab).map(|t| &mut t.gov);
                evict_sync_engine_if_rights_blocked(&mut self.engine, tab_gov, &err);
                return Err(err);
            }
        };

        let set_of_mark = if prepared.include_set_of_mark {
            Some(
                self.engine
                    .capture_set_of_mark(prepared.viewport_width, prepared.viewport_height),
            )
        } else {
            None
        };
        let compatibility_diagnostics = self.engine.diagnostics();

        Ok(GovernanceCore::finalize_ground(
            &self.services,
            target_tab,
            committed,
            set_of_mark,
            compatibility_diagnostics,
            actor,
            request.trust,
            correlation_id,
        ))
    }
}
