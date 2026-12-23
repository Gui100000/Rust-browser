use std::sync::Arc;

use browser_core::{ActorIdentity, TabId};
use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::{GateOutcome, GovernanceCore, evict_async_session_if_rights_blocked};
use crate::protocol::{AgentError, GroundingRequest, GroundingResponse};

use super::super::{AsyncSharedStateOrchestrator, TabSessionState};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(in crate::async_orchestrator) async fn ground_inner(
        &self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, GroundingResponse), AgentError> {
        let session = self.resolve_session(request.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let normalizer = Arc::clone(&core_snapshot.normalizer);
        let prepared = core_snapshot.prepare_ground(
            &self.services,
            target_tab,
            mode,
            true,
            &request,
            actor,
            correlation_id,
        );
        let prepared = match prepared {
            GateOutcome::Proceed(p) => p,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let disclosure =
            GovernanceCore::agent_disclosure_for_state(session.lock_state().handoff.state())
                .map(|d| d.disclosure_header_value());
        let engine = session.engine();
        let pre_engine_state = engine.capture_engine_state().await;
        engine.set_outbound_disclosure_header(disclosure).await;
        let nav_res = engine.navigate(prepared.validated_url.as_str()).await;
        engine.set_outbound_disclosure_header(None).await;
        nav_res?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let loaded_document = engine.last_loaded_document().await;
        let current = engine.extract_semantic_graph().await;

        // Run document normalization outside both `read_core()` and `session.lock_state()`.
        let normalized_bundle = GovernanceCore::normalize_graph_for_ground(
            &*normalizer,
            &current_url,
            &current,
            loaded_document.as_ref(),
        );
        let stability_hash = current.stability_root_hash();

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let committed = {
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core_snapshot.commit_ground_navigation(
                &self.services,
                &prepared,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                stability_hash,
                loaded_document.as_ref(),
                pre_engine_state,
                normalized_bundle,
                actor,
                request.trust,
                correlation_id,
            )
        };
        let committed = match committed {
            GateOutcome::Proceed(c) => {
                self.bump_reconciliation_epoch();
                c
            }
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                evict_async_session_if_rights_blocked(&session, &error).await;
                if matches!(error, AgentError::RightsOptOutBlocked { .. }) {
                    self.bump_reconciliation_epoch();
                }
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let set_of_mark = if prepared.include_set_of_mark {
            Some(
                engine
                    .capture_set_of_mark_for_size(prepared.viewport_width, prepared.viewport_height)
                    .await,
            )
        } else {
            None
        };
        let compatibility_diagnostics = engine.diagnostics().await;

        let resp = GovernanceCore::finalize_ground(
            &self.services,
            target_tab,
            committed,
            set_of_mark,
            compatibility_diagnostics,
            actor,
            request.trust,
            correlation_id,
        );
        Ok((target_tab, resp))
    }
}
