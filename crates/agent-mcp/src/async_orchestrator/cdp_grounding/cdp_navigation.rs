use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, StoragePartitionId, TabId};
use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::{
    GateOutcome, GovernanceCore, evict_async_session_if_rights_blocked, extract_origin,
};
use crate::protocol::{AgentError, CdpResponse};

use super::super::{AsyncSharedStateOrchestrator, AsyncTabSession, TabSessionState};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(super) async fn execute_async_cdp_create_target(
        &self,
        command_id: u64,
        target_url: &str,
        mode: browser_core::ControlMode,
        actor: &ActorIdentity,
        trust: browser_core::TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, CdpResponse), AgentError> {
        let next_id = {
            let reg = self.read_registry();
            TabId(
                reg.tabs
                    .keys()
                    .map(|t| t.0)
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1),
            )
        };
        self.register_tab(
            next_id,
            StoragePartitionId(format!("cdp:tab-{}", next_id.0)),
        )?;
        let url_str = target_url.to_owned();
        if let Ok(new_session) = self.tab_session(next_id) {
            if url_str != "about:blank" {
                let disclosure = GovernanceCore::agent_disclosure_for_state(
                    new_session.lock_state().handoff.state(),
                )
                .map(|d| d.disclosure_header_value());
                let engine = new_session.engine();
                engine.set_outbound_disclosure_header(disclosure).await;
                let nav_res = engine.navigate(&url_str).await;
                engine.set_outbound_disclosure_header(None).await;
                nav_res?;
                let loaded_url = engine
                    .current_url()
                    .await
                    .unwrap_or_else(|| url_str.clone());
                let loaded_document = engine.last_loaded_document().await;
                let core_snapshot = self.read_core().snapshot_for_sans_io();
                if let Err(err) = core_snapshot.enforce_page_rights_after_navigation(
                    &self.services,
                    next_id,
                    mode,
                    &url_str,
                    &loaded_url,
                    loaded_document.as_ref(),
                    actor,
                    trust,
                    correlation_id,
                ) {
                    evict_async_session_if_rights_blocked(&new_session, &err).await;
                    self.bump_reconciliation_epoch();
                    return Err(err);
                }
                let graph = engine.extract_semantic_graph().await;
                let origin = extract_origin(&loaded_url);
                let mut st = new_session.lock_state();
                let _ = st.gov.commit_navigation(loaded_url, origin, graph, None);
                drop(st);
                self.bump_reconciliation_epoch();
            } else {
                new_session.lock_state().gov.last_url = Some("about:blank".to_owned());
                self.bump_reconciliation_epoch();
            }
        }
        self.services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(next_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("cdp Target.createTarget tab {} -> {url_str}", next_id.0),
        );
        self.services.notify_subscription_waiters();
        Ok((
            next_id,
            GovernanceCore::format_cdp_target_created(command_id, next_id),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn execute_async_cdp_navigation(
        &self,
        session: &AsyncTabSession<F::Engine>,
        command_id: u64,
        method_label: &str,
        target_url: &str,
        mode: browser_core::ControlMode,
        actor: &ActorIdentity,
        trust: browser_core::TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, CdpResponse), AgentError> {
        let target_tab = session.tab_id;
        let disclosure =
            GovernanceCore::agent_disclosure_for_state(session.lock_state().handoff.state())
                .map(|d| d.disclosure_header_value());
        let engine = session.engine();
        let pre_engine_state = engine.capture_engine_state().await;
        engine.set_outbound_disclosure_header(disclosure).await;
        let nav_res = engine.navigate(target_url).await;
        engine.set_outbound_disclosure_header(None).await;
        nav_res?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| target_url.to_owned());
        let loaded_document = engine.last_loaded_document().await;
        let current = engine.extract_semantic_graph().await;
        let stability_hash = current.stability_root_hash();

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        if let Err(err) = core_snapshot.enforce_page_rights_after_navigation(
            &self.services,
            target_tab,
            mode,
            target_url,
            &current_url,
            loaded_document.as_ref(),
            actor,
            trust,
            correlation_id,
        ) {
            evict_async_session_if_rights_blocked(session, &err).await;
            self.bump_reconciliation_epoch();
            return Err(err);
        }
        let commit_res = {
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core_snapshot.commit_cdp_navigation(
                &self.services,
                command_id,
                method_label,
                target_url,
                mode,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                stability_hash,
                pre_engine_state,
                actor,
                trust,
                correlation_id,
            )
        };
        match commit_res {
            GateOutcome::Proceed((resp, sub_event)) => {
                self.bump_reconciliation_epoch();
                if let Some(event) = sub_event {
                    self.services.enqueue_subscription_event(event);
                }
                Ok((target_tab, resp))
            }
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(session, trigger);
                }
                Err(error)
            }
        }
    }
}
