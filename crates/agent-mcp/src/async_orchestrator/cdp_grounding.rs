use std::sync::Arc;

use browser_core::{ActorIdentity, LifecycleEvent, TabId};
use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::{GateOutcome, GovernanceCore};
use crate::protocol::{AgentError, CdpCommand, CdpResponse, GroundingRequest, GroundingResponse};

use super::{AsyncSharedStateOrchestrator, TabSessionState};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(super) async fn send_cdp_inner(
        &self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, CdpResponse), AgentError> {
        let session = self.resolve_session(command.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;

        let prepared = {
            let core = self.read_core();
            core.prepare_cdp(
                &self.services,
                target_tab,
                mode,
                true,
                &command,
                actor,
                correlation_id,
            )
        };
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

        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook_unlocked(
            true,
            LifecycleEvent::OnNavigate {
                tab_id: target_tab,
                url: prepared.validated_url.as_str().to_owned(),
                trust: command.trust,
            },
            target_tab,
            actor,
            command.trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(&session, trigger);
            }
            return Err(error);
        }

        let engine = session.engine();
        engine.navigate(prepared.validated_url.as_str()).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let current = engine.extract_semantic_graph().await;

        let can_emit = session.lock_state().handoff.can_emit_agent_updates();
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook_unlocked(
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id: target_tab,
                url: current_url.clone(),
                root_hash: current.merkle_root_hash(),
            },
            target_tab,
            actor,
            command.trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(&session, trigger);
            }
            return Err(error);
        }
        let stability_hash = current.stability_root_hash();

        let commit_res = {
            let core = self.read_core();
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core.commit_cdp_navigate(
                &self.services,
                &prepared,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                actor,
                command.trust,
                correlation_id,
            )
        };
        match commit_res {
            GateOutcome::Proceed(resp) => Ok((target_tab, resp)),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if matches!(error, AgentError::CircuitBreakerTripped) {
                    let _ = self.dispatch_hook_unlocked(
                        true,
                        LifecycleEvent::OnCircuitBreakerTrip {
                            tab_id: target_tab,
                            consecutive_repeats: self.services.config.circuit_breaker_max_repeats,
                            root_hash: stability_hash,
                        },
                        target_tab,
                        actor,
                        command.trust,
                        correlation_id,
                    );
                }
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                Err(error)
            }
        }
    }

    pub(super) async fn ground_inner(
        &self,
        request: GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, GroundingResponse), AgentError> {
        let session = self.resolve_session(request.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;

        let (prepared, normalizer) = {
            let core = self.read_core();
            let prepared = core.prepare_ground(
                &self.services,
                target_tab,
                mode,
                true,
                &request,
                actor,
                correlation_id,
            );
            (prepared, Arc::clone(&core.normalizer))
        };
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

        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook_unlocked(
            true,
            LifecycleEvent::OnNavigate {
                tab_id: target_tab,
                url: prepared.validated_url.as_str().to_owned(),
                trust: request.trust,
            },
            target_tab,
            actor,
            request.trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(&session, trigger);
            }
            return Err(error);
        }

        let engine = session.engine();
        engine.navigate(prepared.validated_url.as_str()).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let current = engine.extract_semantic_graph().await;

        // Run document normalization outside both `read_core()` and `session.lock_state()`.
        let normalized_bundle =
            GovernanceCore::normalize_graph_for_ground(&*normalizer, &current_url, &current);

        let can_emit = session.lock_state().handoff.can_emit_agent_updates();
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook_unlocked(
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id: target_tab,
                url: current_url.clone(),
                root_hash: current.merkle_root_hash(),
            },
            target_tab,
            actor,
            request.trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(&session, trigger);
            }
            return Err(error);
        }
        let stability_hash = current.stability_root_hash();

        let committed = {
            let core = self.read_core();
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core.commit_ground_navigation(
                &self.services,
                &prepared,
                target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                normalized_bundle,
                actor,
                request.trust,
                correlation_id,
            )
        };
        let committed = match committed {
            GateOutcome::Proceed(c) => c,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if matches!(error, AgentError::CircuitBreakerTripped) {
                    let _ = self.dispatch_hook_unlocked(
                        true,
                        LifecycleEvent::OnCircuitBreakerTrip {
                            tab_id: target_tab,
                            consecutive_repeats: self.services.config.circuit_breaker_max_repeats,
                            root_hash: stability_hash,
                        },
                        target_tab,
                        actor,
                        request.trust,
                        correlation_id,
                    );
                }
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        };

        let set_of_mark = if request.include_set_of_mark {
            Some(engine.capture_set_of_mark().await)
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
