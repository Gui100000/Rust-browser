#[cfg(doc)]
use browser_core::RightsPolicyEvaluator;
use browser_core::{
    ActorIdentity, AgentDisclosure, AntiLoopCircuitBreaker, ByokProviderRef, CircuitBreakerStatus,
    ControlMode, HandoffState, LlmProviderId, RightsDecision, RightsMetadata, TabId, TrustLevel,
};
use web_engine::{AsyncWebEngineBackend, CompatibilityDiagnostic, WebEngineFactory};

use crate::governance_core::{GateOutcome, GovernanceCore};
use crate::handoff_gate::BoxFuture;
use crate::protocol::AgentError;

use super::super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Returns the explicit [`AgentDisclosure`] metadata for the active tab (if any), returning
    /// `None` when the active tab is in [`ControlMode::HumanGui`] or paused in
    /// [`HandoffState::WaitingForHuman`].
    #[must_use]
    pub fn active_agent_disclosure(&self) -> Option<AgentDisclosure> {
        let state = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).cloned())
                .map_or(
                    HandoffState::Active {
                        mode: self.initial_mode,
                    },
                    |session| session.handoff_state(),
                )
        };
        GovernanceCore::agent_disclosure_for_state(state)
    }

    /// Returns structured web platform compatibility diagnostics reported by the active tab's
    /// engine, or an empty vector if no tab is registered.
    pub fn diagnostics(&self) -> BoxFuture<'_, Vec<CompatibilityDiagnostic>> {
        let engine = {
            let reg = self.read_registry();
            reg.active_tab_id
                .and_then(|id| reg.tabs.get(&id).map(|s| s.engine()))
        };
        Box::pin(async move {
            match engine {
                Some(engine) => engine.diagnostics().await,
                None => Vec::new(),
            }
        })
    }

    /// Evaluates the configured [`RightsPolicyEvaluator`] for `url` and optional page-level
    /// [`RightsMetadata`] under the active tab's [`ControlMode`] (falling back to
    /// `initial_mode` if no tabs are registered).
    ///
    /// Interactive [`ControlMode::HumanGui`] is never blocked by crawler or TDM opt-outs.
    #[must_use]
    pub fn evaluate_rights_for_url(
        &self,
        url: &str,
        page_metadata: Option<&RightsMetadata>,
    ) -> RightsDecision {
        let mode = self.active_control_mode();
        self.read_core()
            .evaluate_rights_for_url(url, mode, page_metadata)
    }

    /// Evaluates BYOK vault access for `provider` under `trust` and `actor` without exposing
    /// raw secret bytes, recording an immutable compliance audit entry.
    ///
    /// # Errors
    /// - Returns [`AgentError::TaintDenied`] if the taint firewall denies credential access.
    /// - Returns [`AgentError::HumanApprovalRequired`] if human approval is required (and
    ///   triggers handoff on the active tab when one is registered).
    /// - Returns [`AgentError::Protocol`] or [`AgentError::Core`] if the provider is not
    ///   configured or fails validation.
    pub fn evaluate_vault_access(
        &self,
        trust: TrustLevel,
        provider: &LlmProviderId,
        actor: ActorIdentity,
    ) -> Result<ByokProviderRef, AgentError> {
        let active_session = {
            let reg = self.read_registry();
            reg.active_tab_id.and_then(|id| reg.tabs.get(&id).cloned())
        };
        let active_tab = active_session
            .as_ref()
            .map_or(TabId(0), |session| session.tab_id());
        let outcome = self.read_core().evaluate_vault_access(
            &self.services,
            active_tab,
            trust,
            provider,
            &actor,
        );
        match outcome {
            GateOutcome::Proceed(provider_ref) => Ok(provider_ref),
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let (Some(session), Some(trigger)) = (active_session.as_ref(), trigger_handoff) {
                    self.apply_handoff_trigger(session, trigger);
                }
                Err(error)
            }
        }
    }

    /// Returns a read-only anti-loop [`CircuitBreakerStatus`] snapshot for `tab_id` (or the
    /// currently active tab when `tab_id` is `None`), or `None` if the tab is not registered.
    #[must_use]
    pub fn circuit_breaker_status(&self, tab_id: Option<TabId>) -> Option<CircuitBreakerStatus> {
        let session = {
            let reg = self.read_registry();
            let target_id = tab_id.or(reg.active_tab_id)?;
            reg.tabs.get(&target_id).cloned()?
        };
        if session.lock_state().gov.circuit_breaker.is_tripped() {
            Some(CircuitBreakerStatus::Tripped {
                consecutive_no_op_actions: self.services.config.circuit_breaker_max_repeats,
            })
        } else {
            Some(CircuitBreakerStatus::Closed {
                consecutive_no_op_actions: 0,
            })
        }
    }

    pub(in crate::async_orchestrator) fn active_control_mode(&self) -> ControlMode {
        let reg = self.read_registry();
        reg.active_tab_id
            .and_then(|id| reg.tabs.get(&id).cloned())
            .map_or(self.initial_mode, |session| match session.handoff_state() {
                HandoffState::Active { mode } => mode,
                HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
            })
    }
}
