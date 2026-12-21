use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffResolution, TabId, TrustLevel,
};
#[cfg(doc)]
use browser_core::{HandoffState, NavigationPolicy};
use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::{audit_outcome_for_error, extract_origin};
use crate::handoff_gate::BoxFuture;
use crate::protocol::AgentError;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Navigates interactively on behalf of a human operator in [`ControlMode::HumanGui`]
    /// (or during human intervention), holding zero locks across `.await`.
    ///
    /// Enforces [`NavigationPolicy`] (scheme/SSRF protection), but is never blocked by automated
    /// crawler (`robots.txt`) or Text and Data Mining (`tdmrep.json`, `noai`) opt-outs.
    pub fn navigate_human(
        &self,
        url: &str,
        tab_id: Option<TabId>,
    ) -> BoxFuture<'_, Result<String, AgentError>> {
        let url = url.to_owned();
        Box::pin(async move {
            let session = match self.resolve_session(tab_id) {
                Ok(session) => session,
                Err(err) => {
                    let summary = format!("human navigation to {url} failed tab resolution");
                    self.services.record_browser_action(
                        "human",
                        &ActorIdentity::Human,
                        ControlMode::HumanGui,
                        TrustLevel::UserDirect,
                        tab_id,
                        "navigate_human",
                        Some(&url),
                        summary.clone(),
                        None,
                        Some(&err),
                    );
                    self.services.record_audit(
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                        None,
                        tab_id,
                        AuditEventKind::Navigation,
                        audit_outcome_for_error(&err),
                        summary,
                    );
                    return Err(err);
                }
            };
            let target_tab = session.tab_id;
            let validated = match self.read_core().validate_navigation_url(&url) {
                Ok(v) => v,
                Err(err) => {
                    let summary = format!("human navigation blocked for {url}");
                    self.services.record_browser_action(
                        "human",
                        &ActorIdentity::Human,
                        ControlMode::HumanGui,
                        TrustLevel::UserDirect,
                        Some(target_tab),
                        "navigate_human",
                        Some(&url),
                        summary.clone(),
                        None,
                        Some(&err),
                    );
                    self.services.record_audit(
                        ActorIdentity::Human,
                        TrustLevel::UserDirect,
                        None,
                        Some(target_tab),
                        AuditEventKind::Navigation,
                        audit_outcome_for_error(&err),
                        summary,
                    );
                    return Err(err);
                }
            };
            // Interactive human browsing in ControlMode::HumanGui is never blocked by
            // crawler/TDM opt-outs.
            let _ = self.read_core().evaluate_rights_for_url(
                validated.as_str(),
                ControlMode::HumanGui,
                None,
            );
            let engine = session.engine();
            if let Err(err) = engine.navigate(validated.as_str()).await {
                let agent_err = AgentError::Engine(err);
                let summary = format!("human navigation error for {}", validated.as_str());
                self.services.record_browser_action(
                    "human",
                    &ActorIdentity::Human,
                    ControlMode::HumanGui,
                    TrustLevel::UserDirect,
                    Some(target_tab),
                    "navigate_human",
                    Some(validated.as_str()),
                    summary.clone(),
                    None,
                    Some(&agent_err),
                );
                self.services.record_audit(
                    ActorIdentity::Human,
                    TrustLevel::UserDirect,
                    None,
                    Some(target_tab),
                    AuditEventKind::Navigation,
                    audit_outcome_for_error(&agent_err),
                    summary,
                );
                return Err(agent_err);
            }
            let current_url = engine
                .current_url()
                .await
                .unwrap_or_else(|| validated.as_str().to_owned());
            let new_origin = extract_origin(&current_url);
            let current = engine.extract_semantic_graph().await;
            {
                let mut state = session.lock_state();
                let _ = state
                    .gov
                    .commit_navigation(current_url.clone(), new_origin, current, None);
            }
            let summary = format!("human navigated to {current_url}");
            self.services.record_browser_action(
                "human",
                &ActorIdentity::Human,
                ControlMode::HumanGui,
                TrustLevel::UserDirect,
                Some(target_tab),
                "navigate_human",
                Some(&current_url),
                summary.clone(),
                None,
                None,
            );
            self.services.record_audit(
                ActorIdentity::Human,
                TrustLevel::UserDirect,
                None,
                Some(target_tab),
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                summary,
            );
            Ok(current_url)
        })
    }

    /// Transitions the active [`ControlMode`] for `tab_id` and synchronizes MCP resource
    /// subscription pause flags on that tab.
    ///
    /// If `tab_id` is currently in [`HandoffState::WaitingForHuman`], the waiting state and
    /// pending elicitation are preserved so an active HITL gate cannot be bypassed without
    /// calling [`Self::resume_from_human`] or [`Self::resolve_handoff`].
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id`
    /// is not registered.
    pub fn switch_control_mode(
        &self,
        tab_id: TabId,
        target: ControlMode,
    ) -> Result<(), AgentError> {
        let session = self.tab_session(tab_id)?;
        let mut state = session.lock_state();
        if state.handoff.switch_mode(target).is_ok() {
            state.pending_elicitation = None;
        }
        let paused = !state.handoff.can_emit_agent_updates();
        for sub in &mut state.subscriptions {
            sub.paused_for_human = paused;
        }
        Ok(())
    }

    /// Resumes agent execution on `tab_id` after human intervention with
    /// [`HandoffResolution::Approved`], resets that tab's circuit breaker, unpauses hooks when
    /// no tab remains waiting, unpauses eligible subscriptions, and records an
    /// [`AuditEventKind::HandoffResolved`] audit entry.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`browser_core::CoreError::TabNotFound`] if `tab_id`
    ///   is not registered.
    /// - Returns [`AgentError::Core`] with [`browser_core::CoreError::InvalidTransition`] if
    ///   `tab_id` is not currently in [`HandoffState::WaitingForHuman`].
    pub fn resume_from_human(
        &self,
        tab_id: TabId,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        self.resolve_handoff(tab_id, HandoffResolution::Approved, override_mode)
    }
}
