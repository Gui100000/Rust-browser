use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, HandoffResolution, TabId, TrustLevel,
};
#[cfg(doc)]
use browser_core::{CoreError, HandoffState, NavigationPolicy};
use web_engine::{
    AsyncPureRustWebEngine, AsyncWebEngineBackend, EngineError, PreparedDocument, WebEngineBackend,
    WebEngineFactory,
};

use crate::governance_core::{audit_outcome_for_error, extract_origin};
use crate::handoff_gate::BoxFuture;
use crate::protocol::AgentError;

use super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    fn record_human_navigation_outcome(
        &self,
        tab_id: Option<TabId>,
        target: &str,
        summary: String,
        error: Option<&AgentError>,
    ) {
        self.services.record_browser_action(
            "human",
            &ActorIdentity::Human,
            ControlMode::HumanGui,
            TrustLevel::UserDirect,
            tab_id,
            "navigate_human",
            Some(target),
            summary.clone(),
            None,
            error,
        );
        let outcome = error.map_or(AuditOutcome::Allowed, audit_outcome_for_error);
        self.services.record_audit(
            ActorIdentity::Human,
            TrustLevel::UserDirect,
            None,
            tab_id,
            AuditEventKind::Navigation,
            outcome,
            summary,
        );
    }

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
                    self.record_human_navigation_outcome(tab_id, &url, summary, Some(&err));
                    return Err(err);
                }
            };
            let target_tab = session.tab_id;
            let validated = match self.read_core().validate_navigation_url(&url) {
                Ok(v) => v,
                Err(err) => {
                    let summary = format!("human navigation blocked for {url}");
                    self.record_human_navigation_outcome(
                        Some(target_tab),
                        &url,
                        summary,
                        Some(&err),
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
                self.record_human_navigation_outcome(
                    Some(target_tab),
                    validated.as_str(),
                    summary,
                    Some(&agent_err),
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
            self.bump_reconciliation_epoch();
            let summary = format!("human navigated to {current_url}");
            self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
            Ok(current_url)
        })
    }

    /// Records a failed interactive human navigation (for example, an off-thread background fetch
    /// error) in both the human Action Log and [`AuditEventKind::Navigation`] compliance log.
    pub fn record_human_navigation_failure(
        &self,
        tab_id: Option<TabId>,
        requested_url: &str,
        engine_err: &EngineError,
    ) {
        let resolved_tab = self
            .resolve_session(tab_id)
            .ok()
            .map(|session| session.tab_id)
            .or(tab_id);
        let agent_err = AgentError::Engine(engine_err.clone());
        let summary = format!("human navigation error for {requested_url}");
        self.record_human_navigation_outcome(
            resolved_tab,
            requested_url,
            summary,
            Some(&agent_err),
        );
    }

    /// Transitions the active [`ControlMode`] for `tab_id` and synchronizes MCP resource
    /// subscription pause flags on that tab.
    ///
    /// If `tab_id` is currently in [`HandoffState::WaitingForHuman`], the waiting state and
    /// pending elicitation are preserved so an active HITL gate cannot be bypassed without
    /// calling [`Self::resume_from_human`] or [`Self::resolve_handoff`].
    ///
    /// # Errors
    /// Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id`
    /// is not registered.
    pub fn switch_control_mode(
        &self,
        tab_id: TabId,
        target: ControlMode,
    ) -> Result<(), AgentError> {
        let session = self.tab_session(tab_id)?;
        let mut state = session.lock_state();
        let switched = state.handoff.switch_mode(target).is_ok();
        if switched {
            state.pending_elicitation = None;
        }
        let paused = !state.handoff.can_emit_agent_updates();
        for sub in &mut state.subscriptions {
            sub.paused_for_human = paused;
        }
        drop(state);
        if switched {
            self.bump_reconciliation_epoch();
        }
        Ok(())
    }

    /// Resumes agent execution on `tab_id` after human intervention with
    /// [`HandoffResolution::Approved`], resets that tab's circuit breaker, unpauses hooks when
    /// no tab remains waiting, unpauses eligible subscriptions, and records an
    /// [`AuditEventKind::HandoffResolved`] audit entry.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id`
    ///   is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::InvalidTransition`] if
    ///   `tab_id` is not currently in [`HandoffState::WaitingForHuman`].
    pub fn resume_from_human(
        &self,
        tab_id: TabId,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        self.resolve_handoff(tab_id, HandoffResolution::Approved, override_mode)
    }
}

impl<F> AsyncSharedStateOrchestrator<F>
where
    F: WebEngineFactory<Engine = AsyncPureRustWebEngine>,
{
    /// Commits a pre-fetched [`PreparedDocument`] on behalf of an interactive human operator in
    /// [`ControlMode::HumanGui`], updating per-tab governance snapshots, human Action Log entries,
    /// and [`AuditEventKind::Navigation`] compliance records on both success and failure.
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` (or the active
    ///   tab when `tab_id` is `None`) is not registered.
    /// - Returns [`AgentError::NavigationBlocked`] if `requested_url` fails [`NavigationPolicy`]
    ///   validation.
    /// - Returns [`AgentError::Engine`] if committing `prepared` into the tab's engine fails.
    pub fn commit_human_fetched_page(
        &self,
        tab_id: Option<TabId>,
        requested_url: &str,
        prepared: PreparedDocument,
    ) -> Result<String, AgentError> {
        let session = match self.resolve_session(tab_id) {
            Ok(session) => session,
            Err(err) => {
                let summary = format!("human navigation to {requested_url} failed tab resolution");
                self.record_human_navigation_outcome(tab_id, requested_url, summary, Some(&err));
                return Err(err);
            }
        };
        let target_tab = session.tab_id;
        let validated = match self.read_core().validate_navigation_url(requested_url) {
            Ok(v) => v,
            Err(err) => {
                let summary = format!("human navigation blocked for {requested_url}");
                self.record_human_navigation_outcome(
                    Some(target_tab),
                    requested_url,
                    summary,
                    Some(&err),
                );
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM
        // opt-outs.
        let _ = self.read_core().evaluate_rights_for_url(
            validated.as_str(),
            ControlMode::HumanGui,
            None,
        );
        let engine = session.engine();
        let (current_url, current) = match engine.with_inner(|inner| {
            inner.commit_prepared_document(validated.as_str(), prepared)?;
            let engine_url = inner.current_url();
            let current_url = if engine_url.is_empty() {
                validated.as_str().to_owned()
            } else {
                engine_url.to_owned()
            };
            let current = inner.extract_semantic_graph();
            Ok::<_, EngineError>((current_url, current))
        }) {
            Ok(committed) => committed,
            Err(err) => {
                let agent_err = AgentError::Engine(err);
                let summary = format!("human navigation error for {}", validated.as_str());
                self.record_human_navigation_outcome(
                    Some(target_tab),
                    validated.as_str(),
                    summary,
                    Some(&agent_err),
                );
                return Err(agent_err);
            }
        };
        let new_origin = extract_origin(&current_url);
        {
            let mut state = session.lock_state();
            let _ = state
                .gov
                .commit_navigation(current_url.clone(), new_origin, current, None);
        }
        self.bump_reconciliation_epoch();
        let summary = format!("human navigated to {current_url}");
        self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
        Ok(current_url)
    }
}
