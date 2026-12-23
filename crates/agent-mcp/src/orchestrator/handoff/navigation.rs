#[cfg(doc)]
use browser_core::NavigationPolicy;
use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, TabId, TrustLevel,
};
use web_engine::{EngineError, PreparedDocument, PureRustWebEngine, WebEngineBackend};

use crate::governance_core::{audit_outcome_for_error, extract_origin};
use crate::protocol::AgentError;

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    fn record_human_navigation_outcome(
        &self,
        tab_id: Option<TabId>,
        url: &str,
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
            Some(url),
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
    /// (or during human intervention).
    ///
    /// Enforces [`NavigationPolicy`] (scheme/SSRF protection), but is never blocked by automated
    /// crawler (`robots.txt`) or Text and Data Mining (`tdmrep.json`, `noai`) opt-outs.
    pub fn navigate_human(
        &mut self,
        url: &str,
        tab_id: Option<TabId>,
    ) -> Result<String, AgentError> {
        let target_tab = match self.resolve_tab_id(tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("human navigation to {url} failed tab resolution");
                self.record_human_navigation_outcome(tab_id, url, summary, Some(&err));
                return Err(err);
            }
        };
        let validated = match self.core.validate_navigation_url(url) {
            Ok(v) => v,
            Err(err) => {
                let summary = format!("human navigation blocked for {url}");
                self.record_human_navigation_outcome(Some(target_tab), url, summary, Some(&err));
                return Err(err);
            }
        };
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .core
            .evaluate_rights_for_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self.engine.navigate(validated.as_str()) {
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
        let current_url = self.engine.current_url().to_owned();
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let tab = self
            .tabs
            .get_mut(&target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
        let _ = tab
            .gov
            .commit_navigation(current_url.clone(), new_origin, current, None);
        let summary = format!("human navigated to {current_url}");
        self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
        Ok(current_url)
    }

    /// Records a failed interactive human navigation (for example, an off-thread background fetch
    /// error) in both the human Action Log and [`AuditEventKind::Navigation`] compliance log.
    pub fn record_human_navigation_failure(
        &mut self,
        tab_id: Option<TabId>,
        requested_url: &str,
        engine_err: &EngineError,
    ) {
        let resolved_tab = self.resolve_tab_id(tab_id).ok().or(tab_id);
        let agent_err = AgentError::Engine(engine_err.clone());
        let summary = format!("human navigation error for {requested_url}");
        self.record_human_navigation_outcome(
            resolved_tab,
            requested_url,
            summary,
            Some(&agent_err),
        );
    }
}

impl SharedStateOrchestrator<PureRustWebEngine> {
    /// Commits a pre-fetched [`PreparedDocument`] on behalf of an interactive human operator in
    /// [`ControlMode::HumanGui`], updating per-tab governance snapshots, human Action Log entries,
    /// and [`AuditEventKind::Navigation`] compliance records on both success and failure.
    pub fn commit_human_fetched_page(
        &mut self,
        tab_id: Option<TabId>,
        requested_url: &str,
        prepared: PreparedDocument,
    ) -> Result<String, AgentError> {
        let target_tab = match self.resolve_tab_id(tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("human navigation to {requested_url} failed tab resolution");
                self.record_human_navigation_outcome(tab_id, requested_url, summary, Some(&err));
                return Err(err);
            }
        };
        let validated = match self.core.validate_navigation_url(requested_url) {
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
        // Interactive human browsing in ControlMode::HumanGui is never blocked by crawler/TDM opt-outs.
        let _ = self
            .core
            .evaluate_rights_for_url(validated.as_str(), ControlMode::HumanGui, None);
        if let Err(err) = self
            .engine
            .commit_prepared_document(validated.as_str(), prepared)
        {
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
        let current_url = {
            let engine_url = self.engine.current_url();
            if engine_url.is_empty() {
                validated.as_str().to_owned()
            } else {
                engine_url.to_owned()
            }
        };
        let new_origin = extract_origin(&current_url);
        let current = self.engine.extract_semantic_graph();
        let tab = self
            .tabs
            .get_mut(&target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
        let _ = tab
            .gov
            .commit_navigation(current_url.clone(), new_origin, current, None);
        let summary = format!("human navigated to {current_url}");
        self.record_human_navigation_outcome(Some(target_tab), &current_url, summary, None);
        Ok(current_url)
    }
}
