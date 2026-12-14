use browser_core::{
    ActionSensitivity, AntiLoopCircuitBreaker, CircuitBreakerStatus, ControlMode, CoreError,
    DefaultTaintFirewall, HandoffController, HandoffReason, MerkleCircuitBreaker, NavigationPolicy,
    TabId, TaintDecision, TaintFirewall, TrustLevel, ValidatedUrl,
};
use serde_json::json;
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::protocol::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, GroundingEndpoint, GroundingRequest,
    GroundingResponse, McpElicitationRequest, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolResponse,
};

/// Maximum number of concurrent active MCP resource subscriptions per orchestrator.
pub const MAX_SUBSCRIPTIONS: usize = 64;

/// Maximum byte length allowed for an MCP resource URI.
pub const MAX_RESOURCE_URI_LEN: usize = 256;

const ALLOWED_RESOURCE_SCHEME: &str = "browser://";

fn validate_resource_uri(resource_uri: &str) -> Result<(), AgentError> {
    if resource_uri.is_empty() {
        return Err(AgentError::Protocol(
            "resource URI must not be empty".to_owned(),
        ));
    }
    if resource_uri.len() > MAX_RESOURCE_URI_LEN {
        return Err(AgentError::Protocol(format!(
            "resource URI exceeds maximum length of {MAX_RESOURCE_URI_LEN} bytes"
        )));
    }
    if resource_uri
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(AgentError::Protocol(
            "resource URI must not contain whitespace or control characters".to_owned(),
        ));
    }
    let Some(path) = resource_uri.strip_prefix(ALLOWED_RESOURCE_SCHEME) else {
        return Err(AgentError::Protocol(format!(
            "resource URI must use the `{ALLOWED_RESOURCE_SCHEME}` scheme"
        )));
    };
    if path.is_empty() || path.trim_matches('/').is_empty() {
        return Err(AgentError::Protocol(format!(
            "resource URI must include a non-empty path after `{ALLOWED_RESOURCE_SCHEME}`"
        )));
    }
    Ok(())
}

/// Classifies an MCP tool name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized tools.
fn classify_mcp_tool(tool_name: &str) -> ActionSensitivity {
    match tool_name {
        "noop_probe" | "read_dom" | "extract_semantic_graph" | "get_url" | "screenshot" => {
            ActionSensitivity::ReadOnly
        }
        "navigate" | "go_back" | "go_forward" | "reload" => ActionSensitivity::Navigation,
        "submit_form" | "click_submit" | "fill_form" | "type_text" => {
            ActionSensitivity::FormSubmission
        }
        "upload_file" | "attach_file" | "select_file" => ActionSensitivity::LocalFileUpload,
        "read_cookies" | "get_credentials" | "autofill_password" | "read_vault"
        | "access_credentials" => ActionSensitivity::CredentialAccess,
        "submit_payment" | "checkout" | "purchase" | "delete_account" | "execute_payment" => {
            ActionSensitivity::PaymentOrDestructive
        }
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a CDP method name into its [`ActionSensitivity`] tier, failing closed to
/// [`ActionSensitivity::PaymentOrDestructive`] for unrecognized methods.
fn classify_cdp_method(method: &str) -> ActionSensitivity {
    match method {
        "DOM.getDocument"
        | "DOM.querySelector"
        | "Page.captureScreenshot"
        | "Runtime.getProperties" => ActionSensitivity::ReadOnly,
        "Page.navigate" | "Page.reload" | "Page.navigateToHistoryEntry" => {
            ActionSensitivity::Navigation
        }
        "Input.dispatchMouseEvent" | "Input.dispatchKeyEvent" | "Input.insertText" => {
            ActionSensitivity::FormSubmission
        }
        "DOM.setFileInputFiles" => ActionSensitivity::LocalFileUpload,
        "Network.getCookies"
        | "Network.getAllCookies"
        | "Storage.getCookies"
        | "Browser.getWindowForTarget" => ActionSensitivity::CredentialAccess,
        "Runtime.evaluate"
        | "Runtime.callFunctionOn"
        | "Page.addScriptToEvaluateOnNewDocument"
        | "Network.setCookie"
        | "Network.deleteCookies" => ActionSensitivity::PaymentOrDestructive,
        _ => ActionSensitivity::PaymentOrDestructive,
    }
}

/// Classifies a [`GroundingRequest`] into its [`ActionSensitivity`] tier.
const fn classify_grounding_request(_request: &GroundingRequest) -> ActionSensitivity {
    ActionSensitivity::Navigation
}

/// Coordinates shared browser state across MCP, CDP, and headless grounding while enforcing
/// navigation policy, taint firewall boundaries, Zero-Token Sleep, and the 3-action anti-loop circuit breaker.
pub struct SharedStateOrchestrator<E: WebEngineBackend> {
    engine: E,
    handoff: HandoffController,
    taint_firewall: Box<dyn TaintFirewall>,
    navigation_policy: NavigationPolicy,
    circuit_breaker: MerkleCircuitBreaker,
    last_graph: SemanticGraph,
    subscriptions: Vec<McpResourceSubscription>,
    next_subscription_id: u64,
    pending_elicitation: Option<McpElicitationRequest>,
}

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Creates a new shared-state orchestrator wrapping a [`WebEngineBackend`] with a strict
    /// [`DefaultTaintFirewall`] and default [`NavigationPolicy`].
    #[must_use]
    pub fn new(engine: E, initial_mode: ControlMode) -> Self {
        Self::with_policies(
            engine,
            initial_mode,
            DefaultTaintFirewall::new(true),
            NavigationPolicy::default(),
        )
    }

    /// Creates a new shared-state orchestrator with an explicitly injected [`TaintFirewall`]
    /// and default [`NavigationPolicy`].
    #[must_use]
    pub fn with_taint_firewall<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
    ) -> Self {
        Self::with_policies(
            engine,
            initial_mode,
            taint_firewall,
            NavigationPolicy::default(),
        )
    }

    /// Creates a new shared-state orchestrator with explicit [`TaintFirewall`] and [`NavigationPolicy`].
    #[must_use]
    pub fn with_policies<F: TaintFirewall + 'static>(
        engine: E,
        initial_mode: ControlMode,
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
    ) -> Self {
        let initial_graph = engine.extract_semantic_graph();
        Self {
            engine,
            handoff: HandoffController::new(initial_mode, true),
            taint_firewall: Box::new(taint_firewall),
            navigation_policy,
            circuit_breaker: MerkleCircuitBreaker::default(),
            last_graph: initial_graph,
            subscriptions: Vec::new(),
            next_subscription_id: 1,
            pending_elicitation: None,
        }
    }

    /// Overrides the configured [`NavigationPolicy`].
    #[must_use]
    pub fn with_navigation_policy(mut self, policy: NavigationPolicy) -> Self {
        self.navigation_policy = policy;
        self
    }

    /// Returns a shared reference to the [`HandoffController`].
    #[must_use]
    pub const fn handoff(&self) -> &HandoffController {
        &self.handoff
    }

    /// Returns a shared reference to the configured [`TaintFirewall`].
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.taint_firewall.as_ref()
    }

    /// Returns a shared reference to the configured [`NavigationPolicy`].
    #[must_use]
    pub const fn navigation_policy(&self) -> &NavigationPolicy {
        &self.navigation_policy
    }

    fn validate_navigation_url(&self, raw: &str) -> Result<ValidatedUrl, AgentError> {
        self.navigation_policy
            .validate_url(raw)
            .map_err(|err| match err {
                CoreError::NavigationBlocked(reason) => AgentError::NavigationBlocked(reason),
                other => AgentError::Core(other),
            })
    }

    /// Transitions the active [`ControlMode`] and synchronizes MCP resource subscription pause flags.
    ///
    /// If the orchestrator is currently in `HandoffState::WaitingForHuman`, the waiting state and
    /// pending elicitation are preserved so an active HITL gate cannot be bypassed without calling
    /// [`Self::resume_from_human`].
    pub fn switch_control_mode(&mut self, target: ControlMode) {
        if self.handoff.switch_mode(target).is_ok() {
            self.pending_elicitation = None;
        }
        let paused = !self.handoff.can_emit_agent_updates();
        for sub in &mut self.subscriptions {
            sub.paused_for_human = paused;
        }
    }

    /// Evaluates the taint firewall for `(trust, sensitivity)` and enforces deny or HITL handoff.
    fn enforce_taint_policy(
        &mut self,
        trust: TrustLevel,
        sensitivity: ActionSensitivity,
        tab_id: TabId,
    ) -> Result<(), AgentError> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => Ok(()),
            TaintDecision::Deny { reason } => Err(AgentError::TaintDenied(reason)),
            TaintDecision::RequireHumanApproval { reason } => {
                let handoff_reason = match sensitivity {
                    ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
                    ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
                    ActionSensitivity::ReadOnly
                    | ActionSensitivity::Navigation
                    | ActionSensitivity::FormSubmission
                    | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
                };
                self.trigger_human_handoff(tab_id, handoff_reason, &reason);
                Err(AgentError::HumanApprovalRequired(reason))
            }
        }
    }

    /// Triggers human intervention (Zero-Token Sleep) and records an MCP elicitation request.
    pub fn trigger_human_handoff(&mut self, tab_id: TabId, reason: HandoffReason, prompt: &str) {
        self.handoff.request_human_intervention(reason);
        for sub in &mut self.subscriptions {
            sub.paused_for_human = true;
        }
        self.pending_elicitation = Some(McpElicitationRequest {
            tab_id,
            reason,
            prompt: prompt.to_owned(),
        });
    }

    /// Resumes agent execution after human intervention and resets the circuit breaker.
    pub fn resume_from_human(
        &mut self,
        override_mode: Option<ControlMode>,
    ) -> Result<ControlMode, AgentError> {
        let mode = self.handoff.resume_from_human(override_mode)?;
        self.circuit_breaker.reset();
        self.pending_elicitation = None;
        for sub in &mut self.subscriptions {
            sub.paused_for_human = false;
        }
        Ok(mode)
    }

    /// Records the latest semantic graph root hash against the anti-loop circuit breaker.
    fn check_circuit_breaker(&mut self, root_hash: u64) -> Result<(), AgentError> {
        let status = self.circuit_breaker.record_action_hash(root_hash);
        if matches!(status, CircuitBreakerStatus::Tripped { .. }) {
            self.trigger_human_handoff(
                TabId(1),
                HandoffReason::CircuitBreakerTripped,
                "Agent repeated 3 actions without DOM/semantic mutation; human handoff required.",
            );
            return Err(AgentError::CircuitBreakerTripped);
        }
        Ok(())
    }
}

impl<E: WebEngineBackend> McpServerInterface for SharedStateOrchestrator<E> {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let validated_nav_url = if call.tool_name == "navigate" {
            if let Some(url) = call.arguments.get("url").and_then(serde_json::Value::as_str) {
                Some(self.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        self.enforce_taint_policy(call.trust, sensitivity, TabId(1))?;

        match call.tool_name.as_str() {
            "navigate" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("navigate requires string argument `url`".to_owned())
                })?;
                self.engine.navigate(validated.as_str())?;
                let current = self.engine.extract_semantic_graph();
                let diff = self.last_graph.diff(&current);
                self.check_circuit_breaker(diff.current_root_hash)?;
                self.last_graph = current;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "url": self.engine.current_url(),
                        "root_hash": diff.current_root_hash,
                        "changed": !diff.is_empty(),
                    }),
                })
            }
            "noop_probe" => {
                let current = self.engine.extract_semantic_graph();
                let root_hash = current.merkle_root_hash();
                self.check_circuit_breaker(root_hash)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "root_hash": root_hash }),
                })
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        validate_resource_uri(resource_uri)?;
        if self.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(AgentError::Protocol(format!(
                "maximum active MCP resource subscriptions ({MAX_SUBSCRIPTIONS}) reached"
            )));
        }

        let id = self.next_subscription_id;
        self.next_subscription_id = self
            .next_subscription_id
            .checked_add(1)
            .ok_or_else(|| AgentError::Protocol("subscription ID counter exhausted".to_owned()))?;

        let sub = McpResourceSubscription {
            subscription_id: format!("sub-{id}"),
            resource_uri: resource_uri.to_owned(),
            paused_for_human: false,
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
    }

    fn unsubscribe_resource(&mut self, subscription_id: &str) -> Result<bool, AgentError> {
        let before = self.subscriptions.len();
        self.subscriptions
            .retain(|sub| sub.subscription_id != subscription_id);
        Ok(self.subscriptions.len() < before)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        self.pending_elicitation.as_ref()
    }
}

impl<E: WebEngineBackend> CdpBridge for SharedStateOrchestrator<E> {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let validated_nav_url = if command.method == "Page.navigate" {
            if let Some(url) = command.params.get("url").and_then(serde_json::Value::as_str) {
                Some(self.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_cdp_method(command.method.as_str());
        self.enforce_taint_policy(command.trust, sensitivity, TabId(1))?;

        match command.method.as_str() {
            "Page.navigate" => {
                let validated = validated_nav_url.ok_or_else(|| {
                    AgentError::Protocol("Page.navigate requires `url`".to_owned())
                })?;
                self.engine.navigate(validated.as_str())?;
                let current = self.engine.extract_semantic_graph();
                let root_hash = current.merkle_root_hash();
                self.check_circuit_breaker(root_hash)?;
                self.last_graph = current;
                Ok(CdpResponse {
                    id: command.id,
                    result: json!({ "frameId": "main", "url": self.engine.current_url() }),
                })
            }
            other => Err(AgentError::Protocol(format!(
                "unsupported CDP method: {other}"
            ))),
        }
    }
}

impl<E: WebEngineBackend> GroundingEndpoint for SharedStateOrchestrator<E> {
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let validated = self.validate_navigation_url(&request.url)?;

        let sensitivity = classify_grounding_request(&request);
        self.enforce_taint_policy(request.trust, sensitivity, TabId(1))?;

        self.engine.navigate(validated.as_str())?;
        let current = self.engine.extract_semantic_graph();
        let diff = self.last_graph.diff(&current);
        self.check_circuit_breaker(diff.current_root_hash)?;
        self.last_graph = current;

        let set_of_mark = if request.include_set_of_mark {
            Some(
                self.engine
                    .capture_set_of_mark(request.viewport_width, request.viewport_height),
            )
        } else {
            None
        };

        Ok(GroundingResponse {
            url: self.engine.current_url().to_owned(),
            semantic_diff: diff,
            set_of_mark,
            normalized_bundle: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use web_engine::MockWebEngine;

    #[test]
    fn zero_token_sleep_blocks_mcp_and_grounding_until_resumed() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");
        assert!(!sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.pending_elicitation().is_some());

        let err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            })
            .expect_err("MCP must reject tool calls during Zero-Token Sleep");
        assert_eq!(err, AgentError::ZeroTokenSleepActive);

        orch.resume_from_human(None).expect("resume should succeed");
        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            })
            .expect("MCP should work after resume");
        assert!(resp.success);
    }

    #[test]
    fn circuit_breaker_trips_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
            trust: TrustLevel::UserDirect,
        };

        // Baseline + 2 repeats stay closed, 3rd repeat trips breaker
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        assert!(orch.handle_tool_call(probe.clone()).is_ok());
        let tripped = orch
            .handle_tool_call(probe)
            .expect_err("3rd consecutive identical hash must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert!(orch.pending_elicitation().is_some());
    }

    #[test]
    fn cdp_navigate_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for id in 1..=3 {
            let cmd = CdpCommand {
                id,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            };
            assert!(orch.dispatch_cdp(cmd).is_ok());
        }

        let tripped = orch
            .dispatch_cdp(CdpCommand {
                id: 4,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            })
            .expect_err("4th consecutive identical Page.navigate call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn grounding_trips_circuit_breaker_and_requests_human_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        for _ in 1..=3 {
            let req = GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
            };
            assert!(orch.ground(req).is_ok());
        }

        let tripped = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn navigate_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let nav = McpToolCall {
            tool_name: "navigate".to_owned(),
            arguments: json!({ "url": "https://example.org" }),
            trust: TrustLevel::UserDirect,
        };
        for _ in 0..3 {
            assert!(orch.handle_tool_call(nav.clone()).is_ok());
        }

        // Tag `last_graph` with a sentinel title so we can verify a tripped breaker
        // does not overwrite `self.last_graph`.
        orch.last_graph.title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.last_graph.clone();

        let err = orch
            .handle_tool_call(nav)
            .expect_err("4th consecutive identical hash on navigate must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn ground_circuit_breaker_trip_preserves_last_graph_and_triggers_handoff() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let first = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
            })
            .expect("initial ground should succeed");
        assert_eq!(
            first.semantic_diff.current_root_hash,
            orch.last_graph.merkle_root_hash()
        );

        for _ in 0..2 {
            assert!(orch
                .ground(GroundingRequest {
                    url: "https://example.org".to_owned(),
                    include_set_of_mark: false,
                    viewport_width: 1280,
                    viewport_height: 720,
                    trust: TrustLevel::UserDirect,
                })
                .is_ok());
        }

        orch.last_graph.title = "sentinel-before-trip".to_owned();
        let snapshot_before_trip = orch.last_graph.clone();

        let err = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
                trust: TrustLevel::UserDirect,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(err, AgentError::CircuitBreakerTripped);
        assert_eq!(orch.last_graph, snapshot_before_trip);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn subscribe_resource_rejected_during_waiting_for_human_and_human_gui() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let active_sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("valid browser:// subscription should succeed in active mode");
        assert!(!active_sub.paused_for_human);

        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.subscribe_resource("browser://session/dom-events"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.subscribe_resource(""),
            Err(AgentError::ZeroTokenSleepActive)
        );

        let mut human_orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HumanGui);
        assert_eq!(
            human_orch.subscribe_resource("browser://session/semantic-diff"),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            human_orch.subscribe_resource("file:///tmp/marker"),
            Err(AgentError::ZeroTokenSleepActive)
        );

        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
        assert!(orch
            .subscribe_resource("browser://session/dom-events")
            .is_ok());
    }

    #[test]
    fn subscribe_resource_validates_scheme_length_and_characters() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let overlong = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len() + 1)
        );
        let invalid_uris = [
            "",
            "browser://",
            "browser:///",
            "file:///tmp/marker",
            "https://example.org/resource",
            "BROWSER://session/semantic-diff",
            "browser://session/has space",
            "browser://session/has\nnewline",
            "browser://session/has\0null",
            overlong.as_str(),
        ];

        for uri in invalid_uris {
            let err = orch
                .subscribe_resource(uri)
                .expect_err(&format!("expected invalid URI `{uri}` to fail"));
            assert!(
                matches!(err, AgentError::Protocol(_)),
                "expected Protocol error for `{uri}`, got {err:?}"
            );
        }
        assert!(orch.subscriptions.is_empty());

        let exact_max = format!(
            "browser://{}",
            "a".repeat(MAX_RESOURCE_URI_LEN - "browser://".len())
        );
        assert_eq!(exact_max.len(), MAX_RESOURCE_URI_LEN);
        assert!(orch.subscribe_resource(&exact_max).is_ok());
    }

    #[test]
    fn subscribe_resource_caps_active_subscriptions_and_unsubscribe_uses_monotonic_ids() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        let mut ids = Vec::with_capacity(MAX_SUBSCRIPTIONS);
        for i in 0..MAX_SUBSCRIPTIONS {
            let sub = orch
                .subscribe_resource(&format!("browser://session/topic-{i}"))
                .expect("subscription within cap should succeed");
            assert_eq!(sub.subscription_id, format!("sub-{}", i + 1));
            ids.push(sub.subscription_id);
        }

        let err = orch
            .subscribe_resource("browser://session/overflow")
            .expect_err("subscribing past MAX_SUBSCRIPTIONS must fail");
        assert!(matches!(err, AgentError::Protocol(_)));

        assert_eq!(orch.unsubscribe_resource("sub-unknown"), Ok(false));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(true));
        assert_eq!(orch.unsubscribe_resource(&ids[0]), Ok(false));

        let next_sub = orch
            .subscribe_resource("browser://session/replacement")
            .expect("unsubscribing should free a slot");
        assert_eq!(
            next_sub.subscription_id,
            format!("sub-{}", MAX_SUBSCRIPTIONS + 1)
        );
        assert!(!ids.contains(&next_sub.subscription_id));
    }

    #[test]
    fn taint_firewall_denies_untrusted_credentials_payments_and_unknown_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        for tool in ["get_credentials", "submit_payment", "unknown_exfil_tool"] {
            let err = orch
                .handle_tool_call(McpToolCall {
                    tool_name: tool.to_owned(),
                    arguments: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                })
                .expect_err("untrusted sensitive/unknown MCP tool must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for MCP `{tool}`, got {err:?}"
            );
        }

        for method in ["Network.getCookies", "Runtime.evaluate", "Unknown.danger"] {
            let err = orch
                .dispatch_cdp(CdpCommand {
                    id: 99,
                    method: method.to_owned(),
                    params: json!({}),
                    trust: TrustLevel::UntrustedWebContent,
                })
                .expect_err("untrusted sensitive/unknown CDP method must be denied");
            assert!(
                matches!(err, AgentError::TaintDenied(_)),
                "expected TaintDenied for CDP `{method}`, got {err:?}"
            );
        }

        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }

    #[test]
    fn taint_firewall_triggers_hitl_and_zero_token_sleep_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed");

        // 1. MCP FormSubmission under UntrustedWebContent -> RequireHumanApproval + Zero-Token Sleep
        let mcp_form_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "submit_form".to_owned(),
                arguments: json!({ "selector": "#checkout" }),
                trust: TrustLevel::UntrustedWebContent,
            })
            .expect_err("untrusted form submission must require human approval");
        assert!(matches!(mcp_form_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));
        assert_eq!(orch.engine.current_url(), initial_url);

        // Subsequent calls while WaitingForHuman fail with ZeroTokenSleepActive
        let sleep_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UserDirect,
            })
            .expect_err("Zero-Token Sleep must block subsequent calls");
        assert_eq!(sleep_err, AgentError::ZeroTokenSleepActive);

        // Resume and test MCP navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        let mcp_nav_err = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://untrusted.invalid/marker-mcp" }),
                trust: TrustLevel::UntrustedWebContent,
            })
            .expect_err("untrusted MCP navigate must require human approval");
        assert!(matches!(mcp_nav_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test CDP Page.navigate with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let cdp_err = orch
            .dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://untrusted.invalid/marker-cdp" }),
                trust: TrustLevel::UntrustedWebContent,
            })
            .expect_err("untrusted CDP navigate must require human approval");
        assert!(matches!(cdp_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);

        // Resume and test GroundingRequest with UntrustedWebContent
        orch.resume_from_human(None).expect("resume should succeed");
        let ground_err = orch
            .ground(GroundingRequest {
                url: "https://untrusted.invalid/marker-grounding".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UntrustedWebContent,
            })
            .expect_err("untrusted grounding must require human approval");
        assert!(matches!(ground_err, AgentError::HumanApprovalRequired(_)));
        assert!(orch.pending_elicitation().is_some());
        assert_eq!(orch.engine.current_url(), initial_url);
    }

    #[test]
    fn taint_firewall_allows_trusted_and_readonly_actions() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);

        // Untrusted ReadOnly probe is allowed
        assert!(orch
            .handle_tool_call(McpToolCall {
                tool_name: "noop_probe".to_owned(),
                arguments: json!({}),
                trust: TrustLevel::UntrustedWebContent,
            })
            .is_ok());

        // TrustedSystem navigation succeeds
        assert!(orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://trusted.example" }),
                trust: TrustLevel::TrustedSystem,
            })
            .is_ok());
        assert_eq!(orch.engine.current_url(), "https://trusted.example");
    }

    #[test]
    fn switch_control_mode_syncs_subscriptions_and_preserves_waiting_for_human() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::HeadlessGrounding);
        let _sub = orch
            .subscribe_resource("browser://session/semantic-diff")
            .expect("subscription should succeed in HeadlessGrounding");
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Switch to HumanGui -> disables emissions, pauses subscriptions, rejects MCP/CDP/grounding
        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        assert_eq!(
            orch.handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.dispatch_cdp(CdpCommand {
                id: 1,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
                trust: TrustLevel::UserDirect,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );
        assert_eq!(
            orch.ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: false,
                viewport_width: 800,
                viewport_height: 600,
                trust: TrustLevel::UserDirect,
            }),
            Err(AgentError::ZeroTokenSleepActive)
        );

        // Switch back to HeadlessGrounding -> re-enables emissions and unpauses subscriptions
        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));

        // Trigger WaitingForHuman HITL gate; switch_control_mode must NOT bypass it
        orch.trigger_human_handoff(TabId(1), HandoffReason::CaptchaDetected, "Solve CAPTCHA");
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HeadlessGrounding);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        orch.switch_control_mode(ControlMode::HumanGui);
        assert!(!orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_some());
        assert!(orch.subscriptions.iter().all(|s| s.paused_for_human));

        // Explicit human resume exits WaitingForHuman
        orch.resume_from_human(None).expect("resume should succeed");
        assert!(orch.handoff().can_emit_agent_updates());
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.subscriptions.iter().all(|s| !s.paused_for_human));
    }

    #[test]
    fn navigation_policy_blocks_ssrf_and_dangerous_schemes_across_mcp_cdp_and_grounding() {
        let mut orch =
            SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let initial_url = orch.engine.current_url().to_owned();

        let forbidden_urls = [
            "file:///tmp/ssrf-marker",
            "data:text/html,test",
            "javascript:void(0)",
            "http://127.0.0.1:1/ssrf-marker",
            "http://[::1]/ssrf-marker",
            "http://[::ffff:127.0.0.1]/ssrf-marker",
            "http://169.254.169.254/ssrf-marker",
            "http://10.0.0.1/ssrf-marker",
            "http://192.168.1.1/ssrf-marker",
            "http://localhost/admin",
            "http://service.local/",
            "http://metadata.google.internal/",
        ];

        for trust in [TrustLevel::UserDirect, TrustLevel::UntrustedWebContent] {
            for bad_url in forbidden_urls {
                let mcp_err = orch
                    .handle_tool_call(McpToolCall {
                        tool_name: "navigate".to_owned(),
                        arguments: json!({ "url": bad_url }),
                        trust,
                    })
                    .expect_err(&format!("MCP navigate must block '{bad_url}'"));
                assert!(
                    matches!(mcp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for MCP '{bad_url}', got {mcp_err:?}"
                );

                let cdp_err = orch
                    .dispatch_cdp(CdpCommand {
                        id: 1,
                        method: "Page.navigate".to_owned(),
                        params: json!({ "url": bad_url }),
                        trust,
                    })
                    .expect_err(&format!("CDP Page.navigate must block '{bad_url}'"));
                assert!(
                    matches!(cdp_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for CDP '{bad_url}', got {cdp_err:?}"
                );

                let ground_err = orch
                    .ground(GroundingRequest {
                        url: bad_url.to_owned(),
                        include_set_of_mark: false,
                        viewport_width: 1280,
                        viewport_height: 720,
                        trust,
                    })
                    .expect_err(&format!("ground must block '{bad_url}'"));
                assert!(
                    matches!(ground_err, AgentError::NavigationBlocked(_)),
                    "expected NavigationBlocked for ground '{bad_url}', got {ground_err:?}"
                );
            }
        }

        // Engine URL and handoff state must remain untouched
        assert_eq!(orch.engine.current_url(), initial_url);
        assert!(orch.pending_elicitation().is_none());
        assert!(orch.handoff().can_emit_agent_updates());
    }
}
