use browser_core::{
    AntiLoopCircuitBreaker, CircuitBreakerStatus, ControlMode, HandoffController, HandoffReason,
    MerkleCircuitBreaker, TabId,
};
use serde_json::json;
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::protocol::{
    AgentError, CdpBridge, CdpCommand, CdpResponse, GroundingEndpoint, GroundingRequest,
    GroundingResponse, McpElicitationRequest, McpResourceSubscription, McpServerInterface,
    McpToolCall, McpToolResponse,
};

/// Coordinates shared browser state across MCP, CDP, and headless grounding while enforcing
/// Zero-Token Sleep and the 3-action anti-loop circuit breaker.
pub struct SharedStateOrchestrator<E: WebEngineBackend> {
    engine: E,
    handoff: HandoffController,
    circuit_breaker: MerkleCircuitBreaker,
    last_graph: SemanticGraph,
    subscriptions: Vec<McpResourceSubscription>,
    pending_elicitation: Option<McpElicitationRequest>,
}

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Creates a new shared-state orchestrator wrapping a [`WebEngineBackend`].
    #[must_use]
    pub fn new(engine: E, initial_mode: ControlMode) -> Self {
        let initial_graph = engine.extract_semantic_graph();
        Self {
            engine,
            handoff: HandoffController::new(initial_mode, true),
            circuit_breaker: MerkleCircuitBreaker::default(),
            last_graph: initial_graph,
            subscriptions: Vec::new(),
            pending_elicitation: None,
        }
    }

    /// Returns a shared reference to the [`HandoffController`].
    #[must_use]
    pub const fn handoff(&self) -> &HandoffController {
        &self.handoff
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

    /// Records the latest semantic graph hash against the anti-loop circuit breaker.
    fn check_circuit_breaker(&mut self, current: &SemanticGraph) -> Result<(), AgentError> {
        let status = self
            .circuit_breaker
            .record_action_hash(current.merkle_root_hash());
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

        match call.tool_name.as_str() {
            "navigate" => {
                let url = call
                    .arguments
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AgentError::Protocol("navigate requires string argument `url`".to_owned())
                    })?;
                self.engine.navigate(url)?;
                let current = self.engine.extract_semantic_graph();
                self.check_circuit_breaker(&current)?;
                let diff = self.last_graph.diff(&current);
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
                self.check_circuit_breaker(&current)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "root_hash": current.merkle_root_hash() }),
                })
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        let sub = McpResourceSubscription {
            subscription_id: format!("sub-{}", self.subscriptions.len() + 1),
            resource_uri: resource_uri.to_owned(),
            paused_for_human: !self.handoff.can_emit_agent_updates(),
        };
        self.subscriptions.push(sub.clone());
        Ok(sub)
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
        match command.method.as_str() {
            "Page.navigate" => {
                let url = command
                    .params
                    .get("url")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        AgentError::Protocol("Page.navigate requires `url`".to_owned())
                    })?;
                self.engine.navigate(url)?;
                let current = self.engine.extract_semantic_graph();
                self.check_circuit_breaker(&current)?;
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
        self.engine.navigate(&request.url)?;
        let current = self.engine.extract_semantic_graph();
        self.check_circuit_breaker(&current)?;
        let diff = self.last_graph.diff(&current);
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
        let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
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
            })
            .expect_err("MCP must reject tool calls during Zero-Token Sleep");
        assert_eq!(err, AgentError::ZeroTokenSleepActive);

        orch.resume_from_human(None).expect("resume should succeed");
        let resp = orch
            .handle_tool_call(McpToolCall {
                tool_name: "navigate".to_owned(),
                arguments: json!({ "url": "https://example.org" }),
            })
            .expect("MCP should work after resume");
        assert!(resp.success);
    }

    #[test]
    fn circuit_breaker_trips_and_requests_human_handoff() {
        let mut orch = SharedStateOrchestrator::new(MockWebEngine::new(), ControlMode::AutonomousAgent);
        let probe = McpToolCall {
            tool_name: "noop_probe".to_owned(),
            arguments: json!({}),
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
            };
            assert!(orch.dispatch_cdp(cmd).is_ok());
        }

        let tripped = orch
            .dispatch_cdp(CdpCommand {
                id: 4,
                method: "Page.navigate".to_owned(),
                params: json!({ "url": "https://example.org" }),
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
            };
            assert!(orch.ground(req).is_ok());
        }

        let tripped = orch
            .ground(GroundingRequest {
                url: "https://example.org".to_owned(),
                include_set_of_mark: true,
                viewport_width: 1280,
                viewport_height: 720,
            })
            .expect_err("4th consecutive identical ground call must trip breaker");
        assert_eq!(tripped, AgentError::CircuitBreakerTripped);
        assert_eq!(
            orch.pending_elicitation().map(|req| req.reason),
            Some(HandoffReason::CircuitBreakerTripped)
        );
        assert!(!orch.handoff().can_emit_agent_updates());
    }
}
