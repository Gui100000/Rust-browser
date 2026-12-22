use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, CoreError, HandoffState, TabContextMode, TabId,
    TrustLevel,
};
use serde_json::json;
use web_engine::WebEngineBackend;
use web_engine::net::CookiePartitionKey;

use crate::governance_core::{
    CapturePageMode, GateOutcome, GovernanceCore, MAX_SUBSCRIPTIONS, SansIoToolOutcome,
    attach_rollback_notice, audit_outcome_for_error, build_capture_page_response,
    classify_mcp_tool, evict_sync_engine_if_rights_blocked, execute_translate_page_on_graph,
    map_capture_error, parse_capture_page_arguments, parse_list_checkpoints_arguments,
    parse_optional_auth_message_arg, parse_rollback_arguments, try_execute_privileged_mcp_tool,
    validate_resource_uri,
};
use crate::protocol::{
    AgentError, AttributedGroundingRequest, CdpBridge, CdpCommand, CdpResponse, ClientCapabilities,
    GroundingEndpoint, GroundingRequest, GroundingResponse, McpElicitationRequest,
    McpResourceSubscription, McpServerInterface, McpToolCall, McpToolOutcome, McpToolResponse,
};
use crate::rollback::RollbackReceiptSummary;

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    fn resolve_agent_cookie_partition(&self, tab_id: TabId) -> CookiePartitionKey {
        if let Ok(Some(ctx)) = self.services.tab_context_registry.get_tab_context(tab_id) {
            if ctx.mode() == TabContextMode::UnifiedShared {
                let human_id = match self.services.active_session_id() {
                    Some(sid) if !sid.is_empty() => format!("{sid}:tab-{}", tab_id.0),
                    _ => format!("tab-{}", tab_id.0),
                };
                return CookiePartitionKey::new(human_id);
            }
            return CookiePartitionKey::new(ctx.agent_profile().oauth_cookie_partition_id.clone());
        }
        CookiePartitionKey::new(format!("agent-oauth-tab-{}", tab_id.0))
    }

    /// Dispatches an inbound [`McpToolCall`] using the non-blocking MCP `2026-07-28`
    /// [`McpToolOutcome`] contract.
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, or active
    ///   handoff), immediately returns [`McpToolOutcome::InputRequired`] (if
    ///   `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });

        match call.tool_name.as_str() {
            "handoff_status" => {
                let result = self.resolve_tab_id(call.tab_id).and_then(|target_tab| {
                    self.core
                        .handle_handoff_status(target_tab, is_waiting, &call.arguments)
                });
                let outcome = match &result {
                    Ok(_) => AuditOutcome::Allowed,
                    Err(err) => audit_outcome_for_error(err),
                };
                let audit_tab = requested_tab.or(Some(self.active_tab_id));
                self.services.record_browser_action(
                    "mcp",
                    &actor,
                    self.current_control_mode(),
                    trust,
                    audit_tab,
                    "handoff_status",
                    None,
                    "mcp v2 tool `handoff_status`",
                    correlation_id.as_deref(),
                    result.as_ref().err(),
                );
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    audit_tab,
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `handoff_status`",
                );
                return result;
            }
            "resume_handoff" => {
                let can_emit = self.handoff.can_emit_agent_updates();
                let result = self
                    .core
                    .handle_resume_handoff(is_waiting, can_emit, &call.arguments);
                let audit_tab = requested_tab.or(Some(self.active_tab_id));
                let mode = self.current_control_mode();
                let outcome = match &result {
                    Ok(McpToolOutcome::Complete(_)) => {
                        self.services.record_browser_action(
                            "mcp",
                            &actor,
                            mode,
                            trust,
                            audit_tab,
                            "resume_handoff",
                            None,
                            "mcp v2 tool `resume_handoff`",
                            correlation_id.as_deref(),
                            None,
                        );
                        AuditOutcome::Allowed
                    }
                    Ok(
                        McpToolOutcome::InputRequired { .. }
                        | McpToolOutcome::WaitingForHumanFallback { .. },
                    ) => {
                        self.services.record_browser_action_waiting(
                            "mcp",
                            &actor,
                            mode,
                            trust,
                            audit_tab,
                            "resume_handoff",
                            None,
                            "mcp v2 tool `resume_handoff` waiting for human",
                            correlation_id.as_deref(),
                        );
                        AuditOutcome::HumanApprovalRequired
                    }
                    Err(err) => {
                        self.services.record_browser_action(
                            "mcp",
                            &actor,
                            mode,
                            trust,
                            audit_tab,
                            "resume_handoff",
                            None,
                            "mcp v2 tool `resume_handoff`",
                            correlation_id.as_deref(),
                            Some(err),
                        );
                        audit_outcome_for_error(err)
                    }
                };
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    audit_tab,
                    AuditEventKind::McpToolCall,
                    outcome,
                    "mcp v2 tool `resume_handoff`",
                );
                return result;
            }
            _ => {}
        }

        let target_tab = match self.resolve_tab_id(call.tab_id) {
            Ok(tab) => tab,
            Err(err) => {
                let summary = format!("mcp v2 tool `{tool_name}` failed tab resolution");
                self.services.record_browser_action(
                    "mcp",
                    &actor,
                    self.current_control_mode(),
                    trust,
                    requested_tab,
                    &tool_name,
                    None,
                    summary.clone(),
                    correlation_id.as_deref(),
                    Some(&err),
                );
                self.services.record_audit(
                    actor,
                    trust,
                    correlation_id.as_deref(),
                    requested_tab,
                    AuditEventKind::McpToolCall,
                    audit_outcome_for_error(&err),
                    summary,
                );
                return Err(err);
            }
        };

        if is_waiting {
            let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
            let summary = format!(
                "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                ticket.handoff_id
            );
            self.services.record_browser_action_waiting(
                "mcp",
                &actor,
                self.current_control_mode(),
                trust,
                Some(target_tab),
                &tool_name,
                None,
                summary.clone(),
                correlation_id.as_deref(),
            );
            self.services.record_audit(
                actor,
                trust,
                correlation_id.as_deref(),
                Some(target_tab),
                AuditEventKind::McpToolCall,
                AuditOutcome::HumanApprovalRequired,
                summary,
            );
            return Ok(self.core.build_handoff_outcome(ticket));
        }

        match self.handle_tool_call(call) {
            Ok(response) => Ok(McpToolOutcome::Complete(response)),
            Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                let ticket = self.current_or_issued_ticket_for_waiting(target_tab);
                Ok(self.core.build_handoff_outcome(ticket))
            }
            Err(other) => Err(other),
        }
    }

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

    fn handle_tool_call_inner(
        &mut self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<McpToolResponse, AgentError> {
        if call.tool_name.as_str() == "handoff_status" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            return match self
                .core
                .handle_handoff_status(target_tab, is_waiting, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "resume_handoff" {
            let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
            let can_emit = self.handoff.can_emit_agent_updates();
            return match self
                .core
                .handle_resume_handoff(is_waiting, can_emit, &call.arguments)?
            {
                McpToolOutcome::Complete(resp) => Ok(resp),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "rollback_agent_steps" {
            let target_tab = self.resolve_tab_id(call.tab_id)?;
            if call.trust != TrustLevel::UserDirect {
                let deny_reason =
                    "untrusted or non-human caller cannot trigger action rollback".to_owned();
                self.services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: deny_reason.clone(),
                    },
                    format!(
                        "denied MCP rollback_agent_steps on tab {}: trust {:?}",
                        target_tab.0, call.trust
                    ),
                );
                return Err(AgentError::TaintDenied(deny_reason));
            }
            let (target, reason) = parse_rollback_arguments(&call.arguments)?;
            let receipt = self.execute_rollback_inner(
                target_tab,
                target,
                &reason,
                call.trust,
                actor.clone(),
                correlation_id,
            )?;
            let receipt_summary = RollbackReceiptSummary::from_receipt(&receipt);
            return Ok(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": target_tab,
                    "receipt": receipt_summary,
                }),
            });
        }

        let target_tab = self.resolve_tab_id(call.tab_id)?;

        if let Some(privileged_result) = try_execute_privileged_mcp_tool(
            &self.services,
            Some(target_tab),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_result;
        }

        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.core.validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let validated_agent_message =
            parse_optional_auth_message_arg(&call.arguments, "agent_message")?;
        fn attach_agent_msg<T>(
            outcome: GateOutcome<T>,
            agent_message: Option<&str>,
        ) -> GateOutcome<T> {
            match outcome {
                GateOutcome::Proceed(v) => GateOutcome::Proceed(v),
                GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } => GateOutcome::Reject {
                    error,
                    trigger_handoff: trigger_handoff.map(|mut trigger| {
                        if trigger.agent_message.is_none() {
                            trigger.agent_message = agent_message.map(str::to_owned);
                        }
                        trigger
                    }),
                },
            }
        }

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if !GovernanceCore::defers_taint_to_pre_auth_gate(call.tool_name.as_str()) {
            let taint_outcome = self.core.evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            self.unwrap_gate(attach_agent_msg(
                taint_outcome,
                validated_agent_message.as_deref(),
            ))?;
        }

        match self.core.execute_sans_io_mcp_tool(
            &self.services,
            target_tab,
            can_emit,
            validated_nav_url.clone(),
            &call,
            actor,
            correlation_id,
        ) {
            SansIoToolOutcome::Response(resp) => return Ok(resp),
            SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(mut trigger) = trigger_handoff {
                    if trigger.agent_message.is_none() {
                        trigger.agent_message = validated_agent_message.clone();
                    }
                    self.apply_handoff_trigger(trigger);
                }
                return Err(error);
            }
            SansIoToolOutcome::NeedsEngineOrTab => {}
        }

        match call.tool_name.as_str() {
            "navigate" => {
                let prep_outcome = self.core.prepare_navigate(
                    &self.services,
                    target_tab,
                    mode,
                    can_emit,
                    validated_nav_url,
                    &call.arguments,
                    call.trust,
                    actor,
                    correlation_id,
                );
                let prepared = self.unwrap_gate(attach_agent_msg(
                    prep_outcome,
                    validated_agent_message.as_deref(),
                ))?;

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
                let stability_hash = current_graph.stability_root_hash();
                let compatibility_diagnostics = self.engine.diagnostics();

                let commit_outcome = {
                    let tab = self
                        .tabs
                        .get_mut(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    self.core.commit_navigate_with_document(
                        &self.services,
                        &prepared,
                        target_tab,
                        &mut tab.gov,
                        &mut self.rollback_journal,
                        can_emit,
                        current_url,
                        current_graph,
                        stability_hash,
                        compatibility_diagnostics,
                        loaded_document.as_ref(),
                        pre_engine_state,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                let (resp, subscription_event) = match self.unwrap_gate(commit_outcome) {
                    Ok(committed) => committed,
                    Err(err) => {
                        let tab_gov = self.tabs.get_mut(&target_tab).map(|t| &mut t.gov);
                        evict_sync_engine_if_rights_blocked(&mut self.engine, tab_gov, &err);
                        return Err(err);
                    }
                };
                if let Some(event) = subscription_event {
                    self.services.enqueue_subscription_event(event);
                }
                Ok(resp)
            }
            "get_semantic_diff" => {
                let prepared = GovernanceCore::prepare_get_semantic_diff(&call.arguments)?;
                let engine_url = self.engine.current_url().to_owned();
                let tab = self
                    .tabs
                    .get_mut(&target_tab)
                    .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                let extracted = if prepared.refresh || tab.gov.last_diff.is_none() {
                    if tab.gov.url_str() == engine_url {
                        Some(self.engine.extract_semantic_graph())
                    } else {
                        Some(tab.gov.graph_or_default())
                    }
                } else {
                    None
                };
                Ok(GovernanceCore::commit_get_semantic_diff(
                    target_tab,
                    &mut tab.gov,
                    extracted,
                    &prepared,
                ))
            }
            "list_action_checkpoints" => {
                let (limit, offset) = parse_list_checkpoints_arguments(&call.arguments)?;
                let checkpoints = self
                    .rollback_journal
                    .peek_history_summaries(target_tab, limit, offset);
                let pending_notice = self
                    .tabs
                    .get(&target_tab)
                    .and_then(|t| t.gov.pending_rollback_notice.as_ref());
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "checkpoints": checkpoints,
                        "pending_rollback_notice": pending_notice,
                    }),
                })
            }
            "capture_page" => {
                let req = parse_capture_page_arguments(&call.arguments)?;
                let (frame, set_of_mark) = match req.mode {
                    CapturePageMode::Viewport => (
                        self.engine.render_viewport_png_for_size(
                            req.viewport_width,
                            req.viewport_height,
                            false,
                        )?,
                        None,
                    ),
                    CapturePageMode::SetOfMark => {
                        let frame = self.engine.render_viewport_png_for_size(
                            req.viewport_width,
                            req.viewport_height,
                            true,
                        )?;
                        let som = self
                            .engine
                            .capture_set_of_mark_for_size(req.viewport_width, req.viewport_height);
                        (frame, Some(som))
                    }
                    CapturePageMode::Region => {
                        let rect = req.region.ok_or_else(|| {
                            AgentError::Protocol(
                                "capture_page `mode: \"region\"` requires a `region` rectangle"
                                    .to_owned(),
                            )
                        })?;
                        let frame = self
                            .engine
                            .render_region_png_for_size(
                                req.viewport_width,
                                req.viewport_height,
                                rect,
                                false,
                            )
                            .map_err(map_capture_error)?;
                        (frame, None)
                    }
                    CapturePageMode::FullPage => {
                        let full_height = self
                            .engine
                            .full_page_height_for_width(req.viewport_width, req.viewport_height);
                        let frame = self.engine.render_viewport_png_for_size(
                            req.viewport_width,
                            full_height,
                            false,
                        )?;
                        (frame, None)
                    }
                };
                let url = self
                    .tabs
                    .get(&target_tab)
                    .map(|t| t.gov.url_str().to_owned())
                    .filter(|u| !u.is_empty())
                    .unwrap_or_else(|| self.engine.current_url().to_owned());
                Ok(build_capture_page_response(
                    target_tab,
                    req,
                    url,
                    frame,
                    set_of_mark,
                ))
            }
            "translate_page" => {
                let engine_url = self.engine.current_url().to_owned();
                let graph = {
                    let tab = self
                        .tabs
                        .get(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    if tab.gov.url_str() == engine_url || tab.gov.last_graph.is_none() {
                        self.engine.extract_semantic_graph()
                    } else {
                        tab.gov.graph_or_default()
                    }
                };
                execute_translate_page_on_graph(
                    &self.services,
                    target_tab,
                    &graph,
                    &call.arguments,
                    actor,
                    mode,
                    call.trust,
                    correlation_id,
                )
            }
            "noop_probe" => {
                let engine_url = self.engine.current_url();
                let (root_hash, stability_hash) = {
                    let tab = self
                        .tabs
                        .get(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    if tab.gov.url_str() == engine_url {
                        let current = self.engine.extract_semantic_graph();
                        (current.merkle_root_hash(), current.stability_root_hash())
                    } else {
                        let g = tab.gov.graph_or_default();
                        (g.merkle_root_hash(), g.stability_root_hash())
                    }
                };
                let cb_outcome = {
                    let tab = self
                        .tabs
                        .get_mut(&target_tab)
                        .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
                    self.core.record_circuit_breaker(
                        &self.services,
                        target_tab,
                        &mut tab.gov,
                        stability_hash,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                self.unwrap_gate(cb_outcome)?;
                Ok(McpToolResponse {
                    success: true,
                    payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                })
            }
            other => Err(AgentError::Protocol(format!("unknown MCP tool: {other}"))),
        }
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

impl<E: WebEngineBackend> McpServerInterface for SharedStateOrchestrator<E> {
    fn handle_tool_call(&mut self, call: McpToolCall) -> Result<McpToolResponse, AgentError> {
        let actor = call.effective_actor();
        let trust = call.trust;
        let correlation_id = call.correlation_id.clone();
        let tool_name = call.tool_name.clone();
        let requested_tab = call.tab_id;
        let url_hint = call
            .arguments
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let mut result = self.handle_tool_call_inner(call, &actor, correlation_id.as_deref());
        let resolved_tab = requested_tab.unwrap_or(self.active_tab_id);
        if let Ok(ref mut response) = result
            && !matches!(
                tool_name.as_str(),
                "rollback_agent_steps" | "list_action_checkpoints"
            )
            && let Some(tab) = self.tabs.get_mut(&resolved_tab)
            && let Some(notice) = tab.gov.pending_rollback_notice.take()
        {
            attach_rollback_notice(response, &notice);
        }
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("mcp tool `{tool_name}` ({url})"),
            None => format!("mcp tool `{tool_name}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        self.services.record_browser_action(
            "mcp",
            &actor,
            self.current_control_mode(),
            trust,
            audit_tab,
            &tool_name,
            url_hint.as_deref(),
            summary.clone(),
            correlation_id.as_deref(),
            result.as_ref().err(),
        );
        self.services.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            audit_tab,
            AuditEventKind::McpToolCall,
            outcome,
            summary,
        );
        result
    }

    fn call_tool_v2(&mut self, call: McpToolCall) -> Result<McpToolOutcome, AgentError> {
        SharedStateOrchestrator::call_tool_v2(self, call)
    }

    fn set_client_capabilities(&mut self, capabilities: ClientCapabilities) {
        SharedStateOrchestrator::set_client_capabilities(self, capabilities);
    }

    fn subscribe_resource(
        &mut self,
        resource_uri: &str,
    ) -> Result<McpResourceSubscription, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        validate_resource_uri(resource_uri)?;
        if let Some(existing) = self
            .subscriptions
            .iter()
            .find(|sub| sub.resource_uri == resource_uri)
        {
            return Ok(existing.clone());
        }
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
        self.subscriptions.retain(|sub| {
            sub.subscription_id != subscription_id && sub.resource_uri != subscription_id
        });
        Ok(self.subscriptions.len() < before)
    }

    fn pending_elicitation(&self) -> Option<&McpElicitationRequest> {
        self.pending_elicitation.as_ref()
    }

    fn can_emit_agent_updates(&self) -> bool {
        self.handoff.can_emit_agent_updates()
    }

    fn accepted_subscription_filter(
        &self,
        filter: &crate::protocol::SubscriptionFilter,
    ) -> Result<(), AgentError> {
        SharedStateOrchestrator::accepted_subscription_filter(self, filter)
    }

    fn drain_subscription_events(
        &mut self,
        filter: &crate::protocol::SubscriptionFilter,
    ) -> Result<Vec<crate::protocol::SubscriptionEvent>, AgentError> {
        Ok(SharedStateOrchestrator::drain_subscription_events(
            self, filter,
        ))
    }

    fn list_resources(&self) -> Vec<serde_json::Value> {
        self.list_mcp_resources()
    }

    fn read_resource(&mut self, resource_uri: &str) -> Result<serde_json::Value, AgentError> {
        self.read_mcp_resource(resource_uri)
    }
}

impl<E: WebEngineBackend> CdpBridge for SharedStateOrchestrator<E> {
    fn dispatch_cdp(&mut self, command: CdpCommand) -> Result<CdpResponse, AgentError> {
        let actor = command.effective_actor();
        let trust = command.trust;
        let correlation_id = command.correlation_id.clone();
        let method = command.method.clone();
        let requested_tab = command.tab_id;
        let url_hint = command
            .params
            .get("url")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let result = self.dispatch_cdp_inner(command, &actor, correlation_id.as_deref());
        let outcome = match &result {
            Ok(_) => AuditOutcome::Allowed,
            Err(err) => audit_outcome_for_error(err),
        };
        let summary = match url_hint.as_deref() {
            Some(url) => format!("cdp `{method}` ({url})"),
            None => format!("cdp `{method}`"),
        };
        let audit_tab = requested_tab.or(Some(self.active_tab_id));
        self.services.record_browser_action(
            "cdp",
            &actor,
            self.current_control_mode(),
            trust,
            audit_tab,
            &method,
            url_hint.as_deref(),
            summary.clone(),
            correlation_id.as_deref(),
            result.as_ref().err(),
        );
        self.services.record_audit(
            actor,
            trust,
            correlation_id.as_deref(),
            audit_tab,
            AuditEventKind::CdpCommand,
            outcome,
            summary,
        );
        result
    }
}

impl<E: WebEngineBackend> GroundingEndpoint for SharedStateOrchestrator<E> {
    fn ground(&mut self, request: GroundingRequest) -> Result<GroundingResponse, AgentError> {
        self.ground_with_attribution(request, None, None)
    }
}
