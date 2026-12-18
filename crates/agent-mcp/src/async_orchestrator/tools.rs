use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, CoreError, HandoffReason, HandoffState,
    LifecycleEvent, SandboxDecision, TabId, TrustLevel, redact_sensitive_text,
};
use serde_json::json;
use web_engine::{AsyncWebEngineBackend, RenderMode, WebEngineFactory};

use crate::governance_core::{
    CapturePageMode, GateOutcome, GovernanceCore, HandoffTriggerRequest, SansIoToolOutcome,
    audit_outcome_for_error, classify_mcp_tool, execute_translate_page_on_graph,
    parse_capture_page_arguments, parse_list_checkpoints_arguments,
    parse_optional_auth_message_arg, parse_rollback_arguments, parse_wasi_tool_arguments,
    try_execute_privileged_mcp_tool,
};
use crate::handoff_gate::BoxFuture;
use crate::protocol::{
    AgentError, AsyncMcpServerInterface, AttributedGroundingRequest, GroundingRequest,
    GroundingResponse, McpToolCall, McpToolOutcome, McpToolResponse,
};
use crate::rollback::RollbackReceiptSummary;
use crate::wasi_runtime::encode_base64;

use super::{AsyncSharedStateOrchestrator, TabSessionState};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// MCP `2026-07-28` asynchronous tool dispatch returning a typed [`McpToolOutcome`].
    ///
    /// - Supports built-in `handoff_status` (with `wait_secs` strictly capped to `<= 25` seconds)
    ///   and `resume_handoff` (correlating `handoff_id` + opaque `request_state` after human
    ///   completion and returning the post-handoff semantic diff tagged untrusted).
    /// - Never blocks on server-to-client `elicit` calls: when [`HandoffState::WaitingForHuman`]
    ///   is active or triggered (circuit breaker trip, taint `HumanApprovalRequired`, hook
    ///   escalation, or active handoff), immediately returns [`McpToolOutcome::InputRequired`]
    ///   (if `supports_input_required == true`) or [`McpToolOutcome::WaitingForHumanFallback`]
    ///   (for minimal clients).
    pub fn call_tool_v2(
        &self,
        call: McpToolCall,
    ) -> BoxFuture<'_, Result<McpToolOutcome, AgentError>> {
        Box::pin(async move {
            let actor = call.effective_actor();
            let trust = call.trust;
            let correlation_id = call.correlation_id.clone();
            let tool_name = call.tool_name.clone();
            let requested_tab = call.tab_id;

            match call.tool_name.as_str() {
                "handoff_status" => {
                    #[cfg(feature = "rmcp-transport")]
                    if tokio::runtime::Handle::try_current().is_ok()
                        && let Ok(wait_secs) =
                            crate::governance_core::parse_capped_wait_secs(&call.arguments)
                        && wait_secs > 0
                        && let Ok(session) = self.resolve_session(call.tab_id)
                        && matches!(
                            session.handoff_state(),
                            HandoffState::WaitingForHuman { .. }
                        )
                    {
                        let gate = Arc::clone(&session.handoff_gate);
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(wait_secs),
                            gate.wait_until_resumed(),
                        )
                        .await;
                    }
                    let result = self.resolve_session(call.tab_id).and_then(|session| {
                        let target_tab = session.tab_id;
                        let is_waiting = matches!(
                            session.handoff_state(),
                            HandoffState::WaitingForHuman { .. }
                        );
                        self.read_core().handle_handoff_status(
                            target_tab,
                            is_waiting,
                            &call.arguments,
                        )
                    });
                    let outcome = match &result {
                        Ok(_) => AuditOutcome::Allowed,
                        Err(err) => audit_outcome_for_error(err),
                    };
                    let audit_tab = requested_tab.or_else(|| self.active_tab_id());
                    let active_mode = self.mode_for_tab(audit_tab);
                    self.services.record_browser_action(
                        "mcp",
                        &actor,
                        active_mode,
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
                    let ticket_tab = call
                        .arguments
                        .get("handoff_id")
                        .and_then(serde_json::Value::as_str)
                        .and_then(|id| {
                            let core = self.read_core();
                            core.active_handoff_tickets
                                .values()
                                .find(|e| e.ticket.handoff_id == id)
                                .map(|e| e.ticket.tab_id)
                                .or_else(|| {
                                    core.completed_handoffs.get(id).map(|r| r.ticket.tab_id)
                                })
                        });
                    let session_opt = ticket_tab
                        .and_then(|tid| self.tab_session(tid).ok())
                        .or_else(|| self.resolve_session(call.tab_id).ok());
                    let (is_waiting, can_emit) = session_opt.as_ref().map_or((false, true), |s| {
                        let st = s.lock_state();
                        (
                            matches!(st.handoff.state(), HandoffState::WaitingForHuman { .. }),
                            st.handoff.can_emit_agent_updates(),
                        )
                    });
                    let result = self.write_core().handle_resume_handoff(
                        is_waiting,
                        can_emit,
                        &call.arguments,
                    );
                    let audit_tab = requested_tab.or_else(|| self.active_tab_id());
                    let active_mode = self.mode_for_tab(audit_tab);
                    let outcome = match &result {
                        Ok(McpToolOutcome::Complete(_)) => {
                            self.services.record_browser_action(
                                "mcp",
                                &actor,
                                active_mode,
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
                                active_mode,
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
                                active_mode,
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

            let session = match self.resolve_session(call.tab_id) {
                Ok(session) => session,
                Err(err) => {
                    let summary = format!("mcp v2 tool `{tool_name}` failed tab resolution");
                    self.services.record_browser_action(
                        "mcp",
                        &actor,
                        self.initial_mode,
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
            let target_tab = session.tab_id;
            let is_waiting = matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            );

            if is_waiting {
                let ticket = self.current_or_issued_ticket_for_waiting(&session);
                let summary = format!(
                    "mcp v2 tool `{tool_name}` paused under WaitingForHuman (ticket={})",
                    ticket.handoff_id
                );
                let active_mode = self.mode_for_tab(Some(target_tab));
                self.services.record_browser_action_waiting(
                    "mcp",
                    &actor,
                    active_mode,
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
                return Ok(self.read_core().build_handoff_outcome(ticket));
            }

            match self.handle_tool_call(call).await {
                Ok(response) => Ok(McpToolOutcome::Complete(response)),
                Err(AgentError::CircuitBreakerTripped | AgentError::HumanApprovalRequired(_)) => {
                    let ticket = self.current_or_issued_ticket_for_waiting(&session);
                    Ok(self.read_core().build_handoff_outcome(ticket))
                }
                Err(other) => Err(other),
            }
        })
    }

    /// Executes a headless grounding request with explicit caller attribution and optional
    /// correlation ID for compliance audit logging.
    pub fn ground_with_attribution(
        &self,
        request: GroundingRequest,
        actor: Option<ActorIdentity>,
        correlation_id: Option<String>,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        Box::pin(async move {
            let effective_actor = actor.unwrap_or(ActorIdentity::AnonymousUntrusted);
            let trust = request.trust;
            let requested_tab = request.tab_id;
            let requested_url = request.url.clone();

            let result = self
                .ground_inner(request, &effective_actor, correlation_id.as_deref())
                .await;
            let (audit_tab, outcome, summary) = match &result {
                Ok((tab_id, resp)) => (
                    Some(*tab_id),
                    AuditOutcome::Allowed,
                    format!("grounding completed for {}", resp.url),
                ),
                Err(err) => (
                    requested_tab.or_else(|| self.active_tab_id()),
                    audit_outcome_for_error(err),
                    format!("grounding failed for {requested_url}"),
                ),
            };
            let active_mode = self.mode_for_tab(audit_tab);
            self.services.record_browser_action(
                "grounding",
                &effective_actor,
                active_mode,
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
            result.map(|(_, resp)| resp)
        })
    }

    /// Executes an [`AttributedGroundingRequest`] carrying explicit caller actor identity and
    /// correlation metadata.
    pub fn ground_attributed(
        &self,
        request: AttributedGroundingRequest,
    ) -> BoxFuture<'_, Result<GroundingResponse, AgentError>> {
        self.ground_with_attribution(request.request, request.actor, request.correlation_id)
    }

    pub(super) fn mode_for_tab(&self, tab_id: Option<TabId>) -> browser_core::ControlMode {
        tab_id
            .and_then(|tid| self.tab_session(tid).ok())
            .map_or(self.initial_mode, |session| match session.handoff_state() {
                HandoffState::Active { mode } => mode,
                HandoffState::WaitingForHuman { previous_mode, .. } => previous_mode,
            })
    }

    pub(super) async fn handle_tool_call_inner(
        &self,
        call: McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let session = self.resolve_session(call.tab_id)?;
        let target_tab = session.tab_id;

        if call.tool_name.as_str() == "handoff_status" {
            let is_waiting = matches!(
                session.handoff_state(),
                HandoffState::WaitingForHuman { .. }
            );
            let outcome =
                self.read_core()
                    .handle_handoff_status(target_tab, is_waiting, &call.arguments)?;
            return match outcome {
                McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "resume_handoff" {
            let (is_waiting, can_emit) = {
                let state = session.lock_state();
                (
                    matches!(state.handoff.state(), HandoffState::WaitingForHuman { .. }),
                    state.handoff.can_emit_agent_updates(),
                )
            };
            let outcome =
                self.write_core()
                    .handle_resume_handoff(is_waiting, can_emit, &call.arguments)?;
            return match outcome {
                McpToolOutcome::Complete(resp) => Ok((target_tab, resp)),
                McpToolOutcome::InputRequired { ticket, .. }
                | McpToolOutcome::WaitingForHumanFallback { ticket } => {
                    Err(AgentError::HumanApprovalRequired(ticket.local_ui_notice))
                }
            };
        }

        if call.tool_name.as_str() == "rollback_agent_steps" {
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
            if !receipt.target_url.is_empty() {
                let engine = session.engine();
                let _ = engine.navigate(&receipt.target_url).await;
            }
            let receipt_summary = RollbackReceiptSummary::from_receipt(&receipt);
            return Ok((
                target_tab,
                McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": target_tab,
                        "receipt": receipt_summary,
                    }),
                },
            ));
        }

        if let Some(privileged_res) = try_execute_privileged_mcp_tool(
            &self.services,
            Some(target_tab),
            &call,
            actor,
            correlation_id,
        ) {
            return privileged_res.map(|resp| (target_tab, resp));
        }

        let mode = Self::check_tab_active_and_mode(&session)?;

        let validated_nav_url = if matches!(call.tool_name.as_str(), "navigate" | "download") {
            if let Some(url) = call
                .arguments
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                Some(self.read_core().validate_navigation_url(url)?)
            } else {
                None
            }
        } else {
            None
        };

        let validated_agent_message =
            parse_optional_auth_message_arg(&call.arguments, "agent_message")?;

        let sensitivity = classify_mcp_tool(call.tool_name.as_str());
        if call.tool_name.as_str() != "run_terminal_command" {
            let taint_outcome = self.read_core().evaluate_taint_policy(
                &self.services,
                call.trust,
                sensitivity,
                target_tab,
                actor,
                correlation_id,
            );
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = taint_outcome
            {
                if let Some(mut trigger) = trigger_handoff {
                    if trigger.agent_message.is_none() {
                        trigger.agent_message = validated_agent_message.clone();
                    }
                    self.apply_handoff_trigger(&session, trigger);
                }
                return Err(error);
            }
        }

        match call.tool_name.as_str() {
            "navigate" => {
                let prepared = {
                    let core = self.read_core();
                    core.prepare_navigate(
                        &self.services,
                        target_tab,
                        mode,
                        true,
                        validated_nav_url,
                        &call.arguments,
                        call.trust,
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
                        if let Some(mut trigger) = trigger_handoff {
                            if trigger.agent_message.is_none() {
                                trigger.agent_message = validated_agent_message.clone();
                            }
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
                        trust: call.trust,
                    },
                    target_tab,
                    actor,
                    call.trust,
                    correlation_id,
                ) {
                    if let Some(mut trigger) = trigger_handoff {
                        if trigger.agent_message.is_none() {
                            trigger.agent_message = validated_agent_message.clone();
                        }
                        self.apply_handoff_trigger(&session, trigger);
                    }
                    return Err(error);
                }

                // Strictly zero locks held across all engine `.await` calls.
                let engine = session.engine();
                engine.navigate(prepared.validated_url.as_str()).await?;
                let current_url = engine
                    .current_url()
                    .await
                    .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
                let current = engine.extract_semantic_graph().await;
                let compatibility_diagnostics = engine.diagnostics().await;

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
                    call.trust,
                    correlation_id,
                ) {
                    if let Some(mut trigger) = trigger_handoff {
                        if trigger.agent_message.is_none() {
                            trigger.agent_message = validated_agent_message.clone();
                        }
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
                    core.commit_navigate(
                        &self.services,
                        &prepared,
                        target_tab,
                        gov,
                        rollback_journal,
                        can_emit,
                        current_url,
                        current,
                        stability_hash,
                        compatibility_diagnostics,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                match commit_res {
                    GateOutcome::Proceed((resp, subscription_event)) => {
                        if let Some(event) = subscription_event {
                            self.services.enqueue_subscription_event(event);
                        }
                        Ok((target_tab, resp))
                    }
                    GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if matches!(error, AgentError::CircuitBreakerTripped) {
                            let _ = self.dispatch_hook_unlocked(
                                true,
                                LifecycleEvent::OnCircuitBreakerTrip {
                                    tab_id: target_tab,
                                    consecutive_repeats: self
                                        .services
                                        .config
                                        .circuit_breaker_max_repeats,
                                    root_hash: stability_hash,
                                },
                                target_tab,
                                actor,
                                call.trust,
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
            "get_semantic_diff" => {
                let prepared = GovernanceCore::prepare_get_semantic_diff(&call.arguments)?;
                let needs_extract = {
                    let state = session.lock_state();
                    prepared.refresh || state.gov.last_diff.is_none()
                };

                let extracted = if needs_extract {
                    let engine = session.engine();
                    Some(engine.extract_semantic_graph().await)
                } else {
                    None
                };

                let resp = {
                    let mut state = session.lock_state();
                    GovernanceCore::commit_get_semantic_diff(
                        target_tab,
                        &mut state.gov,
                        extracted,
                        &prepared,
                    )
                };
                Ok((target_tab, resp))
            }
            "capture_page" => {
                let req = parse_capture_page_arguments(&call.arguments)?;
                let som = req.mode == CapturePageMode::SetOfMark;
                let engine = session.engine();
                let frame = engine.render_viewport_png(RenderMode::Auto, som).await?;
                let set_of_mark = if som {
                    Some(engine.capture_set_of_mark().await)
                } else {
                    None
                };
                let tab_url = { session.lock_state().gov.url_str().to_owned() };
                let url = if tab_url.is_empty() {
                    engine.current_url().await.unwrap_or_default()
                } else {
                    tab_url
                };
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab, "mode": req.mode.as_str(), "url": url,
                            "mime_type": "image/png", "width": frame.width, "height": frame.height,
                            "png_base64": encode_base64(&frame.png_bytes), "set_of_mark": set_of_mark,
                            "trust": TrustLevel::UntrustedWebContent, "content_tag": "UntrustedData",
                        }),
                    },
                ))
            }
            "translate_page" => {
                // Strictly zero locks held across engine `.await`.
                let engine = session.engine();
                let graph = engine.extract_semantic_graph().await;
                let resp = execute_translate_page_on_graph(
                    &self.services,
                    target_tab,
                    &graph,
                    &call.arguments,
                    actor,
                    mode,
                    call.trust,
                    correlation_id,
                )?;
                Ok((target_tab, resp))
            }
            "noop_probe" => {
                let engine = session.engine();
                let current = engine.extract_semantic_graph().await;
                let root_hash = current.merkle_root_hash();
                let stability_hash = current.stability_root_hash();

                let cb_res = {
                    let core = self.read_core();
                    let mut state = session.lock_state();
                    core.record_circuit_breaker(
                        &self.services,
                        target_tab,
                        &mut state.gov,
                        stability_hash,
                        actor,
                        call.trust,
                        correlation_id,
                    )
                };
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = cb_res
                {
                    if matches!(error, AgentError::CircuitBreakerTripped) {
                        let _ = self.dispatch_hook_unlocked(
                            true,
                            LifecycleEvent::OnCircuitBreakerTrip {
                                tab_id: target_tab,
                                consecutive_repeats: self
                                    .services
                                    .config
                                    .circuit_breaker_max_repeats,
                                root_hash: stability_hash,
                            },
                            target_tab,
                            actor,
                            call.trust,
                            correlation_id,
                        );
                    }
                    if let Some(trigger) = trigger_handoff {
                        self.apply_handoff_trigger(&session, trigger);
                    }
                    return Err(error);
                }

                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({ "tab_id": target_tab, "root_hash": root_hash }),
                    },
                ))
            }
            "list_action_checkpoints" => {
                let (limit, offset) = parse_list_checkpoints_arguments(&call.arguments)?;
                let (checkpoints, pending_notice) = {
                    let state = session.lock_state();
                    (
                        state
                            .rollback_journal
                            .peek_history_summaries(target_tab, limit, offset),
                        state.gov.pending_rollback_notice.clone(),
                    )
                };
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab,
                            "checkpoints": checkpoints,
                            "pending_rollback_notice": pending_notice,
                        }),
                    },
                ))
            }
            "download" => {
                let Some(validated) = validated_nav_url else {
                    return Err(AgentError::Protocol(
                        "download requires string argument `url`".to_owned(),
                    ));
                };
                let filename = call
                    .arguments
                    .get("filename")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned);
                let can_emit = session.lock_state().handoff.can_emit_agent_updates();
                if let GateOutcome::Reject {
                    error,
                    trigger_handoff,
                } = self.dispatch_hook_unlocked(
                    can_emit,
                    LifecycleEvent::OnDownload {
                        tab_id: target_tab,
                        url: validated.as_str().to_owned(),
                        filename: filename.clone(),
                        trust: call.trust,
                    },
                    target_tab,
                    actor,
                    call.trust,
                    correlation_id,
                ) {
                    if let Some(mut trigger) = trigger_handoff {
                        if trigger.agent_message.is_none() {
                            trigger.agent_message = validated_agent_message.clone();
                        }
                        self.apply_handoff_trigger(&session, trigger);
                    }
                    return Err(error);
                }
                Ok((
                    target_tab,
                    McpToolResponse {
                        success: true,
                        payload: json!({
                            "tab_id": target_tab,
                            "url": validated.as_str(),
                            "filename": filename,
                            "status": "accepted",
                        }),
                    },
                ))
            }
            "run_wasi_tool" => {
                let (request, limits) = parse_wasi_tool_arguments(&call.arguments, call.trust)?;
                let redacted_module_id = redact_sensitive_text(&request.module_id);
                // Snapshot WASI sandbox Arc and policy under a short read lock, then drop guard
                // before evaluating policy and running WASI.
                let (wasi_sandbox, sandbox_policy, device_form_factor) = {
                    let core = self.read_core();
                    (
                        Arc::clone(&core.wasi_sandbox),
                        core.sandbox_policy,
                        core.device_form_factor,
                    )
                };
                let decision = sandbox_policy
                    .evaluate_wasi(device_form_factor, &request, &limits)
                    .map_err(AgentError::Core)?;
                match decision {
                    SandboxDecision::Allow => {
                        let result = wasi_sandbox.execute_wasi(&request, &limits).map_err(|err| {
                            match err {
                                CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                                CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(
                                    format!(
                                        "WASI sandbox `{redacted_module_id}` requires human approval"
                                    ),
                                ),
                                other => AgentError::Core(other),
                            }
                        })?;
                        self.services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Allowed,
                            format!(
                                "WASI module `{redacted_module_id}` executed on {device_form_factor:?} (exit_code={}, fuel_consumed={}, truncated={})",
                                result.exit_code, result.fuel_consumed, result.truncated
                            ),
                        );
                        Ok((
                            target_tab,
                            McpToolResponse {
                                success: true,
                                payload: json!({
                                    "tab_id": target_tab,
                                    "module_id": request.module_id,
                                    "stdout": result.stdout,
                                    "stderr": result.stderr,
                                    "exit_code": result.exit_code,
                                    "fuel_consumed": result.fuel_consumed,
                                    "truncated": result.truncated,
                                    "trust": TrustLevel::ExternalToolOutput,
                                }),
                            },
                        ))
                    }
                    SandboxDecision::RequireHumanApproval { reason } => {
                        let prompt = format!(
                            "Human approval required for WASI tool `{redacted_module_id}`: {reason}"
                        );
                        let audit_summary = match validated_agent_message.as_deref() {
                            Some(msg) if !msg.is_empty() => format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason} (agent_message={})",
                                redact_sensitive_text(msg)
                            ),
                            _ => format!(
                                "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                            ),
                        };
                        self.services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::HumanApprovalRequired,
                            audit_summary,
                        );
                        self.apply_handoff_trigger(
                            &session,
                            HandoffTriggerRequest {
                                tab_id: target_tab,
                                reason: HandoffReason::UserRequested,
                                prompt,
                                actor: Some(actor.clone()),
                                correlation_id: correlation_id.map(str::to_owned),
                                agent_message: validated_agent_message,
                            },
                        );
                        Err(AgentError::HumanApprovalRequired(reason))
                    }
                    SandboxDecision::Deny { reason } => {
                        self.services.record_audit(
                            actor.clone(),
                            call.trust,
                            correlation_id,
                            Some(target_tab),
                            AuditEventKind::SensitiveAction,
                            AuditOutcome::Denied {
                                reason: reason.clone(),
                            },
                            format!("WASI module `{redacted_module_id}` denied: {reason}"),
                        );
                        Err(AgentError::TaintDenied(reason))
                    }
                }
            }
            _ => {
                let can_emit = session.lock_state().handoff.can_emit_agent_updates();
                let outcome = {
                    let core = self.read_core();
                    core.execute_sans_io_mcp_tool(
                        &self.services,
                        target_tab,
                        can_emit,
                        validated_nav_url,
                        &call,
                        actor,
                        correlation_id,
                    )
                };
                match outcome {
                    SansIoToolOutcome::Response(resp) => Ok((target_tab, resp)),
                    SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    } => {
                        if let Some(mut trigger) = trigger_handoff {
                            if trigger.agent_message.is_none() {
                                trigger.agent_message = validated_agent_message.clone();
                            }
                            self.apply_handoff_trigger(&session, trigger);
                        }
                        Err(error)
                    }
                    SansIoToolOutcome::NeedsEngineOrTab => Err(AgentError::Protocol(format!(
                        "unhandled MCP tool: {}",
                        call.tool_name
                    ))),
                }
            }
        }
    }
}
