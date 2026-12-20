use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, LifecycleEvent, StoragePartitionId, TabId,
    redact_sensitive_text,
};
use web_engine::{AsyncWebEngineBackend, RenderMode, WebEngineFactory};

use crate::governance_core::{
    GateOutcome, GovernanceCore, PreparedCdpCommand, TabTargetSnapshot, extract_origin,
};
use crate::protocol::{AgentError, CdpCommand, CdpResponse, GroundingRequest, GroundingResponse};

use super::{AsyncSharedStateOrchestrator, AsyncTabSession, TabSessionState};

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Lists available `browser://` MCP resources for `resources/list`.
    #[must_use]
    pub fn list_mcp_resources(&self) -> Vec<serde_json::Value> {
        let tabs = self.tab_targets_snapshot();
        crate::protocol::jsonrpc_resources::build_resources_list(&tabs)
    }

    /// Returns `true` if at least one registered tab is permitted to emit agent updates.
    #[must_use]
    pub fn can_emit_any_agent_updates(&self) -> bool {
        let sessions: Vec<Arc<AsyncTabSession<F::Engine>>> = {
            let reg = self.read_registry();
            reg.tabs.values().cloned().collect()
        };
        sessions
            .into_iter()
            .any(|s| s.lock_state().handoff.can_emit_agent_updates())
    }

    /// Asynchronously reads a `browser://` MCP resource URI for `resources/read`, enforcing
    /// Zero-Token Sleep.
    pub async fn read_mcp_resource(
        &self,
        resource_uri: &str,
    ) -> Result<serde_json::Value, AgentError> {
        use crate::governance_core::{DEFAULT_MAX_DIFF_NODES, bounded_semantic_diff_json};
        use crate::protocol::jsonrpc_resources::{
            ParsedBrowserResourceUri, encode_resource_read_content, encode_semantic_graph_resource,
            encode_tabs_resource, parse_browser_resource_uri,
        };
        use web_engine::SemanticGraph;

        let parsed = parse_browser_resource_uri(resource_uri)?;
        let payload = match parsed {
            ParsedBrowserResourceUri::HandoffTicket(handoff_id) => {
                self.read_core().read_handoff_ticket_resource(&handoff_id)?
            }
            ParsedBrowserResourceUri::Tabs => {
                if !self.can_emit_any_agent_updates() {
                    return Err(AgentError::ZeroTokenSleepActive);
                }
                let tabs = self.tab_targets_snapshot();
                encode_tabs_resource(&tabs)
            }
            ParsedBrowserResourceUri::TabSemanticGraph(tab_id) => {
                let session = self.tab_session(tab_id)?;
                let _mode = Self::check_tab_active_and_mode(&session)?;
                let graph = session.engine().extract_semantic_graph().await;
                encode_semantic_graph_resource(tab_id, &graph)
            }
            ParsedBrowserResourceUri::TabSemanticDiff(tab_id) => {
                let session = self.tab_session(tab_id)?;
                let _mode = Self::check_tab_active_and_mode(&session)?;
                let diff = {
                    let state = session.lock_state();
                    state.gov.last_diff.clone().unwrap_or_else(|| {
                        SemanticGraph::default().diff(&state.gov.graph_or_default())
                    })
                };
                let (diff_json, truncated, total_changed_nodes) =
                    bounded_semantic_diff_json(&diff, DEFAULT_MAX_DIFF_NODES);
                serde_json::json!({
                    "tab_id": tab_id,
                    "root_hash": diff.current_root_hash,
                    "changed": !diff.is_empty(),
                    "semantic_diff": diff_json,
                    "truncated": truncated,
                    "total_changed_nodes": total_changed_nodes,
                })
            }
        };
        Ok(encode_resource_read_content(resource_uri, payload))
    }

    /// Returns a point-in-time snapshot of all registered browser tabs for CDP `Target.getTargets`,
    /// `/json/list`, and MCP `resources/list`.
    #[must_use]
    pub fn tab_targets_snapshot(&self) -> Vec<TabTargetSnapshot> {
        let (active_tab_id, sessions) = {
            let reg = self.read_registry();
            (
                reg.active_tab_id,
                reg.tabs
                    .iter()
                    .map(|(&id, s)| (id, Arc::clone(s)))
                    .collect::<Vec<_>>(),
            )
        };
        sessions
            .into_iter()
            .map(|(tab_id, session)| {
                let state = session.lock_state();
                let url = if !state.gov.url_str().is_empty() {
                    state.gov.url_str().to_owned()
                } else {
                    "about:blank".to_owned()
                };
                let title = state
                    .gov
                    .last_graph
                    .as_deref()
                    .map(|g| g.title.clone())
                    .unwrap_or_default();
                TabTargetSnapshot {
                    tab_id,
                    url,
                    title,
                    active: active_tab_id == Some(tab_id),
                }
            })
            .collect()
    }

    pub(super) async fn send_cdp_inner(
        &self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<(TabId, CdpResponse), AgentError> {
        let session = self.resolve_session(command.tab_id)?;
        let target_tab = session.tab_id;
        let mode = Self::check_tab_active_and_mode(&session)?;
        let (saved_url, tab_history) = {
            let state = session.lock_state();
            (
                state.gov.url_str().to_owned(),
                state.gov.nav_history.clone(),
            )
        };
        let current_tab_url = if saved_url.is_empty() {
            session.engine().current_url().await.unwrap_or_default()
        } else {
            saved_url
        };

        let prepared = {
            let core = self.read_core();
            core.prepare_cdp(
                &self.services,
                target_tab,
                mode,
                true,
                &current_tab_url,
                &tab_history,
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

        match prepared {
            PreparedCdpCommand::Navigate {
                command_id,
                validated_url,
                mode,
            } => {
                self.execute_async_cdp_navigation(
                    &session,
                    command_id,
                    "Page.navigate",
                    validated_url.as_str(),
                    mode,
                    actor,
                    command.trust,
                    correlation_id,
                )
                .await
            }
            PreparedCdpCommand::Reload {
                command_id,
                validated_url,
                mode,
            } => {
                self.execute_async_cdp_navigation(
                    &session,
                    command_id,
                    "Page.reload",
                    validated_url.as_str(),
                    mode,
                    actor,
                    command.trust,
                    correlation_id,
                )
                .await
            }
            PreparedCdpCommand::NavigateToHistoryEntry {
                command_id,
                validated_url,
                mode,
            } => {
                self.execute_async_cdp_navigation(
                    &session,
                    command_id,
                    "Page.navigateToHistoryEntry",
                    validated_url.as_str(),
                    mode,
                    actor,
                    command.trust,
                    correlation_id,
                )
                .await
            }
            PreparedCdpCommand::DomainToggle { command_id } => {
                Ok((target_tab, GovernanceCore::format_cdp_empty(command_id)))
            }
            PreparedCdpCommand::CaptureScreenshot {
                command_id,
                include_som,
            } => {
                let engine = session.engine();
                let frame = engine
                    .render_viewport_png(RenderMode::Auto, include_som)
                    .await?;
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_screenshot(command_id, target_tab, &frame),
                ))
            }
            PreparedCdpCommand::GetDocument { command_id, depth } => {
                let engine = session.engine();
                let graph = engine.extract_semantic_graph().await;
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_document(command_id, target_tab, &graph, depth),
                ))
            }
            PreparedCdpCommand::QuerySelector {
                command_id,
                node_id,
                selector,
                all,
            } => {
                let engine = session.engine();
                let graph = engine.extract_semantic_graph().await;
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_query_selector(
                        command_id, &graph, node_id, &selector, all,
                    ),
                ))
            }
            PreparedCdpCommand::RuntimeEvaluate {
                command_id,
                expression,
            }
            | PreparedCdpCommand::RuntimeCallFunctionOn {
                command_id,
                expression,
            } => {
                let engine = session.engine();
                let output = engine.evaluate_script(&expression).await?;
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_runtime_evaluate(command_id, target_tab, &output),
                ))
            }
            PreparedCdpCommand::RuntimeGetProperties {
                command_id,
                object_id,
            } => {
                let engine = session.engine();
                let graph = engine.extract_semantic_graph().await;
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_runtime_properties(command_id, &object_id, &graph),
                ))
            }
            PreparedCdpCommand::InputDispatchMouseEvent {
                command_id,
                event_type,
                x,
                y,
            } => {
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!("cdp Input.dispatchMouseEvent {event_type} at ({x:.1},{y:.1})"),
                );
                Ok((target_tab, GovernanceCore::format_cdp_empty(command_id)))
            }
            PreparedCdpCommand::InputDispatchKeyEvent {
                command_id,
                event_type,
                key,
            } => {
                let key_label = key
                    .as_deref()
                    .map(redact_sensitive_text)
                    .unwrap_or_default();
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!("cdp Input.dispatchKeyEvent {event_type} key={key_label}"),
                );
                Ok((target_tab, GovernanceCore::format_cdp_empty(command_id)))
            }
            PreparedCdpCommand::InputInsertText { command_id, text } => {
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(target_tab),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!("cdp Input.insertText ({} bytes)", text.len()),
                );
                Ok((target_tab, GovernanceCore::format_cdp_empty(command_id)))
            }
            PreparedCdpCommand::GetTargets { command_id } => {
                let tabs = self.tab_targets_snapshot();
                Ok((
                    target_tab,
                    GovernanceCore::format_cdp_targets(command_id, &tabs),
                ))
            }
            PreparedCdpCommand::CreateTarget {
                command_id,
                validated_url,
            } => {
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
                let url_str = validated_url.as_str().to_owned();
                if let Ok(new_session) = self.tab_session(next_id) {
                    if url_str != "about:blank" {
                        let engine = new_session.engine();
                        engine.navigate(&url_str).await?;
                        let loaded_url = engine
                            .current_url()
                            .await
                            .unwrap_or_else(|| url_str.clone());
                        let graph = engine.extract_semantic_graph().await;
                        let origin = extract_origin(&loaded_url);
                        let mut st = new_session.lock_state();
                        let _ = st.gov.commit_navigation(loaded_url, origin, graph, None);
                    } else {
                        new_session.lock_state().gov.last_url = Some("about:blank".to_owned());
                    }
                }
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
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
            PreparedCdpCommand::CloseTarget {
                command_id,
                target_tab: close_id,
            } => {
                self.close_tab(close_id)?;
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(close_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!("cdp Target.closeTarget tab {}", close_id.0),
                );
                Ok((
                    close_id,
                    GovernanceCore::format_cdp_target_closed(command_id, close_id),
                ))
            }
            PreparedCdpCommand::ActivateTarget {
                command_id,
                target_tab: activate_id,
            } => {
                self.set_active_tab(activate_id)?;
                self.services.record_audit(
                    actor.clone(),
                    command.trust,
                    correlation_id,
                    Some(activate_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!("cdp Target.activateTarget tab {}", activate_id.0),
                );
                Ok((
                    activate_id,
                    GovernanceCore::format_cdp_target_activated(command_id, activate_id),
                ))
            }
            PreparedCdpCommand::SetDiscoverTargets {
                command_id,
                discover,
            } => Ok((
                target_tab,
                GovernanceCore::format_cdp_discover_targets(command_id, discover),
            )),
            PreparedCdpCommand::BrowserGetVersion { command_id } => Ok((
                target_tab,
                GovernanceCore::format_cdp_browser_version(command_id),
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_async_cdp_navigation(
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
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook_unlocked(
            true,
            LifecycleEvent::OnNavigate {
                tab_id: target_tab,
                url: target_url.to_owned(),
                trust,
            },
            target_tab,
            actor,
            trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(session, trigger);
            }
            return Err(error);
        }

        let engine = session.engine();
        engine.navigate(target_url).await?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| target_url.to_owned());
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
            trust,
            correlation_id,
        ) {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(session, trigger);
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
            core.commit_cdp_navigation(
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
                actor,
                trust,
                correlation_id,
            )
        };
        match commit_res {
            GateOutcome::Proceed((resp, sub_event)) => {
                if let Some(event) = sub_event {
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
                            consecutive_repeats: self.services.config.circuit_breaker_max_repeats,
                            root_hash: stability_hash,
                        },
                        target_tab,
                        actor,
                        trust,
                        correlation_id,
                    );
                }
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(session, trigger);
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
                stability_hash,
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

        let set_of_mark = if prepared.include_set_of_mark {
            Some(
                engine
                    .capture_set_of_mark_for_size(prepared.viewport_width, prepared.viewport_height)
                    .await,
            )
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
