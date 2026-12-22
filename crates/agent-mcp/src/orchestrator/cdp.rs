use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, CoreError, TabId, TrustLevel,
    redact_sensitive_text,
};
use serde_json::Value;
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::governance_core::{
    DEFAULT_MAX_DIFF_NODES, GovernanceCore, PreparedCdpCommand, TabTargetSnapshot,
    bounded_semantic_diff_json, evict_sync_engine_if_rights_blocked, extract_origin,
};
use crate::protocol::jsonrpc_resources::{
    ParsedBrowserResourceUri, build_resources_list, encode_resource_read_content,
    encode_semantic_graph_resource, encode_tabs_resource, parse_browser_resource_uri,
    tab_not_found_err,
};
use crate::protocol::{AgentError, CdpCommand, CdpResponse};

use super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Lists available `browser://` MCP resources for `resources/list`.
    #[must_use]
    pub fn list_mcp_resources(&self) -> Vec<Value> {
        let tabs = self.tab_targets_snapshot();
        build_resources_list(&tabs)
    }

    /// Reads a `browser://` MCP resource URI for `resources/read`, enforcing Zero-Token Sleep.
    ///
    /// Non-secret handoff ticket status resources (`browser://session/handoff/{handoff_id}`)
    /// remain readable during Zero-Token Sleep so callers can inspect active handoff metadata.
    pub fn read_mcp_resource(&mut self, resource_uri: &str) -> Result<Value, AgentError> {
        let parsed = parse_browser_resource_uri(resource_uri)?;
        if let ParsedBrowserResourceUri::HandoffTicket(ref handoff_id) = parsed {
            let payload = self.core.read_handoff_ticket_resource(handoff_id)?;
            return Ok(encode_resource_read_content(resource_uri, payload));
        }
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }
        let payload = match parsed {
            ParsedBrowserResourceUri::HandoffTicket(_) => unreachable!(),
            ParsedBrowserResourceUri::Tabs => {
                let tabs = self.tab_targets_snapshot();
                encode_tabs_resource(&tabs)
            }
            ParsedBrowserResourceUri::TabSemanticGraph(tab_id) => {
                let engine_url = self.engine.current_url().to_owned();
                let tab = self
                    .tabs
                    .get(&tab_id)
                    .ok_or_else(|| tab_not_found_err(tab_id))?;
                let graph = if tab.gov.url_str() == engine_url || tab.gov.last_graph.is_none() {
                    self.engine.extract_semantic_graph()
                } else {
                    tab.gov.graph_or_default()
                };
                encode_semantic_graph_resource(tab_id, &graph)
            }
            ParsedBrowserResourceUri::TabSemanticDiff(tab_id) => {
                let tab = self
                    .tabs
                    .get(&tab_id)
                    .ok_or_else(|| tab_not_found_err(tab_id))?;
                let diff =
                    tab.gov.last_diff.clone().unwrap_or_else(|| {
                        SemanticGraph::default().diff(&tab.gov.graph_or_default())
                    });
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

    /// Returns a point-in-time snapshot of all registered browser tabs for CDP `/json/list`,
    /// `Target.getTargets`, and MCP `resources/list`.
    #[must_use]
    pub fn tab_targets_snapshot(&self) -> Vec<TabTargetSnapshot> {
        let active_id = self.active_tab_id;
        let engine_url = self.engine.current_url();
        self.tabs
            .iter()
            .map(|(&tab_id, tab)| {
                let url = if !tab.gov.url_str().is_empty() {
                    tab.gov.url_str().to_owned()
                } else if tab_id == active_id && !engine_url.is_empty() {
                    engine_url.to_owned()
                } else {
                    "about:blank".to_owned()
                };
                let title = tab
                    .gov
                    .last_graph
                    .as_deref()
                    .map(|g| g.title.clone())
                    .unwrap_or_default();
                TabTargetSnapshot {
                    tab_id,
                    url,
                    title,
                    active: tab_id == active_id,
                }
            })
            .collect()
    }

    fn extract_tab_graph_for_cdp(&self, target_tab: TabId) -> Result<SemanticGraph, AgentError> {
        let engine_url = self.engine.current_url().to_owned();
        let tab = self
            .tabs
            .get(&target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
        if tab.gov.url_str() == engine_url || tab.gov.last_graph.is_none() {
            Ok(self.engine.extract_semantic_graph())
        } else {
            Ok(tab.gov.graph_or_default())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_sync_cdp_navigation(
        &mut self,
        target_tab: TabId,
        command_id: u64,
        method_label: &str,
        expected_url: &str,
        mode: ControlMode,
        can_emit: bool,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<CdpResponse, AgentError> {
        let pre_engine_state = self.engine.capture_engine_state();
        self.sync_outbound_disclosure_header();
        let nav_res = self.engine.navigate(expected_url);
        self.engine.set_outbound_disclosure_header(None);
        nav_res?;
        let current_url = self.engine.current_url().to_owned();
        let loaded_document = self.engine.last_loaded_document();
        if let Err(err) = self.core.enforce_page_rights_after_navigation(
            &self.services,
            target_tab,
            mode,
            expected_url,
            &current_url,
            loaded_document.as_ref(),
            actor,
            trust,
            correlation_id,
        ) {
            let tab_gov = self.tabs.get_mut(&target_tab).map(|t| &mut t.gov);
            evict_sync_engine_if_rights_blocked(&mut self.engine, tab_gov, &err);
            return Err(err);
        }
        let current_graph = self.engine.extract_semantic_graph();
        let stability_hash = current_graph.stability_root_hash();
        let commit_outcome = {
            let tab = self
                .tabs
                .get_mut(&target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(target_tab)))?;
            self.core.commit_cdp_navigation(
                &self.services,
                command_id,
                method_label,
                expected_url,
                mode,
                target_tab,
                &mut tab.gov,
                &mut self.rollback_journal,
                can_emit,
                current_url,
                current_graph,
                stability_hash,
                pre_engine_state,
                actor,
                trust,
                correlation_id,
            )
        };
        let (resp, sub_event) = self.unwrap_gate(commit_outcome)?;
        if let Some(event) = sub_event {
            self.services.enqueue_subscription_event(event);
        }
        Ok(resp)
    }

    pub(super) fn dispatch_cdp_inner(
        &mut self,
        command: CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> Result<CdpResponse, AgentError> {
        if !self.handoff.can_emit_agent_updates() {
            return Err(AgentError::ZeroTokenSleepActive);
        }

        let target_tab = self.resolve_tab_id(command.tab_id)?;
        let can_emit = self.handoff.can_emit_agent_updates();
        let mode = self.current_control_mode();
        let (current_tab_url, tab_history) = self
            .tabs
            .get(&target_tab)
            .map(|t| {
                let u = if t.gov.url_str().is_empty() {
                    self.engine.current_url().to_owned()
                } else {
                    t.gov.url_str().to_owned()
                };
                (u, t.gov.nav_history.clone())
            })
            .unwrap_or_else(|| (self.engine.current_url().to_owned(), Vec::new()));

        let prep_outcome = self.core.prepare_cdp(
            &self.services,
            target_tab,
            mode,
            can_emit,
            &current_tab_url,
            &tab_history,
            &command,
            actor,
            correlation_id,
        );
        let prepared = self.unwrap_gate(prep_outcome)?;

        match prepared {
            PreparedCdpCommand::Navigate {
                command_id,
                validated_url,
                mode,
            } => self.execute_sync_cdp_navigation(
                target_tab,
                command_id,
                "Page.navigate",
                validated_url.as_str(),
                mode,
                can_emit,
                actor,
                command.trust,
                correlation_id,
            ),
            PreparedCdpCommand::Reload {
                command_id,
                validated_url,
                mode,
            } => self.execute_sync_cdp_navigation(
                target_tab,
                command_id,
                "Page.reload",
                validated_url.as_str(),
                mode,
                can_emit,
                actor,
                command.trust,
                correlation_id,
            ),
            PreparedCdpCommand::NavigateToHistoryEntry {
                command_id,
                validated_url,
                mode,
            } => self.execute_sync_cdp_navigation(
                target_tab,
                command_id,
                "Page.navigateToHistoryEntry",
                validated_url.as_str(),
                mode,
                can_emit,
                actor,
                command.trust,
                correlation_id,
            ),
            PreparedCdpCommand::DomainToggle { command_id } => {
                Ok(GovernanceCore::format_cdp_empty(command_id))
            }
            PreparedCdpCommand::CaptureScreenshot {
                command_id,
                include_som,
            } => {
                let frame = self.engine.render_viewport_png(include_som)?;
                Ok(GovernanceCore::format_cdp_screenshot(
                    command_id, target_tab, &frame,
                ))
            }
            PreparedCdpCommand::GetDocument { command_id, depth } => {
                let graph = self.extract_tab_graph_for_cdp(target_tab)?;
                Ok(GovernanceCore::format_cdp_document(
                    command_id, target_tab, &graph, depth,
                ))
            }
            PreparedCdpCommand::QuerySelector {
                command_id,
                node_id,
                selector,
                all,
            } => {
                let graph = self.extract_tab_graph_for_cdp(target_tab)?;
                Ok(GovernanceCore::format_cdp_query_selector(
                    command_id, &graph, node_id, &selector, all,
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
                let output = self.engine.evaluate_script(&expression)?;
                Ok(GovernanceCore::format_cdp_runtime_evaluate(
                    command_id, target_tab, &output,
                ))
            }
            PreparedCdpCommand::RuntimeGetProperties {
                command_id,
                object_id,
            } => {
                let graph = self.extract_tab_graph_for_cdp(target_tab)?;
                Ok(GovernanceCore::format_cdp_runtime_properties(
                    command_id, &object_id, &graph,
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
                Ok(GovernanceCore::format_cdp_empty(command_id))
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
                Ok(GovernanceCore::format_cdp_empty(command_id))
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
                Ok(GovernanceCore::format_cdp_empty(command_id))
            }
            PreparedCdpCommand::GetTargets { command_id } => {
                let tabs = self.tab_targets_snapshot();
                Ok(GovernanceCore::format_cdp_targets(command_id, &tabs))
            }
            PreparedCdpCommand::CreateTarget {
                command_id,
                validated_url,
            } => {
                let next_id = TabId(
                    self.tabs
                        .keys()
                        .map(|t| t.0)
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1),
                );
                self.register_tab(next_id);
                let url_str = validated_url.as_str().to_owned();
                if url_str != "about:blank" {
                    self.sync_outbound_disclosure_header();
                    let nav_res = self.engine.navigate(&url_str);
                    self.engine.set_outbound_disclosure_header(None);
                    nav_res?;
                    let loaded_url = self.engine.current_url().to_owned();
                    let loaded_document = self.engine.last_loaded_document();
                    if let Err(err) = self.core.enforce_page_rights_after_navigation(
                        &self.services,
                        next_id,
                        mode,
                        &url_str,
                        &loaded_url,
                        loaded_document.as_ref(),
                        actor,
                        command.trust,
                        correlation_id,
                    ) {
                        let tab_gov = self.tabs.get_mut(&next_id).map(|t| &mut t.gov);
                        evict_sync_engine_if_rights_blocked(&mut self.engine, tab_gov, &err);
                        return Err(err);
                    }
                    let graph = self.engine.extract_semantic_graph();
                    let origin = extract_origin(&loaded_url);
                    if let Some(tab) = self.tabs.get_mut(&next_id) {
                        let _ = tab.gov.commit_navigation(loaded_url, origin, graph, None);
                    }
                } else if let Some(tab) = self.tabs.get_mut(&next_id) {
                    tab.gov.last_url = Some("about:blank".to_owned());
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
                Ok(GovernanceCore::format_cdp_target_created(
                    command_id, next_id,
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
                Ok(GovernanceCore::format_cdp_target_closed(
                    command_id, close_id,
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
                Ok(GovernanceCore::format_cdp_target_activated(
                    command_id,
                    activate_id,
                ))
            }
            PreparedCdpCommand::SetDiscoverTargets {
                command_id,
                discover,
            } => Ok(GovernanceCore::format_cdp_discover_targets(
                command_id, discover,
            )),
            PreparedCdpCommand::BrowserGetVersion { command_id } => {
                Ok(GovernanceCore::format_cdp_browser_version(command_id))
            }
        }
    }
}
