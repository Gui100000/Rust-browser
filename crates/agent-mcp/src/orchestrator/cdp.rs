use browser_core::{ActorIdentity, CoreError};
use serde_json::Value;
use web_engine::{SemanticGraph, WebEngineBackend};

use crate::governance_core::{
    DEFAULT_MAX_DIFF_NODES, GovernanceCore, PreparedCdpCommand, TabTargetSnapshot,
    bounded_semantic_diff_json,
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
        let current_tab_url = self
            .tabs
            .get(&target_tab)
            .map(|t| t.gov.url_str().to_owned())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| self.engine.current_url().to_owned());

        let prep_outcome = self.core.prepare_cdp(
            &self.services,
            target_tab,
            mode,
            can_emit,
            &current_tab_url,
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
            } => {
                self.engine.navigate(validated_url.as_str())?;
                let current_url = self.engine.current_url().to_owned();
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
                        "Page.navigate",
                        validated_url.as_str(),
                        mode,
                        target_tab,
                        &mut tab.gov,
                        &mut self.rollback_journal,
                        can_emit,
                        current_url,
                        current_graph,
                        stability_hash,
                        actor,
                        command.trust,
                        correlation_id,
                    )
                };
                self.unwrap_gate(commit_outcome)
            }
            PreparedCdpCommand::Reload {
                command_id,
                validated_url,
                mode,
            } => {
                self.engine.navigate(validated_url.as_str())?;
                let current_url = self.engine.current_url().to_owned();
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
                        "Page.reload",
                        validated_url.as_str(),
                        mode,
                        target_tab,
                        &mut tab.gov,
                        &mut self.rollback_journal,
                        can_emit,
                        current_url,
                        current_graph,
                        stability_hash,
                        actor,
                        command.trust,
                        correlation_id,
                    )
                };
                self.unwrap_gate(commit_outcome)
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
                Ok(GovernanceCore::format_cdp_document(
                    command_id, target_tab, &graph, depth,
                ))
            }
            PreparedCdpCommand::RuntimeEvaluate {
                command_id,
                expression,
            } => {
                let output = self.engine.evaluate_script(&expression)?;
                Ok(GovernanceCore::format_cdp_runtime_evaluate(
                    command_id, target_tab, &output,
                ))
            }
            PreparedCdpCommand::GetTargets { command_id } => {
                let tabs = self.tab_targets_snapshot();
                Ok(GovernanceCore::format_cdp_targets(command_id, &tabs))
            }
            PreparedCdpCommand::BrowserGetVersion { command_id } => {
                Ok(GovernanceCore::format_cdp_browser_version(command_id))
            }
        }
    }
}
