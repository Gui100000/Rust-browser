use std::sync::Arc;

use web_engine::{AsyncWebEngineBackend, WebEngineFactory};

use crate::governance_core::TabTargetSnapshot;
use crate::protocol::AgentError;

use super::super::{AsyncSharedStateOrchestrator, AsyncTabSession};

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
}
