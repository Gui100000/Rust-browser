use browser_core::TabId;
use serde_json::json;
use web_engine::SemanticGraph;

use crate::protocol::{AgentError, McpToolResponse};

use super::super::{
    GovernanceCore, PreparedSemanticDiff, TabGovernanceState, bounded_semantic_diff_json,
    parse_max_diff_nodes, parse_optional_bool,
};

impl GovernanceCore {
    pub(crate) fn prepare_get_semantic_diff(
        arguments: &serde_json::Value,
    ) -> Result<PreparedSemanticDiff, AgentError> {
        let refresh = parse_optional_bool(arguments, "refresh", false)?;
        let max_diff_nodes = parse_max_diff_nodes(arguments)?;
        Ok(PreparedSemanticDiff {
            refresh,
            max_diff_nodes,
        })
    }

    pub(crate) fn commit_get_semantic_diff(
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        extracted: Option<SemanticGraph>,
        prepared: &PreparedSemanticDiff,
    ) -> McpToolResponse {
        if let Some(current) = extracted {
            let diff = tab_state.last_graph.as_deref().map_or_else(
                || SemanticGraph::default().diff(&current),
                |g| g.diff(&current),
            );
            tab_state.last_diff = Some(diff);
            if prepared.refresh {
                tab_state.set_graph(current);
            }
        }
        let tab_url = tab_state
            .last_url
            .clone()
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "about:blank".to_owned());
        let diff = tab_state
            .last_diff
            .clone()
            .unwrap_or_else(|| SemanticGraph::default().diff(&SemanticGraph::default()));
        let (semantic_diff_json, truncated, total_changed_nodes) =
            bounded_semantic_diff_json(&diff, prepared.max_diff_nodes);
        McpToolResponse {
            success: true,
            payload: json!({
                "tab_id": tab_id,
                "url": tab_url,
                "root_hash": diff.current_root_hash,
                "changed": !diff.is_empty(),
                "semantic_diff": semantic_diff_json,
                "truncated": truncated,
                "total_changed_nodes": total_changed_nodes,
            }),
        }
    }
}
