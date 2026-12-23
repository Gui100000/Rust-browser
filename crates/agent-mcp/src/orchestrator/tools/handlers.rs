use browser_core::{CoreError, ValidatedUrl};
use serde_json::json;
use web_engine::WebEngineBackend;

use crate::governance_core::{
    CapturePageMode, GovernanceCore, build_capture_page_response,
    evict_sync_engine_if_rights_blocked, execute_translate_page_on_graph, map_capture_error,
    parse_capture_page_arguments, parse_list_checkpoints_arguments,
};
use crate::protocol::{AgentError, McpToolResponse};

use super::super::SharedStateOrchestrator;
use super::dispatch::{ToolDispatchContext, attach_agent_msg};

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    pub(super) fn execute_navigate_tool(
        &mut self,
        ctx: &ToolDispatchContext<'_>,
        validated_nav_url: Option<ValidatedUrl>,
    ) -> Result<McpToolResponse, AgentError> {
        let prep_outcome = self.core.prepare_navigate(
            &self.services,
            ctx.target_tab,
            ctx.mode,
            ctx.can_emit,
            validated_nav_url,
            &ctx.call.arguments,
            ctx.call.trust,
            ctx.actor,
            ctx.correlation_id,
        );
        let prepared =
            self.unwrap_gate(attach_agent_msg(prep_outcome, ctx.validated_agent_message))?;

        let cookie_partition = self.resolve_agent_cookie_partition(ctx.target_tab);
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
                .get_mut(&ctx.target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(ctx.target_tab)))?;
            self.core.commit_navigate_with_document(
                &self.services,
                &prepared,
                ctx.target_tab,
                &mut tab.gov,
                &mut self.rollback_journal,
                ctx.can_emit,
                current_url,
                current_graph,
                stability_hash,
                compatibility_diagnostics,
                loaded_document.as_ref(),
                pre_engine_state,
                ctx.actor,
                ctx.call.trust,
                ctx.correlation_id,
            )
        };
        let (resp, subscription_event) = match self.unwrap_gate(commit_outcome) {
            Ok(committed) => committed,
            Err(err) => {
                let tab_gov = self.tabs.get_mut(&ctx.target_tab).map(|t| &mut t.gov);
                evict_sync_engine_if_rights_blocked(&mut self.engine, tab_gov, &err);
                return Err(err);
            }
        };
        if let Some(event) = subscription_event {
            self.services.enqueue_subscription_event(event);
        }
        Ok(resp)
    }

    pub(super) fn execute_get_semantic_diff_tool(
        &mut self,
        ctx: &ToolDispatchContext<'_>,
    ) -> Result<McpToolResponse, AgentError> {
        let prepared = GovernanceCore::prepare_get_semantic_diff(&ctx.call.arguments)?;
        let engine_url = self.engine.current_url().to_owned();
        let tab = self
            .tabs
            .get_mut(&ctx.target_tab)
            .ok_or(AgentError::Core(CoreError::TabNotFound(ctx.target_tab)))?;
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
            ctx.target_tab,
            &mut tab.gov,
            extracted,
            &prepared,
        ))
    }

    pub(super) fn execute_list_action_checkpoints_tool(
        &self,
        ctx: &ToolDispatchContext<'_>,
    ) -> Result<McpToolResponse, AgentError> {
        let (limit, offset) = parse_list_checkpoints_arguments(&ctx.call.arguments)?;
        let checkpoints =
            self.rollback_journal
                .peek_history_summaries(ctx.target_tab, limit, offset);
        let pending_notice = self
            .tabs
            .get(&ctx.target_tab)
            .and_then(|t| t.gov.pending_rollback_notice.as_ref());
        Ok(McpToolResponse {
            success: true,
            payload: json!({
                "tab_id": ctx.target_tab,
                "checkpoints": checkpoints,
                "pending_rollback_notice": pending_notice,
            }),
        })
    }

    pub(super) fn execute_capture_page_tool(
        &mut self,
        ctx: &ToolDispatchContext<'_>,
    ) -> Result<McpToolResponse, AgentError> {
        let req = parse_capture_page_arguments(&ctx.call.arguments)?;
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
                        "capture_page `mode: \"region\"` requires a `region` rectangle".to_owned(),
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
            .get(&ctx.target_tab)
            .map(|t| t.gov.url_str().to_owned())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| self.engine.current_url().to_owned());
        Ok(build_capture_page_response(
            ctx.target_tab,
            req,
            url,
            frame,
            set_of_mark,
        ))
    }

    pub(super) fn execute_translate_page_tool(
        &mut self,
        ctx: &ToolDispatchContext<'_>,
    ) -> Result<McpToolResponse, AgentError> {
        let engine_url = self.engine.current_url().to_owned();
        let graph = {
            let tab = self
                .tabs
                .get(&ctx.target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(ctx.target_tab)))?;
            if tab.gov.url_str() == engine_url || tab.gov.last_graph.is_none() {
                self.engine.extract_semantic_graph()
            } else {
                tab.gov.graph_or_default()
            }
        };
        execute_translate_page_on_graph(
            &self.services,
            ctx.target_tab,
            &graph,
            &ctx.call.arguments,
            ctx.actor,
            ctx.mode,
            ctx.call.trust,
            ctx.correlation_id,
        )
    }

    pub(super) fn execute_noop_probe_tool(
        &mut self,
        ctx: &ToolDispatchContext<'_>,
    ) -> Result<McpToolResponse, AgentError> {
        let engine_url = self.engine.current_url();
        let (root_hash, stability_hash) = {
            let tab = self
                .tabs
                .get(&ctx.target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(ctx.target_tab)))?;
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
                .get_mut(&ctx.target_tab)
                .ok_or(AgentError::Core(CoreError::TabNotFound(ctx.target_tab)))?;
            self.core.record_circuit_breaker(
                &self.services,
                ctx.target_tab,
                &mut tab.gov,
                stability_hash,
                ctx.actor,
                ctx.call.trust,
                ctx.correlation_id,
            )
        };
        self.unwrap_gate(cb_outcome)?;
        Ok(McpToolResponse {
            success: true,
            payload: json!({ "tab_id": ctx.target_tab, "root_hash": root_hash }),
        })
    }
}
