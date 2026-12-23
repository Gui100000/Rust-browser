use browser_core::{TabId, ValidatedUrl};
use serde_json::json;
use web_engine::{AsyncWebEngineBackend, RenderMode, WebEngineFactory};

use crate::governance_core::{
    CapturePageMode, GateOutcome, GovernanceCore, build_capture_page_response,
    evict_async_session_if_rights_blocked, execute_translate_page_on_graph, map_capture_error,
    parse_capture_page_arguments, parse_list_checkpoints_arguments,
};
use crate::protocol::{AgentError, McpToolResponse};

use super::super::{AsyncSharedStateOrchestrator, AsyncTabSession, TabSessionState};
use super::ToolExecContext;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(super) async fn execute_navigate_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
        validated_nav_url: Option<ValidatedUrl>,
        validated_agent_message: Option<&str>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let prepared = core_snapshot.prepare_navigate(
            &self.services,
            ctx.target_tab,
            ctx.mode,
            true,
            validated_nav_url,
            &ctx.call.arguments,
            ctx.call.trust,
            ctx.actor,
            ctx.correlation_id,
        );
        let prepared = match prepared {
            GateOutcome::Proceed(p) => p,
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                if let Some(mut trigger) = trigger_handoff {
                    if trigger.agent_message.is_none() {
                        trigger.agent_message = validated_agent_message.map(str::to_owned);
                    }
                    self.apply_handoff_trigger(session, trigger);
                }
                return Err(error);
            }
        };

        // Strictly zero locks held across all engine `.await` calls.
        let disclosure =
            GovernanceCore::agent_disclosure_for_state(session.lock_state().handoff.state())
                .map(|d| d.disclosure_header_value());
        let engine = session.engine();
        let pre_engine_state = engine.capture_engine_state().await;
        engine.set_outbound_disclosure_header(disclosure).await;
        let nav_res = engine.navigate(prepared.validated_url.as_str()).await;
        engine.set_outbound_disclosure_header(None).await;
        nav_res?;
        let current_url = engine
            .current_url()
            .await
            .unwrap_or_else(|| prepared.validated_url.as_str().to_owned());
        let loaded_document = engine.last_loaded_document().await;
        let current = engine.extract_semantic_graph().await;
        let compatibility_diagnostics = engine.diagnostics().await;
        let stability_hash = current.stability_root_hash();

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let commit_res = {
            let mut state = session.lock_state();
            let can_emit = state.handoff.can_emit_agent_updates();
            let TabSessionState {
                gov,
                rollback_journal,
                ..
            } = &mut *state;
            core_snapshot.commit_navigate_with_document(
                &self.services,
                &prepared,
                ctx.target_tab,
                gov,
                rollback_journal,
                can_emit,
                current_url,
                current,
                stability_hash,
                compatibility_diagnostics,
                loaded_document.as_ref(),
                pre_engine_state,
                ctx.actor,
                ctx.call.trust,
                ctx.correlation_id,
            )
        };
        match commit_res {
            GateOutcome::Proceed((resp, subscription_event)) => {
                self.bump_reconciliation_epoch();
                if let Some(event) = subscription_event {
                    self.services.enqueue_subscription_event(event);
                }
                Ok((ctx.target_tab, resp))
            }
            GateOutcome::Reject {
                error,
                trigger_handoff,
            } => {
                evict_async_session_if_rights_blocked(session, &error).await;
                if matches!(error, AgentError::RightsOptOutBlocked { .. }) {
                    self.bump_reconciliation_epoch();
                }
                if let Some(trigger) = trigger_handoff {
                    self.apply_handoff_trigger(session, trigger);
                }
                Err(error)
            }
        }
    }

    pub(super) async fn execute_get_semantic_diff_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let prepared = GovernanceCore::prepare_get_semantic_diff(&ctx.call.arguments)?;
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
                ctx.target_tab,
                &mut state.gov,
                extracted,
                &prepared,
            )
        };
        Ok((ctx.target_tab, resp))
    }

    pub(super) async fn execute_capture_page_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let req = parse_capture_page_arguments(&ctx.call.arguments)?;
        let engine = session.engine();
        let (frame, set_of_mark) = match req.mode {
            CapturePageMode::Viewport => (
                engine
                    .render_viewport_png_for_size(
                        RenderMode::Auto,
                        req.viewport_width,
                        req.viewport_height,
                        false,
                    )
                    .await?,
                None,
            ),
            CapturePageMode::SetOfMark => {
                let frame = engine
                    .render_viewport_png_for_size(
                        RenderMode::Auto,
                        req.viewport_width,
                        req.viewport_height,
                        true,
                    )
                    .await?;
                let som = engine
                    .capture_set_of_mark_for_size(req.viewport_width, req.viewport_height)
                    .await;
                (frame, Some(som))
            }
            CapturePageMode::Region => {
                let rect = req.region.ok_or_else(|| {
                    AgentError::Protocol(
                        "capture_page `mode: \"region\"` requires a `region` rectangle".to_owned(),
                    )
                })?;
                let frame = engine
                    .render_region_png_for_size(
                        RenderMode::Auto,
                        req.viewport_width,
                        req.viewport_height,
                        rect,
                        false,
                    )
                    .await
                    .map_err(map_capture_error)?;
                (frame, None)
            }
            CapturePageMode::FullPage => {
                let full_height = engine
                    .full_page_height_for_width(req.viewport_width, req.viewport_height)
                    .await;
                let frame = engine
                    .render_viewport_png_for_size(
                        RenderMode::Auto,
                        req.viewport_width,
                        full_height,
                        false,
                    )
                    .await?;
                (frame, None)
            }
        };
        let tab_url = { session.lock_state().gov.url_str().to_owned() };
        let url = if tab_url.is_empty() {
            engine.current_url().await.unwrap_or_default()
        } else {
            tab_url
        };
        Ok((
            ctx.target_tab,
            build_capture_page_response(ctx.target_tab, req, url, frame, set_of_mark),
        ))
    }

    pub(super) async fn execute_translate_page_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        // Strictly zero locks held across engine `.await`.
        let engine = session.engine();
        let graph = engine.extract_semantic_graph().await;
        let resp = execute_translate_page_on_graph(
            &self.services,
            ctx.target_tab,
            &graph,
            &ctx.call.arguments,
            ctx.actor,
            ctx.mode,
            ctx.call.trust,
            ctx.correlation_id,
        )?;
        Ok((ctx.target_tab, resp))
    }

    pub(super) async fn execute_noop_probe_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let engine = session.engine();
        let current = engine.extract_semantic_graph().await;
        let root_hash = current.merkle_root_hash();
        let stability_hash = current.stability_root_hash();

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let cb_res = {
            let mut state = session.lock_state();
            core_snapshot.record_circuit_breaker(
                &self.services,
                ctx.target_tab,
                &mut state.gov,
                stability_hash,
                ctx.actor,
                ctx.call.trust,
                ctx.correlation_id,
            )
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = cb_res
        {
            if let Some(trigger) = trigger_handoff {
                self.apply_handoff_trigger(session, trigger);
            }
            return Err(error);
        }

        Ok((
            ctx.target_tab,
            McpToolResponse {
                success: true,
                payload: json!({ "tab_id": ctx.target_tab, "root_hash": root_hash }),
            },
        ))
    }

    pub(super) fn execute_list_action_checkpoints_tool(
        &self,
        session: &AsyncTabSession<F::Engine>,
        ctx: &ToolExecContext<'_>,
    ) -> Result<(TabId, McpToolResponse), AgentError> {
        let (limit, offset) = parse_list_checkpoints_arguments(&ctx.call.arguments)?;
        let (checkpoints, pending_notice) = {
            let state = session.lock_state();
            (
                state
                    .rollback_journal
                    .peek_history_summaries(ctx.target_tab, limit, offset),
                state.gov.pending_rollback_notice.clone(),
            )
        };
        Ok((
            ctx.target_tab,
            McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": ctx.target_tab,
                    "checkpoints": checkpoints,
                    "pending_rollback_notice": pending_notice,
                }),
            },
        ))
    }
}
