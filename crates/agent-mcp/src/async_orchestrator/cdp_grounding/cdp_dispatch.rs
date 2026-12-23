use browser_core::{ActorIdentity, AuditEventKind, AuditOutcome, TabId, redact_sensitive_text};
use web_engine::{AsyncWebEngineBackend, RenderMode, WebEngineFactory};

use crate::governance_core::{GateOutcome, GovernanceCore, PreparedCdpCommand};
use crate::protocol::{AgentError, CdpCommand, CdpResponse};

use super::super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    pub(in crate::async_orchestrator) async fn send_cdp_inner(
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

        let core_snapshot = self.read_core().snapshot_for_sans_io();
        let prepared = core_snapshot.prepare_cdp(
            &self.services,
            target_tab,
            mode,
            true,
            &current_tab_url,
            &tab_history,
            &command,
            actor,
            correlation_id,
        );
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
                self.execute_async_cdp_create_target(
                    command_id,
                    validated_url.as_str(),
                    mode,
                    actor,
                    command.trust,
                    correlation_id,
                )
                .await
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
}
