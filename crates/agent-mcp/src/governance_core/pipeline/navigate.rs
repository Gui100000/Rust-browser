use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent,
    TabId, TrustLevel, ValidatedUrl,
};
use serde_json::json;
use web_engine::backend::LoadedDocumentSnapshot;
use web_engine::{CompatibilityDiagnostic, EngineStateSnapshot, SemanticGraph};

use crate::protocol::{AgentError, McpToolResponse, SubscriptionEvent};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, PreparedNavigate, TabGovernanceState,
    bounded_semantic_diff_json, extract_origin, parse_max_diff_nodes, parse_optional_bool,
};
use super::rights::record_rights_denied_audit;

impl GovernanceCore {
    /// Evaluates pre-I/O checks for an MCP `navigate` call (URL validation, rights check,
    /// `OnNavigate` hook). Caller must already have checked Zero-Token Sleep and taint policy.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_navigate(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        validated_nav_url: Option<ValidatedUrl>,
        arguments: &serde_json::Value,
        trust: TrustLevel,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedNavigate> {
        let validated = match validated_nav_url {
            Some(v) => v,
            None => {
                return GateOutcome::Reject {
                    error: AgentError::Protocol(
                        "navigate requires string argument `url`".to_owned(),
                    ),
                    trigger_handoff: None,
                };
            }
        };
        let include_diff = match parse_optional_bool(
            arguments,
            "include_diff",
            services.config.incremental_semantic_diff,
        ) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let max_diff_nodes = match parse_max_diff_nodes(arguments) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let origin = {
            let extracted = extract_origin(validated.as_str());
            if extracted.is_empty() {
                "about:blank".to_owned()
            } else {
                extracted
            }
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_and_pre_auth(
            services,
            &origin,
            "navigate",
            ActionSensitivity::Navigation,
            trust,
            tab_id,
            actor,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
            record_rights_denied_audit(
                services,
                tab_id,
                actor,
                trust,
                correlation_id,
                validated.as_str(),
                &error,
            );
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnNavigate {
                tab_id,
                url: validated.as_str().to_owned(),
                trust,
            },
            tab_id,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        GateOutcome::Proceed(PreparedNavigate {
            validated_url: validated,
            include_diff,
            max_diff_nodes,
            mode,
        })
    }

    /// Commits post-I/O state transitions for an MCP `navigate` call with an optional live
    /// [`LoadedDocumentSnapshot`] for page-level HTTP header and HTML `<meta>` rights checks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_navigate_with_document(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedNavigate,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        stability_hash: u64,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        loaded_document: Option<&LoadedDocumentSnapshot>,
        pre_engine_state: Option<EngineStateSnapshot>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<(McpToolResponse, Option<SubscriptionEvent>)> {
        if let Err(error) = self.enforce_page_rights_after_navigation(
            services,
            tab_id,
            prepared.mode,
            prepared.validated_url.as_str(),
            &current_url,
            loaded_document,
            actor,
            trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);

        if prepared.include_diff {
            let diff = tab_state.compute_diff(&new_origin, &current_graph);
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.dispatch_hook(
                services,
                can_emit,
                LifecycleEvent::OnDomReady {
                    tab_id,
                    url: current_url.clone(),
                    root_hash: diff.current_root_hash,
                },
                tab_id,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.record_circuit_breaker(
                services,
                tab_id,
                tab_state,
                stability_hash,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            let (semantic_diff_json, truncated, total_changed_nodes) =
                bounded_semantic_diff_json(&diff, prepared.max_diff_nodes);
            let root_hash = diff.current_root_hash;
            let changed = !diff.is_empty();
            let action_actor = ActionActor::from_actor_and_mode(actor, prepared.mode);
            let pre_snapshot = tab_state
                .commit_navigation_with_hashes(
                    current_url.clone(),
                    new_origin,
                    current_graph,
                    root_hash,
                    stability_hash,
                    Some(diff.clone()),
                )
                .with_engine_state(pre_engine_state);
            let _ = rollback_journal.record_checkpoint(
                tab_id,
                action_actor,
                format!("mcp navigate -> {current_url}"),
                current_url.clone(),
                root_hash,
                pre_snapshot,
            );
            let subscription_event =
                can_emit.then_some(SubscriptionEvent::SemanticDiffAvailable { tab_id, diff });
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("mcp navigated to {current_url}"),
            );
            GateOutcome::Proceed((
                McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": tab_id,
                        "url": current_url,
                        "root_hash": root_hash,
                        "changed": changed,
                        "semantic_diff": semantic_diff_json,
                        "truncated": truncated,
                        "total_changed_nodes": total_changed_nodes,
                        "compatibility_diagnostics": compatibility_diagnostics,
                    }),
                },
                subscription_event,
            ))
        } else {
            let (current_root_hash, changed) =
                tab_state.compute_root_hash_change(&new_origin, &current_graph);
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.dispatch_hook(
                services,
                can_emit,
                LifecycleEvent::OnDomReady {
                    tab_id,
                    url: current_url.clone(),
                    root_hash: current_root_hash,
                },
                tab_id,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            if let GateOutcome::Reject {
                error,
                trigger_handoff,
            } = self.record_circuit_breaker(
                services,
                tab_id,
                tab_state,
                stability_hash,
                actor,
                trust,
                correlation_id,
            ) {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff,
                };
            }
            let action_actor = ActionActor::from_actor_and_mode(actor, prepared.mode);
            let pre_snapshot = tab_state
                .commit_navigation_with_hashes(
                    current_url.clone(),
                    new_origin,
                    current_graph,
                    current_root_hash,
                    stability_hash,
                    None,
                )
                .with_engine_state(pre_engine_state);
            let _ = rollback_journal.record_checkpoint(
                tab_id,
                action_actor,
                format!("mcp navigate -> {current_url}"),
                current_url.clone(),
                current_root_hash,
                pre_snapshot,
            );
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::Navigation,
                AuditOutcome::Allowed,
                format!("mcp navigated to {current_url}"),
            );
            GateOutcome::Proceed((
                McpToolResponse {
                    success: true,
                    payload: json!({
                        "tab_id": tab_id,
                        "url": current_url,
                        "root_hash": current_root_hash,
                        "changed": changed,
                        "compatibility_diagnostics": compatibility_diagnostics,
                    }),
                },
                None,
            ))
        }
    }
}
