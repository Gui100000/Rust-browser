use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent, RightsDecision,
    TabId, TrustLevel, ValidatedUrl,
};
use file_normalizer::{DocumentNormalizer, NormalizationInput, NormalizedBundle};
use serde_json::json;
use web_engine::{CompatibilityDiagnostic, SemanticGraph, SetOfMarkOverlay};

use crate::protocol::{
    AgentError, CdpCommand, CdpResponse, GroundingRequest, GroundingResponse, McpToolResponse,
    SubscriptionEvent,
};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::{
    CommittedGroundNav, GateOutcome, GovernanceCore, GovernanceServices, PreparedCdpNavigate,
    PreparedGround, PreparedNavigate, PreparedSemanticDiff, TabGovernanceState,
    bounded_semantic_diff_json, build_page_text_for_normalization, classify_cdp_method,
    classify_grounding_request, extract_origin, parse_max_diff_nodes, parse_optional_bool,
};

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
        if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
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

    /// Commits post-I/O state transitions for an MCP `navigate` call (post-redirect rights check,
    /// `OnDomReady` hook, circuit breaker, rollback checkpoint, and audit). Returns an optional
    /// [`SubscriptionEvent::SemanticDiffAvailable`] for the caller to enqueue into
    /// [`GovernanceServices`] after releasing all `core` and per-tab locks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_navigate(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedNavigate,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<(McpToolResponse, Option<SubscriptionEvent>)> {
        if current_url != prepared.validated_url.as_str()
            && let Err(error) = self.enforce_rights_policy(&current_url, prepared.mode, None)
        {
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
            let stability_hash = current_graph.stability_root_hash();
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
            let pre_snapshot = tab_state.commit_navigation_with_hashes(
                current_url.clone(),
                new_origin,
                current_graph,
                root_hash,
                stability_hash,
                Some(diff.clone()),
            );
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
            let stability_hash = current_graph.stability_root_hash();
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
            let pre_snapshot = tab_state.commit_navigation_with_hashes(
                current_url.clone(),
                new_origin,
                current_graph,
                current_root_hash,
                stability_hash,
                None,
            );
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_cdp(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        command: &CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedCdpNavigate> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }

        let validated_nav_url = if command.method == "Page.navigate" {
            if let Some(url) = command
                .params
                .get("url")
                .and_then(serde_json::Value::as_str)
            {
                match self.validate_navigation_url(url) {
                    Ok(v) => Some(v),
                    Err(error) => {
                        return GateOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let sensitivity = classify_cdp_method(command.method.as_str());
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            command.trust,
            sensitivity,
            tab_id,
            actor,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }

        match command.method.as_str() {
            "Page.navigate" => {
                let Some(validated) = validated_nav_url else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol("Page.navigate requires `url`".to_owned()),
                        trigger_handoff: None,
                    };
                };
                if let Err(error) = self.enforce_rights_policy(validated.as_str(), mode, None) {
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
                        trust: command.trust,
                    },
                    tab_id,
                    actor,
                    command.trust,
                    correlation_id,
                ) {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                GateOutcome::Proceed(PreparedCdpNavigate {
                    command_id: command.id,
                    validated_url: validated,
                    mode,
                })
            }
            other => GateOutcome::Reject {
                error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
                trigger_handoff: None,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_cdp_navigate(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedCdpNavigate,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<CdpResponse> {
        if current_url != prepared.validated_url.as_str()
            && let Err(error) = self.enforce_rights_policy(&current_url, prepared.mode, None)
        {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);
        let root_hash = current_graph.merkle_root_hash();
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.dispatch_hook(
            services,
            can_emit,
            LifecycleEvent::OnDomReady {
                tab_id,
                url: current_url.clone(),
                root_hash,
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
        let stability_hash = current_graph.stability_root_hash();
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
        let pre_snapshot = tab_state.commit_navigation_with_hashes(
            current_url.clone(),
            new_origin,
            current_graph,
            root_hash,
            stability_hash,
            None,
        );
        let _ = rollback_journal.record_checkpoint(
            tab_id,
            action_actor,
            format!("cdp Page.navigate -> {current_url}"),
            current_url.clone(),
            root_hash,
            pre_snapshot,
        );
        services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("cdp Page.navigate to {current_url}"),
        );
        GateOutcome::Proceed(CdpResponse {
            id: prepared.command_id,
            result: json!({
                "frameId": "main",
                "tabId": tab_id,
                "url": current_url,
            }),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_ground(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        request: &GroundingRequest,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedGround> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }
        let validated = match self.validate_navigation_url(&request.url) {
            Ok(v) => v,
            Err(error) => {
                return GateOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        let sensitivity = classify_grounding_request(request);
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_policy(
            services,
            request.trust,
            sensitivity,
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
                trust: request.trust,
            },
            tab_id,
            actor,
            request.trust,
            correlation_id,
        ) {
            return GateOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        GateOutcome::Proceed(PreparedGround {
            validated_url: validated,
            include_set_of_mark: request.include_set_of_mark,
            viewport_width: request.viewport_width,
            viewport_height: request.viewport_height,
            mode,
        })
    }

    /// Normalizes a semantic graph into a [`NormalizedBundle`] outside of any governance or
    /// per-tab state locks.
    pub(crate) fn normalize_graph_for_ground(
        normalizer: &dyn DocumentNormalizer,
        current_url: &str,
        current_graph: &SemanticGraph,
    ) -> Option<NormalizedBundle> {
        build_page_text_for_normalization(current_graph).and_then(|content| {
            normalizer
                .normalize(&NormalizationInput {
                    source_uri: current_url.to_owned(),
                    mime_type: "text/markdown".to_owned(),
                    content,
                })
                .ok()
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_ground_navigation(
        &self,
        services: &GovernanceServices,
        prepared: &PreparedGround,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        mut normalized_bundle: Option<NormalizedBundle>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<CommittedGroundNav> {
        let new_origin = extract_origin(&current_url);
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
        let stability_hash = current_graph.stability_root_hash();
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

        let page_rights = normalized_bundle
            .as_ref()
            .and_then(|bundle| bundle.rights_metadata.as_ref());
        if current_url != prepared.validated_url.as_str() || page_rights.is_some() {
            match self.enforce_rights_policy(&current_url, prepared.mode, page_rights) {
                Ok(decision) => {
                    if decision == RightsDecision::DisallowImageAi
                        && let Some(bundle) = normalized_bundle.as_mut()
                    {
                        bundle.images.clear();
                    }
                }
                Err(error) => {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            }
        }

        let grounding_actor = match actor {
            ActorIdentity::Human => ActionActor::Human,
            ActorIdentity::AutonomousAgent { .. } => ActionActor::AiAgent,
            ActorIdentity::HeadlessGrounding { .. } | ActorIdentity::AnonymousUntrusted => {
                ActionActor::NonAgenticLlm
            }
        };
        let pre_snapshot = tab_state.commit_navigation_with_hashes(
            current_url.clone(),
            new_origin,
            current_graph,
            diff.current_root_hash,
            stability_hash,
            None,
        );
        let _ = rollback_journal.record_checkpoint(
            tab_id,
            grounding_actor,
            format!("ground -> {current_url}"),
            current_url.clone(),
            diff.current_root_hash,
            pre_snapshot,
        );

        GateOutcome::Proceed(CommittedGroundNav {
            current_url,
            diff,
            normalized_bundle,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finalize_ground(
        services: &GovernanceServices,
        tab_id: TabId,
        committed: CommittedGroundNav,
        set_of_mark: Option<SetOfMarkOverlay>,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GroundingResponse {
        services.record_audit(
            actor.clone(),
            trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            format!("grounding navigated to {}", committed.current_url),
        );
        GroundingResponse {
            url: committed.current_url,
            semantic_diff: committed.diff,
            set_of_mark,
            normalized_bundle: committed.normalized_bundle,
            compatibility_diagnostics,
        }
    }
}
