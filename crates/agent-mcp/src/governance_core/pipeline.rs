use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode,
    DEFAULT_RIGHTS_USER_AGENT, LifecycleEvent, RightsDecision, RightsMetadata, TabId, TrustLevel,
    ValidatedUrl,
};
use file_normalizer::{
    ChannelSelection, DocumentNormalizer, HtmlNormalizer, NormalizationHeaders, NormalizationInput,
    NormalizedBundle, NormalizerError, ProjectedNormalizedBundle,
};
use serde_json::json;
use web_engine::backend::LoadedDocumentSnapshot;
use web_engine::{CompatibilityDiagnostic, SemanticGraph, SetOfMarkOverlay};

use crate::protocol::{
    AgentError, GroundingRequest, GroundingResponse, McpToolResponse, SubscriptionEvent,
};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::{
    CommittedGroundNav, GateOutcome, GovernanceCore, GovernanceServices, PreparedGround,
    PreparedNavigate, PreparedSemanticDiff, TabGovernanceState, bounded_semantic_diff_json,
    build_page_text_for_normalization, classify_grounding_request, extract_origin,
    parse_max_diff_nodes, parse_optional_bool,
};

fn record_rights_denied_audit(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    trust: TrustLevel,
    correlation_id: Option<&str>,
    url: &str,
    error: &AgentError,
) {
    services.record_audit(
        actor.clone(),
        trust,
        correlation_id,
        Some(tab_id),
        AuditEventKind::Navigation,
        AuditOutcome::Denied {
            reason: error.to_string(),
        },
        format!("rights policy blocked automated navigation to {url}"),
    );
}

impl GovernanceCore {
    /// Extracts page-level [`RightsMetadata`] from a live [`LoadedDocumentSnapshot`] using
    /// HTTP response headers (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`) and HTML `<meta>`
    /// directives.
    pub(crate) fn extract_page_rights_from_snapshot(
        &self,
        snapshot: Option<&LoadedDocumentSnapshot>,
    ) -> Option<RightsMetadata> {
        let snap = snapshot?;
        let input = NormalizationInput {
            source_uri: snap.final_url.clone(),
            mime_type: snap
                .content_type
                .clone()
                .unwrap_or_else(|| "text/html".to_owned()),
            content: snap.raw_html.clone(),
        };
        if let Ok(bundle) = self
            .normalizer
            .normalize_with_headers(&input, &snap.headers)
            && bundle.rights_metadata.is_some()
        {
            return bundle.rights_metadata;
        }
        match HtmlNormalizer.normalize_with_headers(&input, &snap.headers) {
            Ok(bundle) if bundle.rights_metadata.is_some() => bundle.rights_metadata,
            Err(NormalizerError::InvalidSourceUri(_)) => {
                let fallback_input = NormalizationInput {
                    source_uri: "https://local.invalid/".to_owned(),
                    mime_type: "text/html".to_owned(),
                    content: snap.raw_html.clone(),
                };
                HtmlNormalizer
                    .normalize_with_headers(&fallback_input, &snap.headers)
                    .ok()
                    .and_then(|bundle| bundle.rights_metadata)
                    .or_else(|| {
                        let meta = RightsMetadata::from_http_headers(
                            &snap.headers,
                            DEFAULT_RIGHTS_USER_AGENT,
                        );
                        (!meta.is_empty()).then_some(meta)
                    })
            }
            _ => {
                let meta =
                    RightsMetadata::from_http_headers(&snap.headers, DEFAULT_RIGHTS_USER_AGENT);
                (!meta.is_empty()).then_some(meta)
            }
        }
    }

    /// Enforces post-redirect and page-level [`RightsMetadata`] after a navigation completes,
    /// recording a denied [`browser_core::AuditRecord`] whenever automated ingestion is blocked.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enforce_page_rights_after_navigation(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        expected_url: &str,
        current_url: &str,
        loaded_document: Option<&LoadedDocumentSnapshot>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<RightsDecision, AgentError> {
        let page_rights = self.extract_page_rights_from_snapshot(loaded_document);
        if current_url != expected_url || page_rights.is_some() {
            match self.enforce_rights_policy(current_url, mode, page_rights.as_ref()) {
                Ok(decision) => return Ok(decision),
                Err(error) => {
                    record_rights_denied_audit(
                        services,
                        tab_id,
                        actor,
                        trust,
                        correlation_id,
                        current_url,
                        &error,
                    );
                    return Err(error);
                }
            }
        }
        Ok(RightsDecision::Allow)
    }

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
        stability_hash: u64,
        compatibility_diagnostics: Vec<CompatibilityDiagnostic>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<(McpToolResponse, Option<SubscriptionEvent>)> {
        self.commit_navigate_with_document(
            services,
            prepared,
            tab_id,
            tab_state,
            rollback_journal,
            can_emit,
            current_url,
            current_graph,
            stability_hash,
            compatibility_diagnostics,
            None,
            actor,
            trust,
            correlation_id,
        )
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
            record_rights_denied_audit(
                services,
                tab_id,
                actor,
                request.trust,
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
            channel_selection: request.channel_selection,
            include_full_bundle: request.include_full_bundle,
        })
    }

    fn normalize_full_from_snapshot_or_graph(
        normalizer: &dyn DocumentNormalizer,
        current_url: &str,
        current_graph: &SemanticGraph,
        loaded_document: Option<&LoadedDocumentSnapshot>,
    ) -> Option<NormalizedBundle> {
        if let Some(snap) = loaded_document {
            let input = NormalizationInput {
                source_uri: snap.final_url.clone(),
                mime_type: snap
                    .content_type
                    .clone()
                    .unwrap_or_else(|| "text/html".to_owned()),
                content: snap.raw_html.clone(),
            };
            if let Ok(bundle) = normalizer.normalize_with_headers(&input, &snap.headers) {
                return Some(bundle);
            }
        }
        let headers: NormalizationHeaders = loaded_document
            .map(|snap| snap.headers.clone())
            .unwrap_or_default();
        build_page_text_for_normalization(current_graph).and_then(|content| {
            normalizer
                .normalize_with_headers(
                    &NormalizationInput {
                        source_uri: current_url.to_owned(),
                        mime_type: "text/markdown".to_owned(),
                        content,
                    },
                    &headers,
                )
                .ok()
        })
    }

    fn normalize_projected_from_snapshot_or_graph(
        normalizer: &dyn DocumentNormalizer,
        current_url: &str,
        current_graph: &SemanticGraph,
        loaded_document: Option<&LoadedDocumentSnapshot>,
        selection: ChannelSelection,
    ) -> Option<ProjectedNormalizedBundle> {
        if let Some(snap) = loaded_document {
            let input = NormalizationInput {
                source_uri: snap.final_url.clone(),
                mime_type: snap
                    .content_type
                    .clone()
                    .unwrap_or_else(|| "text/html".to_owned()),
                content: snap.raw_html.clone(),
            };
            if let Ok(bundle) =
                normalizer.normalize_projected_with_headers(&input, &snap.headers, selection)
            {
                return Some(bundle);
            }
        }
        let headers: NormalizationHeaders = loaded_document
            .map(|snap| snap.headers.clone())
            .unwrap_or_default();
        build_page_text_for_normalization(current_graph).and_then(|content| {
            normalizer
                .normalize_projected_with_headers(
                    &NormalizationInput {
                        source_uri: current_url.to_owned(),
                        mime_type: "text/markdown".to_owned(),
                        content,
                    },
                    &headers,
                    selection,
                )
                .ok()
        })
    }

    /// Normalizes a live [`LoadedDocumentSnapshot`] (raw HTML + HTTP headers) or falls back to
    /// normalizing the semantic graph as `text/markdown` into a compact
    /// [`ProjectedNormalizedBundle`] using [`ChannelSelection::llm_compact()`] outside of any
    /// governance or per-tab state locks.
    pub(crate) fn normalize_graph_for_ground(
        normalizer: &dyn DocumentNormalizer,
        current_url: &str,
        current_graph: &SemanticGraph,
        loaded_document: Option<&LoadedDocumentSnapshot>,
    ) -> Option<ProjectedNormalizedBundle> {
        Self::normalize_projected_from_snapshot_or_graph(
            normalizer,
            current_url,
            current_graph,
            loaded_document,
            ChannelSelection::llm_compact(),
        )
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
        stability_hash: u64,
        loaded_document: Option<&LoadedDocumentSnapshot>,
        projected_bundle: Option<ProjectedNormalizedBundle>,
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

        let (mut normalized_bundle, mut projected_bundle) = if prepared.include_full_bundle {
            let full = Self::normalize_full_from_snapshot_or_graph(
                &*self.normalizer,
                &current_url,
                &current_graph,
                loaded_document,
            );
            (full, None)
        } else if let Some(selection) = prepared.channel_selection
            && selection != ChannelSelection::llm_compact()
        {
            let custom = Self::normalize_projected_from_snapshot_or_graph(
                &*self.normalizer,
                &current_url,
                &current_graph,
                loaded_document,
                selection,
            );
            (None, custom)
        } else {
            (None, projected_bundle)
        };

        let extracted_page_rights = normalized_bundle
            .as_ref()
            .and_then(|bundle| bundle.rights_metadata.clone())
            .or_else(|| {
                projected_bundle
                    .as_ref()
                    .and_then(|bundle| bundle.rights_metadata.clone())
            })
            .or_else(|| self.extract_page_rights_from_snapshot(loaded_document));
        if current_url != prepared.validated_url.as_str() || extracted_page_rights.is_some() {
            match self.enforce_rights_policy(
                &current_url,
                prepared.mode,
                extracted_page_rights.as_ref(),
            ) {
                Ok(decision) => {
                    if decision == RightsDecision::DisallowImageAi {
                        if let Some(bundle) = normalized_bundle.as_mut() {
                            bundle.images.clear();
                        }
                        if let Some(bundle) = projected_bundle.as_mut()
                            && let Some(images) = bundle.images.as_mut()
                        {
                            images.clear();
                        }
                    }
                }
                Err(error) => {
                    record_rights_denied_audit(
                        services,
                        tab_id,
                        actor,
                        trust,
                        correlation_id,
                        &current_url,
                        &error,
                    );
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
            projected_bundle,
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
            projected_bundle: committed.projected_bundle,
            compatibility_diagnostics,
        }
    }
}
