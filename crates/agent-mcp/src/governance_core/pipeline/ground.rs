use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent, RightsDecision,
    TabId, TrustLevel,
};
use file_normalizer::{
    ChannelSelection, DocumentNormalizer, NormalizationHeaders, NormalizationInput,
    NormalizedBundle, ProjectedNormalizedBundle,
};
use web_engine::backend::LoadedDocumentSnapshot;
use web_engine::{CompatibilityDiagnostic, EngineStateSnapshot, SemanticGraph, SetOfMarkOverlay};

use crate::protocol::{AgentError, GroundingRequest, GroundingResponse};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::super::{
    CommittedGroundNav, GateOutcome, GovernanceCore, GovernanceServices, PreparedGround,
    TabGovernanceState, build_page_text_for_normalization, classify_grounding_request,
    extract_origin,
};
use super::rights::record_rights_denied_audit;

impl GovernanceCore {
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
        pre_engine_state: Option<EngineStateSnapshot>,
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
        let pre_snapshot = tab_state
            .commit_navigation_with_hashes(
                current_url.clone(),
                new_origin,
                current_graph,
                diff.current_root_hash,
                stability_hash,
                None,
            )
            .with_engine_state(pre_engine_state);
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
