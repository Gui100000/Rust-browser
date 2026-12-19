use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent,
    TabId, TrustLevel, redact_sensitive_text,
};
use serde_json::{Value, json};
use web_engine::{RenderedFrame, SemanticGraph};

use crate::protocol::{AgentError, CdpCommand, CdpResponse};
use crate::rollback::{ActionActor, ActionRollbackJournal};
use crate::wasi_runtime::encode_base64;

use super::{
    GateOutcome, GovernanceCore, GovernanceServices, PreparedCdpCommand, TabGovernanceState,
    TabTargetSnapshot, classify_cdp_method, extract_origin,
};

/// CDP protocol version advertised by `Browser.getVersion` and `/json/version`.
pub const CDP_PROTOCOL_VERSION: &str = "1.3";

impl GovernanceCore {
    /// Evaluates pre-I/O governance gates (Zero-Token Sleep, URL validation, taint firewall,
    /// rights policy, and `OnNavigate` lifecycle hook) for all supported CDP commands.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_cdp(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        current_tab_url: &str,
        command: &CdpCommand,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedCdpCommand> {
        if !can_emit {
            return GateOutcome::Reject {
                error: AgentError::ZeroTokenSleepActive,
                trigger_handoff: None,
            };
        }

        let validated_nav_url = match command.method.as_str() {
            "Page.navigate" => {
                if let Some(url) = command.params.get("url").and_then(Value::as_str) {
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
            }
            "Page.reload" => {
                let target_url = if current_tab_url.trim().is_empty() {
                    "about:blank"
                } else {
                    current_tab_url
                };
                match self.validate_navigation_url(target_url) {
                    Ok(v) => Some(v),
                    Err(error) => {
                        return GateOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                }
            }
            _ => None,
        };

        let sensitivity = classify_cdp_method(command.method.as_str());
        let gate_outcome = if sensitivity == ActionSensitivity::ReadOnly {
            self.evaluate_taint_policy(
                services,
                command.trust,
                sensitivity,
                tab_id,
                actor,
                correlation_id,
            )
        } else {
            let origin = match validated_nav_url.as_ref() {
                Some(validated) => {
                    let extracted = extract_origin(validated.as_str());
                    if extracted.is_empty() {
                        "about:blank".to_owned()
                    } else {
                        extracted
                    }
                }
                None => {
                    let extracted = extract_origin(current_tab_url);
                    if extracted.is_empty() {
                        "about:blank".to_owned()
                    } else {
                        extracted
                    }
                }
            };
            self.evaluate_taint_and_pre_auth(
                services,
                &origin,
                command.method.as_str(),
                sensitivity,
                command.trust,
                tab_id,
                actor,
                correlation_id,
            )
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = gate_outcome
        {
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
                GateOutcome::Proceed(PreparedCdpCommand::Navigate {
                    command_id: command.id,
                    validated_url: validated,
                    mode,
                })
            }
            "Page.reload" => {
                let Some(validated) = validated_nav_url else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Page.reload could not resolve a valid tab URL".to_owned(),
                        ),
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
                GateOutcome::Proceed(PreparedCdpCommand::Reload {
                    command_id: command.id,
                    validated_url: validated,
                    mode,
                })
            }
            "Page.captureScreenshot" => {
                let include_som = command
                    .params
                    .get("includeSetOfMark")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                GateOutcome::Proceed(PreparedCdpCommand::CaptureScreenshot {
                    command_id: command.id,
                    include_som,
                })
            }
            "DOM.getDocument" => {
                let depth = match command.params.get("depth") {
                    None | Some(Value::Null) => None,
                    Some(v) => match v.as_i64() {
                        Some(d) => Some(d),
                        None => {
                            return GateOutcome::Reject {
                                error: AgentError::Protocol(
                                    "DOM.getDocument `depth` must be an integer".to_owned(),
                                ),
                                trigger_handoff: None,
                            };
                        }
                    },
                };
                GateOutcome::Proceed(PreparedCdpCommand::GetDocument {
                    command_id: command.id,
                    depth,
                })
            }
            "Runtime.evaluate" => {
                let Some(expression) = command
                    .params
                    .get("expression")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Runtime.evaluate requires non-empty string `expression`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                GateOutcome::Proceed(PreparedCdpCommand::RuntimeEvaluate {
                    command_id: command.id,
                    expression: expression.to_owned(),
                })
            }
            "Target.getTargets" => GateOutcome::Proceed(PreparedCdpCommand::GetTargets {
                command_id: command.id,
            }),
            "Browser.getVersion" => GateOutcome::Proceed(PreparedCdpCommand::BrowserGetVersion {
                command_id: command.id,
            }),
            other => GateOutcome::Reject {
                error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
                trigger_handoff: None,
            },
        }
    }

    /// Commits post-I/O state transitions for CDP `Page.navigate` or `Page.reload`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_cdp_navigation(
        &self,
        services: &GovernanceServices,
        command_id: u64,
        method_label: &str,
        expected_url: &str,
        mode: ControlMode,
        tab_id: TabId,
        tab_state: &mut TabGovernanceState,
        rollback_journal: &mut ActionRollbackJournal,
        can_emit: bool,
        current_url: String,
        current_graph: SemanticGraph,
        stability_hash: u64,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<CdpResponse> {
        if current_url != expected_url
            && let Err(error) = self.enforce_rights_policy(&current_url, mode, None)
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
        let action_actor = ActionActor::from_actor_and_mode(actor, mode);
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
            format!("cdp {method_label} -> {current_url}"),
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
            format!("cdp {method_label} to {current_url}"),
        );
        GateOutcome::Proceed(CdpResponse {
            id: command_id,
            result: json!({
                "frameId": "main",
                "tabId": tab_id,
                "url": current_url,
            }),
        })
    }

    /// Formats a CDP `Page.captureScreenshot` response from a rendered PNG frame.
    pub(crate) fn format_cdp_screenshot(
        command_id: u64,
        tab_id: TabId,
        frame: &RenderedFrame,
    ) -> CdpResponse {
        let encoded = encode_base64(&frame.png_bytes);
        CdpResponse {
            id: command_id,
            result: json!({
                "data": encoded,
                "format": "png",
                "width": frame.width,
                "height": frame.height,
                "tabId": tab_id,
            }),
        }
    }

    /// Formats a CDP `DOM.getDocument` response from a tab's [`SemanticGraph`].
    pub(crate) fn format_cdp_document(
        command_id: u64,
        tab_id: TabId,
        graph: &SemanticGraph,
        depth: Option<i64>,
    ) -> CdpResponse {
        let max_nodes: usize = match depth {
            Some(0) => 0,
            Some(d) if d > 0 => usize::try_from(d).unwrap_or(64).saturating_mul(32).min(512),
            _ => 256,
        };
        let children: Vec<Value> = graph
            .nodes
            .values()
            .take(max_nodes)
            .map(|node| {
                json!({
                    "nodeId": node.id.0,
                    "nodeType": 1,
                    "nodeName": format!("{:?}", node.role),
                    "nodeValue": redact_sensitive_text(&node.text),
                    "childNodeCount": node.children.len(),
                })
            })
            .collect();
        CdpResponse {
            id: command_id,
            result: json!({
                "root": {
                    "nodeId": 1,
                    "backendNodeId": 1,
                    "nodeType": 9,
                    "nodeName": "#document",
                    "documentURL": redact_sensitive_text(&graph.url),
                    "title": redact_sensitive_text(&graph.title),
                    "tabId": tab_id,
                    "merkleRootHash": graph.merkle_root_hash(),
                    "childNodeCount": graph.nodes.len(),
                    "children": children,
                }
            }),
        }
    }

    /// Formats a CDP `Runtime.evaluate` response with secret-redacted output.
    pub(crate) fn format_cdp_runtime_evaluate(
        command_id: u64,
        tab_id: TabId,
        output: &str,
    ) -> CdpResponse {
        CdpResponse {
            id: command_id,
            result: json!({
                "tabId": tab_id,
                "result": {
                    "type": "string",
                    "value": redact_sensitive_text(output),
                }
            }),
        }
    }

    /// Formats a CDP `Target.getTargets` response from registered tab snapshots.
    pub(crate) fn format_cdp_targets(command_id: u64, tabs: &[TabTargetSnapshot]) -> CdpResponse {
        let target_infos: Vec<Value> = tabs
            .iter()
            .map(|tab| {
                json!({
                    "targetId": format!("tab-{}", tab.tab_id.0),
                    "tabId": tab.tab_id.0,
                    "type": "page",
                    "title": redact_sensitive_text(&tab.title),
                    "url": redact_sensitive_text(&tab.url),
                    "attached": tab.active,
                })
            })
            .collect();
        CdpResponse {
            id: command_id,
            result: json!({ "targetInfos": target_infos }),
        }
    }

    /// Formats a CDP `Browser.getVersion` response.
    pub(crate) fn format_cdp_browser_version(command_id: u64) -> CdpResponse {
        let pkg_version = env!("CARGO_PKG_VERSION");
        CdpResponse {
            id: command_id,
            result: json!({
                "protocolVersion": CDP_PROTOCOL_VERSION,
                "product": format!("Rust-Browser/{pkg_version}"),
                "revision": pkg_version,
                "userAgent": format!("Rust-Browser/{pkg_version}"),
                "jsVersion": "boa",
            }),
        }
    }
}
