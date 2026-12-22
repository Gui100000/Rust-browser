use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, LifecycleEvent,
    TabId, TrustLevel, ValidatedUrl,
};
use serde_json::{Value, json};
use web_engine::{EngineStateSnapshot, SemanticGraph};

use crate::protocol::{AgentError, CdpCommand, CdpResponse, SubscriptionEvent};
use crate::rollback::{ActionActor, ActionRollbackJournal};

use super::{
    GateOutcome, GovernanceCore, GovernanceServices, TabGovernanceState, classify_cdp_method,
    extract_origin,
};

/// CDP protocol version advertised by `Browser.getVersion` and `/json/version`.
pub const CDP_PROTOCOL_VERSION: &str = "1.3";

/// Maximum bounded byte length accepted for `Input.insertText`.
const MAX_CDP_INSERT_TEXT_BYTES: usize = 64 * 1024;

/// Validated pre-I/O state for a governed CDP command.
pub(crate) enum PreparedCdpCommand {
    /// `Page.navigate` targeting a validated URL.
    Navigate {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.reload` targeting the tab's validated current URL.
    Reload {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.navigateToHistoryEntry` targeting a validated historical URL.
    NavigateToHistoryEntry {
        command_id: u64,
        validated_url: ValidatedUrl,
        mode: ControlMode,
    },
    /// `Page.enable`/`Page.disable`, `DOM.enable`/`DOM.disable`, `Runtime.enable`/`Runtime.disable`.
    DomainToggle { command_id: u64 },
    /// `Page.captureScreenshot` capturing a PNG viewport screenshot.
    CaptureScreenshot { command_id: u64, include_som: bool },
    /// `DOM.getDocument` returning the tab's semantic document representation.
    GetDocument { command_id: u64, depth: Option<i64> },
    /// `DOM.querySelector` or `DOM.querySelectorAll` over the tab's semantic graph.
    QuerySelector {
        command_id: u64,
        node_id: u64,
        selector: String,
        all: bool,
    },
    /// `Runtime.evaluate` evaluating a JavaScript expression.
    RuntimeEvaluate { command_id: u64, expression: String },
    /// `Runtime.callFunctionOn` evaluating a validated JS function declaration with arguments.
    RuntimeCallFunctionOn { command_id: u64, expression: String },
    /// `Runtime.getProperties` inspecting object/node properties.
    RuntimeGetProperties { command_id: u64, object_id: String },
    /// `Input.dispatchMouseEvent` dispatching a governed mouse event.
    InputDispatchMouseEvent {
        command_id: u64,
        event_type: String,
        x: f64,
        y: f64,
    },
    /// `Input.dispatchKeyEvent` dispatching a governed keyboard event.
    InputDispatchKeyEvent {
        command_id: u64,
        event_type: String,
        key: Option<String>,
    },
    /// `Input.insertText` inserting governed text into the active target.
    InputInsertText { command_id: u64, text: String },
    /// `Target.getTargets` enumerating registered browser tabs.
    GetTargets { command_id: u64 },
    /// `Target.createTarget` creating a new browser tab targeting a validated URL.
    CreateTarget {
        command_id: u64,
        validated_url: ValidatedUrl,
    },
    /// `Target.closeTarget` closing a registered browser tab.
    CloseTarget { command_id: u64, target_tab: TabId },
    /// `Target.activateTarget` switching the active browser tab.
    ActivateTarget { command_id: u64, target_tab: TabId },
    /// `Target.setDiscoverTargets` toggling target lifecycle notifications.
    SetDiscoverTargets { command_id: u64, discover: bool },
    /// `Browser.getVersion` returning browser and CDP protocol version metadata.
    BrowserGetVersion { command_id: u64 },
}

fn parse_target_tab_id(params: &Value, method: &str) -> Result<TabId, AgentError> {
    let Some(raw) = params.get("targetId") else {
        return Err(AgentError::Protocol(format!(
            "{method} requires `targetId`"
        )));
    };
    if let Some(id) = raw.as_u64() {
        return Ok(TabId(id));
    }
    if let Some(s) = raw.as_str() {
        let trimmed = s.trim();
        let numeric = trimmed.strip_prefix("tab-").unwrap_or(trimmed);
        if let Ok(id) = numeric.parse::<u64>() {
            return Ok(TabId(id));
        }
    }
    Err(AgentError::Protocol(format!(
        "{method} `targetId` must be a valid tab identifier"
    )))
}

fn build_call_function_expression(
    function_declaration: &str,
    arguments: Option<&Value>,
) -> Result<String, AgentError> {
    let mut encoded_args = Vec::new();
    if let Some(args_val) = arguments {
        let Some(arr) = args_val.as_array() else {
            return Err(AgentError::Protocol(
                "Runtime.callFunctionOn `arguments` must be a JSON array".to_owned(),
            ));
        };
        if arr.len() > 32 {
            return Err(AgentError::Protocol(
                "Runtime.callFunctionOn accepts at most 32 arguments".to_owned(),
            ));
        }
        for arg in arr {
            if let Some(val) = arg.get("value") {
                encoded_args.push(val.to_string());
            } else if let Some(unserializable) =
                arg.get("unserializableValue").and_then(Value::as_str)
            {
                let safe = match unserializable {
                    "NaN" | "Infinity" | "-Infinity" | "-0" => unserializable,
                    _ => "undefined",
                };
                encoded_args.push(safe.to_owned());
            } else {
                encoded_args.push("undefined".to_owned());
            }
        }
    }
    Ok(format!(
        "({function_declaration}).apply(globalThis, [{}])",
        encoded_args.join(",")
    ))
}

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
        tab_history: &[String],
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
            "Page.navigateToHistoryEntry" => {
                let Some(entry_id) = command.params.get("entryId").and_then(Value::as_i64) else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Page.navigateToHistoryEntry requires integer `entryId`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let Some(entry_url) = usize::try_from(entry_id)
                    .ok()
                    .and_then(|idx| tab_history.get(idx))
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(format!(
                            "Page.navigateToHistoryEntry unknown `entryId`: {entry_id}"
                        )),
                        trigger_handoff: None,
                    };
                };
                match self.validate_navigation_url(entry_url) {
                    Ok(v) => Some(v),
                    Err(error) => {
                        return GateOutcome::Reject {
                            error,
                            trigger_handoff: None,
                        };
                    }
                }
            }
            "Target.createTarget" => {
                let raw_url = command
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("about:blank");
                match self.validate_navigation_url(raw_url) {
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
            "Page.navigateToHistoryEntry" => {
                let Some(validated) = validated_nav_url else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Page.navigateToHistoryEntry could not resolve history URL".to_owned(),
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
                GateOutcome::Proceed(PreparedCdpCommand::NavigateToHistoryEntry {
                    command_id: command.id,
                    validated_url: validated,
                    mode,
                })
            }
            "Page.enable" | "Page.disable" | "DOM.enable" | "DOM.disable" | "Runtime.enable"
            | "Runtime.disable" => GateOutcome::Proceed(PreparedCdpCommand::DomainToggle {
                command_id: command.id,
            }),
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
            "DOM.querySelector" | "DOM.querySelectorAll" => {
                let all = command.method == "DOM.querySelectorAll";
                let node_id = match command.params.get("nodeId") {
                    None | Some(Value::Null) => 1,
                    Some(v) => match v.as_u64() {
                        Some(id) => id,
                        None => {
                            return GateOutcome::Reject {
                                error: AgentError::Protocol(format!(
                                    "{} `nodeId` must be a non-negative integer",
                                    command.method
                                )),
                                trigger_handoff: None,
                            };
                        }
                    },
                };
                let Some(selector) = command
                    .params
                    .get("selector")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(format!(
                            "{} requires non-empty string `selector`",
                            command.method
                        )),
                        trigger_handoff: None,
                    };
                };
                GateOutcome::Proceed(PreparedCdpCommand::QuerySelector {
                    command_id: command.id,
                    node_id,
                    selector: selector.to_owned(),
                    all,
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
            "Runtime.callFunctionOn" => {
                let Some(fn_decl) = command
                    .params
                    .get("functionDeclaration")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Runtime.callFunctionOn requires non-empty string `functionDeclaration`"
                                .to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                match build_call_function_expression(fn_decl, command.params.get("arguments")) {
                    Ok(expression) => {
                        GateOutcome::Proceed(PreparedCdpCommand::RuntimeCallFunctionOn {
                            command_id: command.id,
                            expression,
                        })
                    }
                    Err(error) => GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "Runtime.getProperties" => {
                let Some(object_id) = command
                    .params
                    .get("objectId")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Runtime.getProperties requires non-empty string `objectId`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                GateOutcome::Proceed(PreparedCdpCommand::RuntimeGetProperties {
                    command_id: command.id,
                    object_id: object_id.to_owned(),
                })
            }
            "Input.dispatchMouseEvent" => {
                let Some(event_type) =
                    command
                        .params
                        .get("type")
                        .and_then(Value::as_str)
                        .filter(|t| {
                            matches!(
                                *t,
                                "mousePressed" | "mouseReleased" | "mouseMoved" | "mouseWheel"
                            )
                        })
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Input.dispatchMouseEvent requires valid `type`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let (Some(x), Some(y)) = (
                    command
                        .params
                        .get("x")
                        .and_then(Value::as_f64)
                        .filter(|v| v.is_finite()),
                    command
                        .params
                        .get("y")
                        .and_then(Value::as_f64)
                        .filter(|v| v.is_finite()),
                ) else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Input.dispatchMouseEvent requires finite numeric `x` and `y`"
                                .to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                GateOutcome::Proceed(PreparedCdpCommand::InputDispatchMouseEvent {
                    command_id: command.id,
                    event_type: event_type.to_owned(),
                    x,
                    y,
                })
            }
            "Input.dispatchKeyEvent" => {
                let Some(event_type) = command
                    .params
                    .get("type")
                    .and_then(Value::as_str)
                    .filter(|t| matches!(*t, "keyDown" | "keyUp" | "rawKeyDown" | "char"))
                else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Input.dispatchKeyEvent requires valid `type`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                let key = command
                    .params
                    .get("key")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                GateOutcome::Proceed(PreparedCdpCommand::InputDispatchKeyEvent {
                    command_id: command.id,
                    event_type: event_type.to_owned(),
                    key,
                })
            }
            "Input.insertText" => {
                let Some(text) = command.params.get("text").and_then(Value::as_str) else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Input.insertText requires string `text`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                if text.len() > MAX_CDP_INSERT_TEXT_BYTES {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(format!(
                            "Input.insertText `text` exceeds {MAX_CDP_INSERT_TEXT_BYTES} byte limit"
                        )),
                        trigger_handoff: None,
                    };
                }
                GateOutcome::Proceed(PreparedCdpCommand::InputInsertText {
                    command_id: command.id,
                    text: text.to_owned(),
                })
            }
            "Target.getTargets" => GateOutcome::Proceed(PreparedCdpCommand::GetTargets {
                command_id: command.id,
            }),
            "Target.createTarget" => {
                let Some(validated) = validated_nav_url else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Target.createTarget could not resolve a valid URL".to_owned(),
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
                GateOutcome::Proceed(PreparedCdpCommand::CreateTarget {
                    command_id: command.id,
                    validated_url: validated,
                })
            }
            "Target.closeTarget" => {
                match parse_target_tab_id(&command.params, "Target.closeTarget") {
                    Ok(target_tab) => GateOutcome::Proceed(PreparedCdpCommand::CloseTarget {
                        command_id: command.id,
                        target_tab,
                    }),
                    Err(error) => GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "Target.activateTarget" => {
                match parse_target_tab_id(&command.params, "Target.activateTarget") {
                    Ok(target_tab) => GateOutcome::Proceed(PreparedCdpCommand::ActivateTarget {
                        command_id: command.id,
                        target_tab,
                    }),
                    Err(error) => GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    },
                }
            }
            "Target.setDiscoverTargets" => {
                let Some(discover) = command.params.get("discover").and_then(Value::as_bool) else {
                    return GateOutcome::Reject {
                        error: AgentError::Protocol(
                            "Target.setDiscoverTargets requires boolean `discover`".to_owned(),
                        ),
                        trigger_handoff: None,
                    };
                };
                GateOutcome::Proceed(PreparedCdpCommand::SetDiscoverTargets {
                    command_id: command.id,
                    discover,
                })
            }
            "Browser.getVersion" => GateOutcome::Proceed(PreparedCdpCommand::BrowserGetVersion {
                command_id: command.id,
            }),
            other => GateOutcome::Reject {
                error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
                trigger_handoff: None,
            },
        }
    }

    /// Commits post-I/O state transitions for CDP `Page.navigate`, `Page.reload`, or
    /// `Page.navigateToHistoryEntry`, returning an optional [`SubscriptionEvent`] for callers
    /// to enqueue outside `GovernanceCore` / tab-state locks.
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
        pre_engine_state: Option<EngineStateSnapshot>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> GateOutcome<(CdpResponse, Option<SubscriptionEvent>)> {
        if current_url != expected_url
            && let Err(error) = self.enforce_rights_policy(&current_url, mode, None)
        {
            return GateOutcome::Reject {
                error,
                trigger_handoff: None,
            };
        }
        let new_origin = extract_origin(&current_url);
        let diff = tab_state.compute_diff(&new_origin, &current_graph);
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
            format!("cdp {method_label} -> {current_url}"),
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
            format!("cdp {method_label} to {current_url}"),
        );
        GateOutcome::Proceed((
            CdpResponse {
                id: command_id,
                result: json!({
                    "frameId": "main",
                    "tabId": tab_id,
                    "url": current_url,
                }),
            },
            subscription_event,
        ))
    }
}
