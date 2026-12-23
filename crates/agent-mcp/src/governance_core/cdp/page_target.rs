use browser_core::{ActorIdentity, ControlMode, LifecycleEvent, TabId, ValidatedUrl};
use serde_json::Value;

use crate::protocol::{AgentError, CdpCommand};

use super::super::{GateOutcome, GovernanceCore, GovernanceServices};
use super::PreparedCdpCommand;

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

pub(super) fn prepare_capture_screenshot(command: &CdpCommand) -> GateOutcome<PreparedCdpCommand> {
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

impl GovernanceCore {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_page_navigation(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        can_emit: bool,
        command: &CdpCommand,
        validated_nav_url: Option<ValidatedUrl>,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<PreparedCdpCommand> {
        let missing_url_message = match command.method.as_str() {
            "Page.navigate" => "Page.navigate requires `url`",
            "Page.reload" => "Page.reload could not resolve a valid tab URL",
            _ => "Page.navigateToHistoryEntry could not resolve history URL",
        };
        let Some(validated) = validated_nav_url else {
            return GateOutcome::Reject {
                error: AgentError::Protocol(missing_url_message.to_owned()),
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
        let prepared = match command.method.as_str() {
            "Page.navigate" => PreparedCdpCommand::Navigate {
                command_id: command.id,
                validated_url: validated,
                mode,
            },
            "Page.reload" => PreparedCdpCommand::Reload {
                command_id: command.id,
                validated_url: validated,
                mode,
            },
            _ => PreparedCdpCommand::NavigateToHistoryEntry {
                command_id: command.id,
                validated_url: validated,
                mode,
            },
        };
        GateOutcome::Proceed(prepared)
    }

    pub(super) fn prepare_target_command(
        &self,
        mode: ControlMode,
        command: &CdpCommand,
        validated_nav_url: Option<ValidatedUrl>,
    ) -> GateOutcome<PreparedCdpCommand> {
        match command.method.as_str() {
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
            other => GateOutcome::Reject {
                error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
                trigger_handoff: None,
            },
        }
    }
}
