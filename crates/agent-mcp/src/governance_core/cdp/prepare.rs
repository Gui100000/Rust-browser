use browser_core::{ActionSensitivity, ActorIdentity, ControlMode, TabId, ValidatedUrl};
use serde_json::Value;

use crate::protocol::{AgentError, CdpCommand};

use super::super::{
    GateOutcome, GovernanceCore, GovernanceServices, classify_cdp_method, extract_origin,
};
use super::PreparedCdpCommand;
use super::dom_runtime_input::{
    prepare_dom_command, prepare_input_command, prepare_runtime_command,
};
use super::page_target::prepare_capture_screenshot;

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

        let validated_nav_url =
            match self.resolve_validated_nav_url(command, current_tab_url, tab_history) {
                Ok(url) => url,
                Err(error) => {
                    return GateOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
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
            "Page.navigate" | "Page.reload" | "Page.navigateToHistoryEntry" => self
                .prepare_page_navigation(
                    services,
                    tab_id,
                    mode,
                    can_emit,
                    command,
                    validated_nav_url,
                    actor,
                    correlation_id,
                ),
            "Page.enable" | "Page.disable" | "DOM.enable" | "DOM.disable" | "Runtime.enable"
            | "Runtime.disable" => GateOutcome::Proceed(PreparedCdpCommand::DomainToggle {
                command_id: command.id,
            }),
            "Page.captureScreenshot" => prepare_capture_screenshot(command),
            "DOM.getDocument" | "DOM.querySelector" | "DOM.querySelectorAll" => {
                prepare_dom_command(command)
            }
            "Runtime.evaluate" | "Runtime.callFunctionOn" | "Runtime.getProperties" => {
                prepare_runtime_command(command)
            }
            "Input.dispatchMouseEvent" | "Input.dispatchKeyEvent" | "Input.insertText" => {
                prepare_input_command(command)
            }
            "Target.getTargets"
            | "Target.createTarget"
            | "Target.closeTarget"
            | "Target.activateTarget"
            | "Target.setDiscoverTargets" => {
                self.prepare_target_command(mode, command, validated_nav_url)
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

    fn resolve_validated_nav_url(
        &self,
        command: &CdpCommand,
        current_tab_url: &str,
        tab_history: &[String],
    ) -> Result<Option<ValidatedUrl>, AgentError> {
        match command.method.as_str() {
            "Page.navigate" => {
                if let Some(url) = command.params.get("url").and_then(Value::as_str) {
                    self.validate_navigation_url(url).map(Some)
                } else {
                    Ok(None)
                }
            }
            "Page.reload" => {
                let target_url = if current_tab_url.trim().is_empty() {
                    "about:blank"
                } else {
                    current_tab_url
                };
                self.validate_navigation_url(target_url).map(Some)
            }
            "Page.navigateToHistoryEntry" => {
                let Some(entry_id) = command.params.get("entryId").and_then(Value::as_i64) else {
                    return Err(AgentError::Protocol(
                        "Page.navigateToHistoryEntry requires integer `entryId`".to_owned(),
                    ));
                };
                let Some(entry_url) = usize::try_from(entry_id)
                    .ok()
                    .and_then(|idx| tab_history.get(idx))
                else {
                    return Err(AgentError::Protocol(format!(
                        "Page.navigateToHistoryEntry unknown `entryId`: {entry_id}"
                    )));
                };
                self.validate_navigation_url(entry_url).map(Some)
            }
            "Target.createTarget" => {
                let raw_url = command
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("about:blank");
                self.validate_navigation_url(raw_url).map(Some)
            }
            _ => Ok(None),
        }
    }
}
