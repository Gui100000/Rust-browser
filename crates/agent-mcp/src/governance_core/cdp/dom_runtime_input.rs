use serde_json::Value;

use crate::protocol::{AgentError, CdpCommand};

use super::super::GateOutcome;
use super::PreparedCdpCommand;

/// Maximum bounded byte length accepted for `Input.insertText`.
const MAX_CDP_INSERT_TEXT_BYTES: usize = 64 * 1024;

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

pub(super) fn prepare_dom_command(command: &CdpCommand) -> GateOutcome<PreparedCdpCommand> {
    match command.method.as_str() {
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
        other => GateOutcome::Reject {
            error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
            trigger_handoff: None,
        },
    }
}

pub(super) fn prepare_runtime_command(command: &CdpCommand) -> GateOutcome<PreparedCdpCommand> {
    match command.method.as_str() {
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
                Ok(expression) => GateOutcome::Proceed(PreparedCdpCommand::RuntimeCallFunctionOn {
                    command_id: command.id,
                    expression,
                }),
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
        other => GateOutcome::Reject {
            error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
            trigger_handoff: None,
        },
    }
}

pub(super) fn prepare_input_command(command: &CdpCommand) -> GateOutcome<PreparedCdpCommand> {
    match command.method.as_str() {
        "Input.dispatchMouseEvent" => {
            let Some(event_type) = command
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
                        "Input.dispatchMouseEvent requires finite numeric `x` and `y`".to_owned(),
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
        other => GateOutcome::Reject {
            error: AgentError::Protocol(format!("unsupported CDP method: {other}")),
            trigger_handoff: None,
        },
    }
}
