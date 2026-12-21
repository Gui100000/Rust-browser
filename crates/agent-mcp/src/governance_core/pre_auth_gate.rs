use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, ByokProviderRef, CoreError,
    DeviceFormFactor, HandoffReason, LlmProviderId, PreAuthorizationDecision, SandboxDecision,
    SandboxExecutionPolicy, TabId, TaintDecision, TrustLevel, ValidatedUrl, VaultAccessOutcome,
    WasiResourceLimits, WasiSandbox, redact_sensitive_text,
};
use serde_json::json;

use crate::protocol::{AgentError, McpToolCall, McpToolResponse};

use super::{
    GateOutcome, GovernanceCore, GovernanceServices, HandoffTriggerRequest, SansIoToolOutcome,
    clamp_wasi_limits_to_host, extract_origin, parse_wasi_tool_arguments,
};

impl GovernanceCore {
    fn actor_scope_label(actor: &ActorIdentity) -> Option<&str> {
        match actor {
            ActorIdentity::Human => Some("human"),
            ActorIdentity::AutonomousAgent { agent_id } => Some(agent_id.as_str()),
            ActorIdentity::HeadlessGrounding { client_id } => Some(client_id.as_str()),
            ActorIdentity::AnonymousUntrusted => None,
        }
    }

    const fn handoff_reason_for_sensitivity(sensitivity: ActionSensitivity) -> HandoffReason {
        match sensitivity {
            ActionSensitivity::PaymentOrDestructive => HandoffReason::PaymentConfirmation,
            ActionSensitivity::CredentialAccess => HandoffReason::TwoFactorAuth,
            ActionSensitivity::ReadOnly
            | ActionSensitivity::Navigation
            | ActionSensitivity::FormSubmission
            | ActionSensitivity::LocalFileUpload => HandoffReason::UserRequested,
        }
    }

    /// Returns `true` for MCP tools whose mutating taint + pre-authorization gate is evaluated
    /// inside their dedicated dispatch path (after argument/URL parsing) rather than the generic
    /// pre-dispatch taint check.
    pub(crate) fn defers_taint_to_pre_auth_gate(tool_name: &str) -> bool {
        matches!(
            tool_name,
            "navigate"
                | "download"
                | "request_byok_credential"
                | "use_byok_key"
                | "run_terminal_command"
        )
    }

    /// Evaluates [`browser_core::PreAuthorizationStore`] for a mutating action, recording
    /// `grant_id` and `remaining_uses` in [`browser_core::AuditSink`] on allow, failing closed on
    /// untrusted web content or risk ceiling violations, and triggering
    /// [`browser_core::HandoffState::WaitingForHuman`] via [`HandoffTriggerRequest`] when human
    /// approval is required.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_pre_authorization(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if trust == TrustLevel::UntrustedWebContent {
            let reason =
                "untrusted web content cannot match or consume pre-authorization grants".to_owned();
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre-authorization denied for {action_kind} on {origin}: {reason}"),
            );
            return GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }

        let actor_label = Self::actor_scope_label(actor);
        let session_id = services.active_session_id();
        let decision = match services.pre_auth_store.evaluate_and_consume(
            origin,
            action_kind,
            sensitivity,
            trust,
            actor_label,
            session_id.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => {
                return GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };

        match decision {
            PreAuthorizationDecision::Allowed {
                grant_id,
                remaining_uses,
            } => {
                let remaining_desc =
                    remaining_uses.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "pre-authorization allowed {action_kind} on {origin} (grant_id={grant_id}, remaining_uses={remaining_desc})"
                    ),
                );
                GateOutcome::Proceed(())
            }
            PreAuthorizationDecision::Denied { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre-authorization denied {action_kind} on {origin}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            PreAuthorizationDecision::RequiresHumanApproval { assessment } => {
                if matches!(trust, TrustLevel::UserDirect | TrustLevel::TrustedSystem) {
                    return GateOutcome::Proceed(());
                }
                let reason = format!(
                    "human approval required for `{action_kind}` on `{origin}` (risk={}, score={})",
                    assessment.level, assessment.score
                );
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::HumanApprovalRequired,
                    reason.clone(),
                );
                GateOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason.clone()),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: Self::handoff_reason_for_sensitivity(sensitivity),
                        prompt: reason,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message: None,
                        pending_terminal: None,
                    }),
                }
            }
        }
    }

    /// Evaluates [`browser_core::PreAuthorizationStore`] in read-only mode without consuming finite
    /// grants or recording [`AuditOutcome::Allowed`]. Records [`AuditOutcome::Denied`] and returns
    /// [`AgentError::TaintDenied`] only on [`TrustLevel::UntrustedWebContent`] or
    /// [`PreAuthorizationDecision::Denied`]; otherwise returns [`GateOutcome::Proceed(())`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_pre_authorization_policy(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        if trust == TrustLevel::UntrustedWebContent {
            let reason =
                "untrusted web content cannot match or consume pre-authorization grants".to_owned();
            services.record_audit(
                actor.clone(),
                trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!("pre-authorization denied for {action_kind} on {origin}: {reason}"),
            );
            return GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            };
        }

        let actor_label = Self::actor_scope_label(actor);
        let session_id = services.active_session_id();
        let decision = match services.pre_auth_store.evaluate_without_consuming(
            origin,
            action_kind,
            sensitivity,
            trust,
            actor_label,
            session_id.as_deref(),
        ) {
            Ok(d) => d,
            Err(err) => {
                return GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };

        match decision {
            PreAuthorizationDecision::Denied { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("pre-authorization denied {action_kind} on {origin}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            PreAuthorizationDecision::Allowed { .. }
            | PreAuthorizationDecision::RequiresHumanApproval { .. } => GateOutcome::Proceed(()),
        }
    }

    /// Runs [`browser_core::TaintFirewall`] first and then the mandatory
    /// [`browser_core::PreAuthorizationStore`] gate for mutating actions.
    /// `TaintDecision::Deny` and `TrustLevel::UntrustedWebContent` always fail closed without
    /// ever consulting or consuming a pre-authorization grant.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_taint_and_pre_auth(
        &self,
        services: &GovernanceServices,
        origin: &str,
        action_kind: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        match self.taint_firewall.evaluate(trust, sensitivity) {
            TaintDecision::Allow => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Allowed,
                    format!("taint firewall allowed {sensitivity:?}"),
                );
                self.evaluate_pre_authorization(
                    services,
                    origin,
                    action_kind,
                    sensitivity,
                    trust,
                    tab_id,
                    actor,
                    correlation_id,
                )
            }
            TaintDecision::Deny { reason } => {
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::TaintDecision,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("taint firewall denied {sensitivity:?}: {reason}"),
                );
                GateOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
            TaintDecision::RequireHumanApproval { reason } => {
                if trust == TrustLevel::UntrustedWebContent {
                    services.record_audit(
                        actor.clone(),
                        trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::TaintDecision,
                        AuditOutcome::HumanApprovalRequired,
                        format!(
                            "taint firewall escalated {sensitivity:?} to human approval: {reason}"
                        ),
                    );
                    return GateOutcome::Reject {
                        error: AgentError::HumanApprovalRequired(reason.clone()),
                        trigger_handoff: Some(HandoffTriggerRequest {
                            tab_id,
                            reason: Self::handoff_reason_for_sensitivity(sensitivity),
                            prompt: reason,
                            actor: Some(actor.clone()),
                            correlation_id: correlation_id.map(str::to_owned),
                            agent_message: None,
                            pending_terminal: None,
                        }),
                    };
                }
                self.evaluate_pre_authorization(
                    services,
                    origin,
                    action_kind,
                    sensitivity,
                    trust,
                    tab_id,
                    actor,
                    correlation_id,
                )
            }
        }
    }

    /// Evaluates taint + pre-authorization for an MCP `download` call.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn evaluate_download_gate(
        &self,
        services: &GovernanceServices,
        validated: &ValidatedUrl,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let extracted = extract_origin(validated.as_str());
        let origin = if extracted.is_empty() {
            "about:blank"
        } else {
            extracted.as_str()
        };
        self.evaluate_taint_and_pre_auth(
            services,
            origin,
            "download",
            ActionSensitivity::Navigation,
            trust,
            tab_id,
            actor,
            correlation_id,
        )
    }

    /// Verifies live key presence against the injected [`browser_core::ByokCredentialVerifier`]
    /// without ever exposing raw secret bytes (`secret_exposed: false`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_byok_vault_key_present(
        &self,
        services: &GovernanceServices,
        provider_ref: &ByokProviderRef,
        trust: TrustLevel,
        tab_id: TabId,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> GateOutcome<()> {
        let Some(vault) = services.byok_vault() else {
            return GateOutcome::Proceed(());
        };
        let effective_trust = if trust == TrustLevel::ExternalToolOutput {
            TrustLevel::TrustedSystem
        } else {
            trust
        };
        match vault.verify_key_present(effective_trust, &provider_ref.key_handle) {
            Ok(VaultAccessOutcome::Allowed(true)) => GateOutcome::Proceed(()),
            Ok(VaultAccessOutcome::Allowed(false)) => {
                let reason = format!(
                    "BYOK key handle `{}` for provider `{}` is not present in the vault",
                    provider_ref.key_handle, provider_ref.provider
                );
                services.record_audit(
                    actor.clone(),
                    trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    reason.clone(),
                );
                GateOutcome::Reject {
                    error: AgentError::Protocol(reason),
                    trigger_handoff: None,
                }
            }
            Ok(VaultAccessOutcome::RequireHumanApproval { reason }) => GateOutcome::Reject {
                error: AgentError::HumanApprovalRequired(reason.clone()),
                trigger_handoff: Some(HandoffTriggerRequest {
                    tab_id,
                    reason: HandoffReason::TwoFactorAuth,
                    prompt: reason,
                    actor: Some(actor.clone()),
                    correlation_id: correlation_id.map(str::to_owned),
                    agent_message: None,
                    pending_terminal: None,
                }),
            },
            Err(CoreError::TaintBlocked(reason)) => GateOutcome::Reject {
                error: AgentError::TaintDenied(reason),
                trigger_handoff: None,
            },
            Err(err) => GateOutcome::Reject {
                error: AgentError::Core(err),
                trigger_handoff: None,
            },
        }
    }

    /// Executes `request_byok_credential` / `use_byok_key` with mandatory taint + pre-authorization
    /// gating and live BYOK vault key-presence verification (`secret_exposed: false`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_byok_tool(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
    ) -> SansIoToolOutcome {
        let Some(raw_provider) = call
            .arguments
            .get("provider")
            .and_then(serde_json::Value::as_str)
        else {
            return SansIoToolOutcome::Reject {
                error: AgentError::Protocol(format!(
                    "{} requires string argument `provider`",
                    call.tool_name
                )),
                trigger_handoff: None,
            };
        };
        let provider_id = match LlmProviderId::new(raw_provider) {
            Ok(id) => id,
            Err(err) => {
                return SansIoToolOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                };
            }
        };
        let origin = format!("byok://{}", provider_id.as_str());
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.evaluate_taint_and_pre_auth(
            services,
            &origin,
            call.tool_name.as_str(),
            ActionSensitivity::CredentialAccess,
            call.trust,
            tab_id,
            actor,
            correlation_id,
        ) {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        let provider_ref = match self.resolve_byok_provider(&provider_id) {
            Ok(r) => r,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        if let GateOutcome::Reject {
            error,
            trigger_handoff,
        } = self.verify_byok_vault_key_present(
            services,
            &provider_ref,
            call.trust,
            tab_id,
            actor,
            correlation_id,
        ) {
            return SansIoToolOutcome::Reject {
                error,
                trigger_handoff,
            };
        }
        services.record_audit(
            actor.clone(),
            call.trust,
            correlation_id,
            Some(tab_id),
            AuditEventKind::SensitiveAction,
            AuditOutcome::Allowed,
            format!(
                "BYOK vault credential access authorized for provider `{}` (handle={})",
                provider_ref.provider, provider_ref.key_handle
            ),
        );
        SansIoToolOutcome::Response(McpToolResponse {
            success: true,
            payload: json!({
                "authorized": true,
                "provider": provider_ref.provider.as_str(),
                "key_handle": provider_ref.key_handle.as_str(),
                "endpoint_url": provider_ref.endpoint_url,
                "enabled": true,
                "secret_exposed": false,
            }),
        })
    }

    /// Evaluates WASI sandbox policy + pre-authorization gate and executes the WASI module without
    /// holding any `GovernanceCore` lock.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_wasi_tool_unlocked(
        services: &GovernanceServices,
        wasi_sandbox: &dyn WasiSandbox,
        sandbox_policy: SandboxExecutionPolicy,
        device_form_factor: DeviceFormFactor,
        host_wasi_limits: &WasiResourceLimits,
        tab_id: TabId,
        call: &McpToolCall,
        actor: &ActorIdentity,
        correlation_id: Option<&str>,
        agent_message: Option<String>,
    ) -> SansIoToolOutcome {
        let (request, requested_limits) =
            match parse_wasi_tool_arguments(&call.arguments, call.trust) {
                Ok(v) => v,
                Err(error) => {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            };
        let redacted_module_id = redact_sensitive_text(&request.module_id);
        let requested_virtual_dirs = !requested_limits.allowed_virtual_dirs.is_empty();
        let decision =
            match sandbox_policy.evaluate_wasi(device_form_factor, &request, &requested_limits) {
                Ok(d) => d,
                Err(err) => {
                    return SansIoToolOutcome::Reject {
                        error: AgentError::Core(err),
                        trigger_handoff: None,
                    };
                }
            };
        let limits = match clamp_wasi_limits_to_host(requested_limits, host_wasi_limits) {
            Ok(clamped) => clamped,
            Err(error) => {
                return SansIoToolOutcome::Reject {
                    error,
                    trigger_handoff: None,
                };
            }
        };
        if let Err(err) = crate::wasi_sha256::verify_optional_module_sha256(
            &request.module_bytes,
            request.module_sha256.as_deref(),
        ) {
            return SansIoToolOutcome::Reject {
                error: AgentError::Core(err),
                trigger_handoff: None,
            };
        }

        let check_pre_auth_for_wasi = || -> GateOutcome<()> {
            if call.trust == TrustLevel::UntrustedWebContent {
                return GateOutcome::Reject {
                    error: AgentError::TaintDenied(
                        "untrusted web content cannot match or consume pre-authorization grants"
                            .to_owned(),
                    ),
                    trigger_handoff: None,
                };
            }
            let origin = format!("wasi://{}", request.module_id);
            let actor_label = Self::actor_scope_label(actor);
            let session_id = services.active_session_id();
            match services.pre_auth_store.evaluate_and_consume(
                &origin,
                "run_wasi_tool",
                ActionSensitivity::LocalFileUpload,
                call.trust,
                actor_label,
                session_id.as_deref(),
            ) {
                Ok(PreAuthorizationDecision::Allowed {
                    grant_id,
                    remaining_uses,
                }) => {
                    let remaining_desc =
                        remaining_uses.map_or_else(|| "unlimited".to_owned(), |n| n.to_string());
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Allowed,
                        format!(
                            "pre-authorization allowed run_wasi_tool on {origin} (grant_id={grant_id}, remaining_uses={remaining_desc})"
                        ),
                    );
                    GateOutcome::Proceed(())
                }
                Ok(PreAuthorizationDecision::Denied { reason }) => {
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Denied {
                            reason: reason.clone(),
                        },
                        format!("pre-authorization denied run_wasi_tool on {origin}: {reason}"),
                    );
                    GateOutcome::Reject {
                        error: AgentError::TaintDenied(reason),
                        trigger_handoff: None,
                    }
                }
                Ok(PreAuthorizationDecision::RequiresHumanApproval { assessment }) => {
                    if matches!(
                        call.trust,
                        TrustLevel::UserDirect | TrustLevel::TrustedSystem
                    ) {
                        return GateOutcome::Proceed(());
                    }
                    let reason = format!(
                        "human approval required for `run_wasi_tool` on `{origin}` (risk={}, score={})",
                        assessment.level, assessment.score
                    );
                    services.record_audit(
                        actor.clone(),
                        call.trust,
                        correlation_id,
                        Some(tab_id),
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::HumanApprovalRequired,
                        reason.clone(),
                    );
                    GateOutcome::Reject {
                        error: AgentError::HumanApprovalRequired(reason.clone()),
                        trigger_handoff: Some(HandoffTriggerRequest {
                            tab_id,
                            reason: HandoffReason::UserRequested,
                            prompt: reason,
                            actor: Some(actor.clone()),
                            correlation_id: correlation_id.map(str::to_owned),
                            agent_message: agent_message.clone(),
                            pending_terminal: None,
                        }),
                    }
                }
                Err(err) => GateOutcome::Reject {
                    error: AgentError::Core(err),
                    trigger_handoff: None,
                },
            }
        };

        let execute_now = || -> SansIoToolOutcome {
            let result = match wasi_sandbox
                .execute_wasi(&request, &limits)
                .map_err(|err| match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    CoreError::WaitingForHuman => AgentError::HumanApprovalRequired(format!(
                        "WASI sandbox `{redacted_module_id}` requires human approval"
                    )),
                    other => AgentError::Core(other),
                }) {
                Ok(res) => res,
                Err(error) => {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff: None,
                    };
                }
            };
            services.record_audit(
                actor.clone(),
                call.trust,
                correlation_id,
                Some(tab_id),
                AuditEventKind::SensitiveAction,
                AuditOutcome::Allowed,
                format!(
                    "WASI module `{redacted_module_id}` executed on {device_form_factor:?} (exit_code={}, fuel_consumed={}, truncated={})",
                    result.exit_code, result.fuel_consumed, result.truncated
                ),
            );
            SansIoToolOutcome::Response(McpToolResponse {
                success: true,
                payload: json!({
                    "tab_id": tab_id,
                    "module_id": request.module_id,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.exit_code,
                    "fuel_consumed": result.fuel_consumed,
                    "truncated": result.truncated,
                    "trust": TrustLevel::ExternalToolOutput,
                }),
            })
        };

        match decision {
            SandboxDecision::Allow => {
                if requested_virtual_dirs
                    && call.trust == TrustLevel::ExternalToolOutput
                    && let GateOutcome::Reject {
                        error,
                        trigger_handoff,
                    } = check_pre_auth_for_wasi()
                {
                    return SansIoToolOutcome::Reject {
                        error,
                        trigger_handoff,
                    };
                }
                execute_now()
            }
            SandboxDecision::RequireHumanApproval { reason } => {
                if call.trust == TrustLevel::ExternalToolOutput {
                    match check_pre_auth_for_wasi() {
                        GateOutcome::Proceed(()) => return execute_now(),
                        GateOutcome::Reject {
                            error: AgentError::TaintDenied(denied_reason),
                            trigger_handoff,
                        } => {
                            return SansIoToolOutcome::Reject {
                                error: AgentError::TaintDenied(denied_reason),
                                trigger_handoff,
                            };
                        }
                        GateOutcome::Reject { .. } => {}
                    }
                }
                let prompt = format!(
                    "Human approval required for WASI tool `{redacted_module_id}`: {reason}"
                );
                let audit_summary = match agent_message.as_deref() {
                    Some(msg) if !msg.is_empty() => format!(
                        "WASI module `{redacted_module_id}` paused for human approval: {reason} (agent_message={})",
                        redact_sensitive_text(msg)
                    ),
                    _ => format!(
                        "WASI module `{redacted_module_id}` paused for human approval: {reason}"
                    ),
                };
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::HumanApprovalRequired,
                    audit_summary,
                );
                SansIoToolOutcome::Reject {
                    error: AgentError::HumanApprovalRequired(reason),
                    trigger_handoff: Some(HandoffTriggerRequest {
                        tab_id,
                        reason: HandoffReason::UserRequested,
                        prompt,
                        actor: Some(actor.clone()),
                        correlation_id: correlation_id.map(str::to_owned),
                        agent_message,
                        pending_terminal: None,
                    }),
                }
            }
            SandboxDecision::Deny { reason } => {
                services.record_audit(
                    actor.clone(),
                    call.trust,
                    correlation_id,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Denied {
                        reason: reason.clone(),
                    },
                    format!("WASI module `{redacted_module_id}` denied: {reason}"),
                );
                SansIoToolOutcome::Reject {
                    error: AgentError::TaintDenied(reason),
                    trigger_handoff: None,
                }
            }
        }
    }
}
