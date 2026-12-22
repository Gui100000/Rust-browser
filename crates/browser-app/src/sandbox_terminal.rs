//! Sensitive-action taint/hook evaluation, Pure-Rust WASI sandbox execution, and desktop-gated
//! HITL terminal approval and execution workflows for [`BrowserApp`].

use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ControlMode,
    CoreError, HandoffReason, HandoffResolution, HandoffState, HookDecision, LifecycleEvent,
    SandboxDecision, TabId, TabManager, TabState, TaintDecision, TerminalApprovalToken,
    TerminalCommandRequest, TerminalCommandResult, TrustLevel, WasiExecutionRequest,
    WasiExecutionResult, mint_terminal_approval_from_human, redact_sensitive_text,
};
use browser_ui::UiShell;

use crate::{AppHostTarget, BrowserApp};

/// Pending desktop terminal approval state recorded when entering
/// [`HandoffState::WaitingForHuman`] via [`BrowserApp::request_terminal_approval`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PendingTerminalApproval {
    pub(crate) tab_id: TabId,
    pub(crate) command_digest: [u8; 32],
}

impl BrowserApp {
    /// Evaluates a sensitive action against both [`browser_core::TaintFirewall`] and registered
    /// [`LifecycleEvent::OnSensitiveAction`] hooks, and records a timestamped, redacted
    /// [`AuditRecord`] to [`Self::audit_sink`] even when lifecycle hooks are paused.
    ///
    /// Hook decisions can escalate a policy decision (e.g., `Allow` -> `RequireHumanApproval`
    /// or `Deny`) but can never weaken or bypass a [`TaintDecision::Deny`] from the taint firewall.
    #[must_use]
    pub fn evaluate_sensitive_action(
        &self,
        action: &str,
        sensitivity: ActionSensitivity,
        trust: TrustLevel,
        provenance: &str,
    ) -> TaintDecision {
        let taint_decision = self
            .orchestrator
            .taint_firewall()
            .evaluate(trust, sensitivity);
        let hook_decision =
            self.orchestrator
                .hook_bus()
                .dispatch(&LifecycleEvent::OnSensitiveAction {
                    action: action.to_owned(),
                    sensitivity,
                    trust,
                    provenance: provenance.to_owned(),
                });

        let final_decision = match taint_decision {
            TaintDecision::Deny { reason } => TaintDecision::Deny { reason },
            TaintDecision::RequireHumanApproval { reason } => match hook_decision {
                HookDecision::Block { reason } => TaintDecision::Deny { reason },
                HookDecision::Continue | HookDecision::RequireHumanApproval { .. } => {
                    TaintDecision::RequireHumanApproval { reason }
                }
            },
            TaintDecision::Allow => match hook_decision {
                HookDecision::Continue => TaintDecision::Allow,
                HookDecision::RequireHumanApproval { reason } => {
                    TaintDecision::RequireHumanApproval { reason }
                }
                HookDecision::Block { reason } => TaintDecision::Deny { reason },
            },
        };

        let actor = self.actor_for_trust(trust);
        let outcome = match &final_decision {
            TaintDecision::Allow => AuditOutcome::Allowed,
            TaintDecision::RequireHumanApproval { .. } => AuditOutcome::HumanApprovalRequired,
            TaintDecision::Deny { reason } => AuditOutcome::Denied {
                reason: reason.clone(),
            },
        };
        let mut audit = AuditRecord::new(
            actor,
            trust,
            AuditEventKind::SensitiveAction,
            outcome,
            format!("action={action} sensitivity={sensitivity:?} provenance={provenance}"),
        );
        if let Some(active_id) = self.tabs.active_tab().map(|tab| tab.id) {
            audit = audit.with_tab_id(active_id);
        }
        self.orchestrator.audit_sink().record(audit);

        final_decision
    }

    /// Executes a WASI module inside the configured [`browser_core::WasiSandbox`] while enforcing
    /// [`browser_core::SandboxExecutionPolicy`] across Desktop, Tablet, and Phone form factors and
    /// recording a redacted [`AuditRecord`] to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` or [`Self::wasi_limits`] fail validation,
    /// [`CoreError::WaitingForHuman`] if untrusted web content requests virtual directory mounts,
    /// or [`CoreError::TaintBlocked`] if policy denies execution or fuel limits are exceeded.
    ///
    /// # Example
    ///
    /// ```rust
    /// use browser_app::{AppHostTarget, BrowserApp};
    /// use browser_core::{BrowserConfig, CoreError, TrustLevel, ViewportSize, WasiExecutionRequest};
    ///
    /// let mut app = BrowserApp::new(
    ///     AppHostTarget::Ios,
    ///     BrowserConfig::default(),
    ///     ViewportSize::new(390, 844, 3.0),
    /// );
    /// let mut req = WasiExecutionRequest::new("add-42", TrustLevel::ExternalToolOutput);
    /// // Core Wasm module exporting `main() -> i32` computing `20 + 22 = 42`.
    /// req.module_bytes = vec![
    ///     0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05, 0x01, 0x60, 0x00, 0x01,
    ///     0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x08, 0x01, 0x04, b'm', b'a', b'i', b'n', 0x00,
    ///     0x00, 0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 20, 0x41, 22, 0x6a, 0x0b,
    /// ];
    /// let result = app.run_wasi_tool(req);
    /// if cfg!(feature = "wasmi") {
    ///     let output = result.expect("WASI runs on Phone/iOS with `wasmi` enabled");
    ///     assert_eq!(output.exit_code, 0);
    ///     assert_eq!(output.stdout, "42");
    /// } else {
    ///     assert!(matches!(result, Err(CoreError::ConfigError(_))));
    /// }
    /// ```
    pub fn run_wasi_tool(
        &mut self,
        request: WasiExecutionRequest,
    ) -> Result<WasiExecutionResult, CoreError> {
        let form_factor = self.ui.layout().form_factor;
        let policy = self.sandbox_execution_policy();
        let actor = self.actor_for_trust(request.trust);
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);
        let module_id = request.module_id.clone();

        let evaluation = policy.evaluate_wasi(form_factor, &request, &self.wasi_limits);
        let result = match evaluation {
            Ok(SandboxDecision::Allow) => self
                .orchestrator
                .wasi_sandbox()
                .execute_wasi(&request, &self.wasi_limits),
            Ok(SandboxDecision::RequireHumanApproval { .. }) => Err(CoreError::WaitingForHuman),
            Ok(SandboxDecision::Deny { reason }) => Err(CoreError::TaintBlocked(reason)),
            Err(err) => Err(err),
        };

        let (outcome, summary) = match &result {
            Ok(res) => (
                AuditOutcome::Allowed,
                format!(
                    "wasi_tool module_id={module_id} host={:?} form_factor={:?} exit_code={} fuel_consumed={}",
                    self.host_target, form_factor, res.exit_code, res.fuel_consumed
                ),
            ),
            Err(CoreError::WaitingForHuman) => (
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "wasi_tool module_id={module_id} host={:?} form_factor={:?} awaiting human approval",
                    self.host_target, form_factor
                ),
            ),
            Err(CoreError::TaintBlocked(reason)) => (
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "wasi_tool module_id={module_id} host={:?} form_factor={:?} denied",
                    self.host_target, form_factor
                ),
            ),
            Err(err) => (
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "wasi_tool module_id={module_id} host={:?} form_factor={:?} error",
                    self.host_target, form_factor
                ),
            ),
        };

        let mut audit = AuditRecord::new(
            actor,
            request.trust,
            AuditEventKind::SensitiveAction,
            outcome,
            summary,
        );
        if let Some(tab_id) = active_tab_id {
            audit = audit.with_tab_id(tab_id);
        }
        self.orchestrator.audit_sink().record(audit);

        result
    }

    /// Evaluates desktop terminal policy for `request` and, when permitted on Desktop,
    /// transitions [`agent_mcp::SharedStateOrchestrator`] into [`HandoffState::WaitingForHuman`]
    /// (Zero-Token Sleep) so the human operator can approve or deny execution before minting a
    /// [`TerminalApprovalToken`].
    ///
    /// Unconditionally denies execution on:
    /// - [`AppHostTarget::Android`] and [`AppHostTarget::Ios`] (directing callers to `WasiSandbox`),
    /// - `--no-default-features` builds without `desktop-profiles` (directing callers to `WasiSandbox`),
    /// - [`browser_core::DeviceFormFactor::Tablet`] and [`browser_core::DeviceFormFactor::Phone`]
    ///   (directing callers to `WasiSandbox`), and
    /// - [`TrustLevel::UntrustedWebContent`].
    ///
    /// Always records a redacted [`AuditRecord`] to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation, or
    /// [`CoreError::TaintBlocked`] if host target, feature gate, form factor, or trust level
    /// unconditionally denies terminal execution.
    pub fn request_terminal_approval(
        &mut self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<(), CoreError> {
        let actor = self.actor_for_trust(request.trust);
        if let Err(err) = request.validate() {
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_approval_request invalid program={} host={:?}",
                    request.program, self.host_target
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(err);
        }

        if let Err(reason) = self.check_terminal_boundary_allowed(request) {
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_request denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let redacted_args: Vec<String> = request
            .args
            .iter()
            .map(|arg| redact_sensitive_text(arg))
            .collect();
        let command_digest = request.normalized_command_digest();
        let command_digest_hex = request.normalized_command_digest_hex();
        let prompt = format_terminal_approval_prompt(
            &request.program,
            &redacted_args,
            request.env.len(),
            &command_digest_hex,
        );

        self.pending_terminal_approval = Some(PendingTerminalApproval {
            tab_id,
            command_digest,
        });
        self.orchestrator
            .trigger_human_handoff(tab_id, HandoffReason::UserRequested, &prompt);
        let _ = self.tabs.set_tab_state(tab_id, TabState::WaitingForHuman);
        self.ui.sync_handoff(self.orchestrator.handoff().state());
        self.ui.sync_tabs(&self.tabs.list_tabs());

        let audit = AuditRecord::new(
            actor,
            request.trust,
            AuditEventKind::HandoffTriggered,
            AuditOutcome::HumanApprovalRequired,
            format!(
                "terminal_approval_requested program={} args={redacted_args:?} sha256={command_digest_hex}",
                request.program
            ),
        )
        .with_tab_id(tab_id);
        self.orchestrator.audit_sink().record(audit);

        Ok(())
    }

    /// Resolves a pending human terminal approval decision with `resolution`, synchronizing
    /// [`agent_mcp::SharedStateOrchestrator`] and [`browser_ui::HeadlessUiShell`], recording a
    /// non-pausable redacted [`AuditEventKind::HandoffResolved`] record, and minting a
    /// non-forgeable [`TerminalApprovalToken`] via [`mint_terminal_approval_from_human`] only when
    /// the orchestrator is in [`HandoffState::WaitingForHuman`], a matching pending terminal
    /// approval exists for `(tab_id, request)`, `resolution` is [`HandoffResolution::Approved`],
    /// and all boundary checks pass.
    ///
    /// Clears any recorded pending terminal approval on every resolution path.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` fails validation, or
    /// [`CoreError::TaintBlocked`] if handoff is not waiting for human approval, no matching
    /// pending terminal approval exists for `(tab_id, request)`, policy denies terminal execution,
    /// or `resolution` is not [`HandoffResolution::Approved`].
    pub fn resolve_terminal_approval(
        &mut self,
        resolution: HandoffResolution,
        tab_id: TabId,
        request: &TerminalCommandRequest,
    ) -> Result<TerminalApprovalToken, CoreError> {
        let pending = self.pending_terminal_approval.take();
        let is_waiting = matches!(
            self.orchestrator.handoff().state(),
            HandoffState::WaitingForHuman { .. }
        );

        if !is_waiting {
            let reason =
                "cannot resolve terminal approval when handoff is not WaitingForHuman".to_owned();
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} reason=not_waiting_for_human",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let Some(pending) = pending else {
            let reason = "no pending terminal approval request to resolve".to_owned();
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} reason=no_pending_approval",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        };

        if let Err(err) = request.validate() {
            let _ = self
                .orchestrator
                .resolve_handoff(HandoffResolution::Cancelled, None);
            let _ = self.tabs.set_tab_state(pending.tab_id, TabState::Ready);
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            return Err(err);
        }

        let actual_digest = request.normalized_command_digest();
        let actual_digest_hex = request.normalized_command_digest_hex();
        if pending.tab_id != tab_id || pending.command_digest != actual_digest {
            let reason = if pending.tab_id != tab_id {
                format!(
                    "pending terminal approval is bound to {:?}, not {:?}",
                    pending.tab_id, tab_id
                )
            } else {
                "terminal approval request does not match pending prompted command digest"
                    .to_owned()
            };
            let _ = self.orchestrator.resolve_handoff(
                HandoffResolution::Denied {
                    reason: Some(reason.clone()),
                },
                None,
            );
            let _ = self.tabs.set_tab_state(pending.tab_id, TabState::Ready);
            self.ui.sync_handoff(self.orchestrator.handoff().state());
            self.ui.sync_tabs(&self.tabs.list_tabs());
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} sha256={actual_digest_hex} reason=pending_mismatch",
                    request.program
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let _ = self.orchestrator.resolve_handoff(resolution.clone(), None);
        let _ = self.tabs.set_tab_state(tab_id, TabState::Ready);
        self.ui.sync_handoff(self.orchestrator.handoff().state());
        self.ui.sync_tabs(&self.tabs.list_tabs());

        if let Err(reason) = self.check_terminal_boundary_allowed(request) {
            let audit = AuditRecord::new(
                ActorIdentity::Human,
                request.trust,
                AuditEventKind::HandoffResolved,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_approval_resolved denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            )
            .with_tab_id(tab_id);
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let minted = mint_terminal_approval_from_human(&resolution, tab_id, request);
        let outcome = match &minted {
            Ok(_) => AuditOutcome::Allowed,
            Err(CoreError::TaintBlocked(reason)) => AuditOutcome::Denied {
                reason: reason.clone(),
            },
            Err(err) => AuditOutcome::Error {
                message: err.to_string(),
            },
        };
        let audit = AuditRecord::new(
            ActorIdentity::Human,
            request.trust,
            AuditEventKind::HandoffResolved,
            outcome,
            format!(
                "terminal_approval_resolved program={} sha256={actual_digest_hex} approved={}",
                request.program,
                minted.is_ok()
            ),
        )
        .with_tab_id(tab_id);
        self.orchestrator.audit_sink().record(audit);

        minted
    }

    /// Executes a desktop-gated native terminal command through [`browser_core::TerminalBackend`]
    /// after enforcing host target, compile-time feature gate, form factor, taint isolation, and a
    /// non-forgeable [`TerminalApprovalToken`] minted from [`HandoffResolution::Approved`].
    ///
    /// - Unconditionally denies [`AppHostTarget::Android`] / [`AppHostTarget::Ios`],
    ///   `--no-default-features` builds without `desktop-profiles`, and
    ///   [`browser_core::DeviceFormFactor::Tablet`] / [`browser_core::DeviceFormFactor::Phone`]
    ///   (directing callers to `WasiSandbox`).
    /// - Unconditionally denies [`TrustLevel::UntrustedWebContent`].
    /// - When `approval` is `None` on a permitted Desktop target, enters
    ///   [`HandoffState::WaitingForHuman`] via [`Self::request_terminal_approval`] and returns
    ///   [`CoreError::WaitingForHuman`].
    /// - Always logs a redacted [`AuditRecord`] to the non-pausable [`browser_core::AuditSink`].
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `request` is invalid, [`CoreError::WaitingForHuman`]
    /// if `approval` is `None`, or [`CoreError::TaintBlocked`] if policy denies execution or
    /// `approval` fails verification.
    pub fn run_terminal_command(
        &mut self,
        request: TerminalCommandRequest,
        approval: Option<TerminalApprovalToken>,
    ) -> Result<TerminalCommandResult, CoreError> {
        let actor = self.actor_for_trust(request.trust);
        let active_tab_id = self.tabs.active_tab().map(|tab| tab.id);

        if let Err(err) = request.validate() {
            let mut audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_command invalid program={} host={:?}",
                    request.program, self.host_target
                ),
            );
            if let Some(tab_id) = active_tab_id {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(err);
        }

        if let Err(reason) = self.check_terminal_boundary_allowed(&request) {
            let mut audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} host={:?} form_factor={:?}",
                    request.program,
                    self.host_target,
                    self.ui.layout().form_factor
                ),
            );
            if let Some(tab_id) = active_tab_id {
                audit = audit.with_tab_id(tab_id);
            }
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        }

        let Some(active_tab_id) = active_tab_id else {
            let reason = "cannot execute terminal command without an active tab".to_owned();
            let audit = AuditRecord::new(
                actor,
                request.trust,
                AuditEventKind::SensitiveAction,
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} reason=no_active_tab",
                    request.program
                ),
            );
            self.orchestrator.audit_sink().record(audit);
            return Err(CoreError::TaintBlocked(reason));
        };

        let Some(token) = approval else {
            self.request_terminal_approval(active_tab_id, &request)?;
            return Err(CoreError::WaitingForHuman);
        };

        let command_digest_hex = request.normalized_command_digest_hex();
        let redacted_args: Vec<String> = request
            .args
            .iter()
            .map(|arg| redact_sensitive_text(arg))
            .collect();

        let result = token.verify(active_tab_id, &request).and_then(|()| {
            self.orchestrator
                .terminal_backend()
                .execute_command(active_tab_id, &request, token)
        });

        let (outcome, summary) = match &result {
            Ok(res) => (
                AuditOutcome::Allowed,
                format!(
                    "terminal_command program={} args={redacted_args:?} sha256={command_digest_hex} exit_code={} truncated={}",
                    request.program, res.exit_code, res.truncated
                ),
            ),
            Err(CoreError::TaintBlocked(reason)) => (
                AuditOutcome::Denied {
                    reason: reason.clone(),
                },
                format!(
                    "terminal_command denied program={} args={redacted_args:?} sha256={command_digest_hex}",
                    request.program
                ),
            ),
            Err(CoreError::WaitingForHuman) => (
                AuditOutcome::HumanApprovalRequired,
                format!(
                    "terminal_command awaiting_human program={} sha256={command_digest_hex}",
                    request.program
                ),
            ),
            Err(err) => (
                AuditOutcome::Error {
                    message: err.to_string(),
                },
                format!(
                    "terminal_command error program={} sha256={command_digest_hex}",
                    request.program
                ),
            ),
        };

        let audit = AuditRecord::new(
            actor,
            request.trust,
            AuditEventKind::SensitiveAction,
            outcome,
            summary,
        )
        .with_tab_id(active_tab_id);
        self.orchestrator.audit_sink().record(audit);

        result
    }

    fn check_terminal_boundary_allowed(
        &self,
        request: &TerminalCommandRequest,
    ) -> Result<(), String> {
        match self.host_target {
            AppHostTarget::Android | AppHostTarget::Ios => {
                return Err(
                    "native terminal execution is unconditionally denied on Android and iOS targets; use WasiSandbox instead"
                        .to_owned(),
                );
            }
            AppHostTarget::Desktop => {}
        }

        if !cfg!(feature = "desktop-profiles") {
            return Err(
                "native terminal execution is disabled when desktop-profiles is not enabled; use WasiSandbox instead"
                    .to_owned(),
            );
        }

        let form_factor = self.ui.layout().form_factor;
        let policy = self.sandbox_execution_policy();
        match policy.evaluate_terminal(form_factor, request) {
            Ok(SandboxDecision::Deny { reason }) => Err(reason),
            Ok(SandboxDecision::Allow | SandboxDecision::RequireHumanApproval { .. }) => Ok(()),
            Err(err) => Err(err.to_string()),
        }
    }

    pub(crate) fn actor_for_trust(&self, trust: TrustLevel) -> ActorIdentity {
        match trust {
            TrustLevel::UserDirect | TrustLevel::TrustedSystem => ActorIdentity::Human,
            TrustLevel::ExternalToolOutput => match self.orchestrator.handoff().state() {
                HandoffState::Active {
                    mode: ControlMode::AutonomousAgent | ControlMode::Collaborative,
                } => ActorIdentity::AutonomousAgent {
                    agent_id: "browser-app".to_owned(),
                },
                HandoffState::Active {
                    mode: ControlMode::HeadlessGrounding,
                } => ActorIdentity::HeadlessGrounding {
                    client_id: "browser-app".to_owned(),
                },
                HandoffState::Active {
                    mode: ControlMode::HumanGui,
                }
                | HandoffState::WaitingForHuman { .. } => ActorIdentity::Human,
            },
            TrustLevel::UntrustedWebContent => ActorIdentity::AnonymousUntrusted,
        }
    }
}

/// Formats a single already-redacted terminal argument for human-readable command previews.
fn format_preview_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|ch| ch.is_whitespace() || matches!(ch, '"' | '\'' | '`'));
    if !needs_quotes {
        return arg.to_owned();
    }
    let escaped = arg.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Formats a plain-language desktop terminal approval prompt from already-redacted arguments.
pub(crate) fn format_terminal_approval_prompt(
    program: &str,
    redacted_args: &[String],
    env_var_count: usize,
    command_digest_hex: &str,
) -> String {
    let command_preview = if redacted_args.is_empty() {
        program.to_owned()
    } else {
        let formatted_args: Vec<String> = redacted_args
            .iter()
            .map(|arg| format_preview_arg(arg))
            .collect();
        format!("{program} {}", formatted_args.join(" "))
    };
    let env_summary = if env_var_count == 1 {
        "1 environment variable".to_owned()
    } else {
        format!("{env_var_count} environment variables")
    };
    let short_digest: String = command_digest_hex.chars().take(12).collect();
    format!(
        "Approve desktop terminal command `{command_preview}` ({env_summary}, fingerprint {short_digest})?"
    )
}
