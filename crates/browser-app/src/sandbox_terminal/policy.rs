//! Sensitive-action taint/hook evaluation, Pure-Rust WASI sandbox execution, terminal boundary
//! policy checks, and actor identity mapping for [`BrowserApp`].

use browser_core::{
    ActionSensitivity, ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, ControlMode,
    CoreError, HandoffState, HookDecision, LifecycleEvent, SandboxDecision, TabManager,
    TaintDecision, TerminalCommandRequest, TrustLevel, WasiExecutionRequest, WasiExecutionResult,
};
use browser_ui::UiShell;

use crate::{AppHostTarget, BrowserApp};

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

    pub(super) fn check_terminal_boundary_allowed(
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
