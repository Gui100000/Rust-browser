use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, CoreError, DeviceFormFactor, HandoffResolution,
    HandoffState, SandboxExecutionPolicy, TabId, TerminalBackend, TerminalCommandRequest,
    TerminalCommandResult, WasiSandbox,
};
use web_engine::WebEngineFactory;

use crate::governance_core::audit_outcome_for_error;
use crate::protocol::AgentError;

use super::super::AsyncSharedStateOrchestrator;

impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] on this orchestrator.
    pub fn set_device_form_factor(&self, form_factor: DeviceFormFactor) {
        self.write_core().set_device_form_factor(form_factor);
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub fn device_form_factor(&self) -> DeviceFormFactor {
        self.read_core().device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`].
    pub fn set_sandbox_policy(&self, policy: SandboxExecutionPolicy) {
        self.write_core().set_sandbox_policy(policy);
    }

    /// Returns a snapshot of the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn sandbox_policy(&self) -> SandboxExecutionPolicy {
        self.read_core().sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&self, sandbox: W) {
        self.write_core().set_wasi_sandbox(sandbox);
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime with a boxed trait
    /// object. Subsequent calls to [`Self::set_device_form_factor`] or
    /// [`Self::set_sandbox_policy`] preserve this custom sandbox instead of resetting it to
    /// defaults.
    pub fn set_wasi_sandbox_boxed(&self, sandbox: Box<dyn WasiSandbox>) {
        self.write_core().set_wasi_sandbox_arc(Arc::from(sandbox));
    }

    /// Returns a cloned `Arc` handle to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> Arc<dyn WasiSandbox> {
        Arc::clone(&self.read_core().wasi_sandbox)
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`browser_core::DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&self, backend: T) {
        self.write_core().set_terminal_backend(backend);
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a
    /// boxed trait object.
    pub fn set_terminal_backend_boxed(&self, backend: Box<dyn TerminalBackend>) {
        self.write_core()
            .set_terminal_backend_arc(Arc::from(backend));
    }

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.read_core().terminal_backend)
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] for `tab_id` after an explicit
    /// human [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let session = self.tab_session(tab_id)?;
        let (policy, form_factor, backend) = {
            let core = self.read_core();
            (
                core.sandbox_policy,
                core.device_form_factor,
                Arc::clone(&core.terminal_backend),
            )
        };
        // Temporarily authorize using GovernanceCore helper without holding any lock across
        // backend execution or resolve_handoff.
        let cmd_summary = crate::governance_core::redacted_terminal_command_summary(request);
        let token = match policy.authorize_terminal_with_human(
            form_factor,
            &resolution,
            tab_id,
            request,
        ) {
            Ok(token) => token,
            Err(err) => {
                if matches!(
                    session.handoff_state(),
                    HandoffState::WaitingForHuman { .. }
                ) && matches!(
                    resolution,
                    HandoffResolution::Denied { .. } | HandoffResolution::Cancelled
                ) {
                    let _ = self.write_core().take_pending_terminal_for_tab(tab_id);
                    let _ = self.resolve_handoff(tab_id, resolution, None);
                }
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command authorization rejected ({cmd_summary}): {agent_err}"
                    ),
                );
                return Err(agent_err);
            }
        };

        if matches!(
            session.handoff_state(),
            HandoffState::WaitingForHuman { .. }
        ) {
            let _ = self.write_core().take_pending_terminal_for_tab(tab_id);
            let _ = self.resolve_handoff(tab_id, HandoffResolution::Approved, None);
        }

        match backend.execute_command(tab_id, request, token) {
            Ok(result) => {
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    AuditOutcome::Allowed,
                    format!(
                        "desktop terminal command executed ({cmd_summary}): exit_code={}, truncated={}",
                        result.exit_code, result.truncated
                    ),
                );
                Ok(result)
            }
            Err(err) => {
                let agent_err = match err {
                    CoreError::TaintBlocked(reason) => AgentError::TaintDenied(reason),
                    other => AgentError::Core(other),
                };
                self.services.record_audit(
                    actor,
                    request.trust,
                    None,
                    Some(tab_id),
                    AuditEventKind::SensitiveAction,
                    audit_outcome_for_error(&agent_err),
                    format!(
                        "desktop terminal command execution failed ({cmd_summary}): {agent_err}"
                    ),
                );
                Err(agent_err)
            }
        }
    }
}
