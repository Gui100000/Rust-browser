use std::sync::Arc;

use browser_core::{
    ActorIdentity, DeviceFormFactor, HandoffResolution, HandoffState, SandboxExecutionPolicy,
    TabId, TerminalBackend, TerminalCommandRequest, TerminalCommandResult, WasiResourceLimits,
    WasiSandbox,
};
#[cfg(doc)]
use browser_core::{AuditSink, ControlMode, CoreError, TrustLevel};
use web_engine::WebEngineBackend;

use crate::protocol::AgentError;

use super::super::SharedStateOrchestrator;

impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
    /// Configures the active [`DeviceFormFactor`] used to evaluate WASI and desktop terminal
    /// sandbox boundaries (defaults to [`DeviceFormFactor::Desktop`]).
    #[must_use]
    pub fn with_device_form_factor(mut self, form_factor: DeviceFormFactor) -> Self {
        self.set_device_form_factor(form_factor);
        self
    }

    /// Updates the active [`DeviceFormFactor`] at runtime.
    pub fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.core.set_device_form_factor(form_factor);
    }

    /// Returns the configured [`DeviceFormFactor`].
    #[must_use]
    pub const fn device_form_factor(&self) -> DeviceFormFactor {
        self.core.device_form_factor
    }

    /// Overrides the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub fn with_sandbox_policy(mut self, policy: SandboxExecutionPolicy) -> Self {
        self.set_sandbox_policy(policy);
        self
    }

    /// Replaces the configured [`SandboxExecutionPolicy`] at runtime.
    pub fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.core.set_sandbox_policy(policy);
    }

    /// Returns a shared reference to the configured [`SandboxExecutionPolicy`].
    #[must_use]
    pub const fn sandbox_policy(&self) -> &SandboxExecutionPolicy {
        &self.core.sandbox_policy
    }

    /// Overrides the configured [`WasiSandbox`] implementation.
    #[must_use]
    pub fn with_wasi_sandbox<W: WasiSandbox + 'static>(mut self, sandbox: W) -> Self {
        self.set_wasi_sandbox(sandbox);
        self
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime.
    pub fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.core.set_wasi_sandbox(sandbox);
    }

    /// Replaces the configured [`WasiSandbox`] implementation at runtime with a boxed trait
    /// object. Subsequent calls to [`Self::set_device_form_factor`] or
    /// [`Self::set_sandbox_policy`] preserve this custom sandbox instead of resetting it to
    /// defaults.
    pub fn set_wasi_sandbox_boxed(&mut self, sandbox: Box<dyn WasiSandbox>) {
        self.core.set_wasi_sandbox_arc(Arc::from(sandbox));
    }

    /// Configures host-enforced [`WasiResourceLimits`] ceilings for MCP `run_wasi_tool`.
    /// Callers can only narrow limits below these host ceilings.
    #[must_use]
    pub fn with_wasi_limits(mut self, limits: WasiResourceLimits) -> Self {
        self.set_wasi_limits(limits);
        self
    }

    /// Replaces host-enforced [`WasiResourceLimits`] ceilings at runtime.
    pub fn set_wasi_limits(&mut self, limits: WasiResourceLimits) {
        self.core.set_wasi_limits(limits);
    }

    /// Returns the host-enforced [`WasiResourceLimits`] ceilings.
    #[must_use]
    pub const fn wasi_limits(&self) -> &WasiResourceLimits {
        &self.core.wasi_limits
    }

    /// Returns a shared reference to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> &dyn WasiSandbox {
        self.core.wasi_sandbox.as_ref()
    }

    /// Overrides the configured desktop [`TerminalBackend`] implementation (defaults to
    /// [`browser_core::DisabledTerminalBackend`]).
    #[must_use]
    pub fn with_terminal_backend<T: TerminalBackend + 'static>(mut self, backend: T) -> Self {
        self.set_terminal_backend(backend);
        self
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime.
    pub fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.core.set_terminal_backend(backend);
    }

    /// Replaces the configured desktop [`TerminalBackend`] implementation at runtime with a
    /// boxed trait object.
    pub fn set_terminal_backend_boxed(&mut self, backend: Box<dyn TerminalBackend>) {
        self.core.set_terminal_backend_arc(Arc::from(backend));
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.core.terminal_backend.as_ref()
    }

    /// Returns a cloned `Arc` handle to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend_arc(&self) -> Arc<dyn TerminalBackend> {
        Arc::clone(&self.core.terminal_backend)
    }

    /// Authorizes and executes a desktop [`TerminalCommandRequest`] after an explicit human
    /// [`HandoffResolution`] (`Approved`, `Denied`, or `Cancelled`).
    ///
    /// Mints the non-forgeable [`browser_core::TerminalApprovalToken`] via
    /// [`SandboxExecutionPolicy::authorize_terminal_with_human`] **only** when:
    /// - `tab_id` is registered,
    /// - [`Self::device_form_factor`] is [`DeviceFormFactor::Desktop`] and desktop terminal
    ///   execution is permitted by [`SandboxExecutionPolicy`],
    /// - `request.trust` is not [`TrustLevel::UntrustedWebContent`], and
    /// - `resolution` is [`HandoffResolution::Approved`].
    ///
    /// If the orchestrator is currently paused in [`HandoffState::WaitingForHuman`], this method
    /// resolves the pending handoff cleanly (restoring the previous mode on approval, or
    /// fail-closed to [`ControlMode::HumanGui`] on denial/cancellation) and records redacted
    /// compliance events on the non-pausable [`AuditSink`].
    ///
    /// # Errors
    /// - Returns [`AgentError::Core`] with [`CoreError::TabNotFound`] if `tab_id` is not registered.
    /// - Returns [`AgentError::Core`] with [`CoreError::ConfigError`] if `request` fails validation.
    /// - Returns [`AgentError::TaintDenied`] if policy, device form factor, trust provenance,
    ///   human resolution, or the underlying [`TerminalBackend`] denies execution.
    pub fn approve_and_run_terminal_command(
        &mut self,
        tab_id: TabId,
        request: &TerminalCommandRequest,
        resolution: HandoffResolution,
        actor: ActorIdentity,
    ) -> Result<TerminalCommandResult, AgentError> {
        let _ = self.resolve_tab_id(Some(tab_id))?;
        let is_waiting = matches!(self.handoff.state(), HandoffState::WaitingForHuman { .. });
        let mut pending_resolution: Option<HandoffResolution> = None;
        let result = self.core.authorize_and_execute_terminal_command(
            &self.services,
            tab_id,
            request,
            resolution,
            actor,
            is_waiting,
            |res| {
                pending_resolution = Some(res);
            },
        );
        if let Some(res) = pending_resolution {
            let _ = self.core.take_pending_terminal_for_tab(tab_id);
            let _ = self.resolve_handoff(res, None);
        }
        result
    }
}
