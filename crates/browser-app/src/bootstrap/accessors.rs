//! Configuration builders, sandbox/policy overrides, and subsystem accessors for [`BrowserApp`].

use std::path::{Path, PathBuf};

use agent_mcp::SharedStateOrchestrator;
use browser_core::{
    AuditSink, BrowserConfig, RightsPolicyEvaluator, SandboxExecutionPolicy, TaintFirewall,
    TerminalBackend, VaultConfig, WasiResourceLimits, WasiSandbox,
};
#[cfg(feature = "desktop-profiles")]
use browser_core::{CoreError, DeviceFormFactor, PolicyCheckingTerminalBackend};
#[cfg(feature = "js")]
use browser_ui::UiShell;
use web_engine::PureRustWebEngine;

#[cfg(feature = "js")]
use super::build_web_engine;
use crate::tab_manager::BrowserTabManager;
#[cfg(feature = "desktop-profiles")]
use crate::terminal_runner::{DesktopOsTerminalRunner, DesktopTerminalRunnerConfig};
use crate::{AppHostTarget, BrowserApp};

impl BrowserApp {
    /// Attaches the resolved `config.toml` filesystem path so runtime settings updates can be
    /// persisted atomically to disk via [`BrowserConfig::save_to_file`].
    #[must_use]
    pub fn with_config_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_path = Some(path.into());
        self
    }

    /// Returns the configured `config.toml` persistence path, if any.
    #[must_use]
    pub fn config_path(&self) -> Option<&Path> {
        self.config_path.as_deref()
    }

    /// Configures an explicit `browser-app` worker executable path for desktop JS execution
    /// (no-op on Android/iOS or when `feature = "js"` is disabled).
    #[must_use]
    pub fn with_js_worker_executable(mut self, path: impl Into<PathBuf>) -> Self {
        self.js_worker_executable = Some(path.into());
        #[cfg(feature = "js")]
        if self.host_target == AppHostTarget::Desktop {
            let existing_webauthn = self.orchestrator.engine().webauthn_host();
            let media_preferences = self.orchestrator.engine().media_query_context();
            let mut replacement = build_web_engine(
                self.host_target,
                &self.config,
                &self.ui.layout(),
                &media_preferences,
                self.http_fetcher.as_ref(),
                self.js_worker_executable.as_deref(),
                &self.privacy_signals,
            );
            if existing_webauthn.is_some() {
                replacement.set_webauthn_host(existing_webauthn);
            }
            let _ = self.orchestrator.replace_engine(replacement);
        }
        self
    }

    /// Returns the explicitly configured JS worker executable path override, if any.
    #[must_use]
    pub fn js_worker_executable(&self) -> Option<&Path> {
        self.js_worker_executable.as_deref()
    }

    /// Configures a custom compliance [`AuditSink`] (for example, [`browser_core::InMemoryAuditSink`]
    /// with a custom capacity, `FileAuditSink` when `desktop-profiles` is enabled, or
    /// `RedbAuditSink` when `persistence` is enabled).
    #[must_use]
    pub fn with_audit_sink(mut self, audit_sink: Box<dyn AuditSink>) -> Self {
        self.orchestrator.set_audit_sink_boxed(audit_sink);
        self
    }

    /// Configures a custom Pure-Rust [`WasiSandbox`] backend (defaulting to
    /// [`agent_mcp::default_wasi_sandbox`], which selects `WasmiWasiSandbox` when the
    /// `wasmi` feature is enabled or fail-closed [`agent_mcp::UnavailableWasiSandbox`]
    /// otherwise).
    #[must_use]
    pub fn with_wasi_sandbox(mut self, wasi_sandbox: Box<dyn WasiSandbox>) -> Self {
        self.orchestrator.set_wasi_sandbox_boxed(wasi_sandbox);
        self
    }

    /// Configures the [`WasiResourceLimits`] enforced for [`Self::run_wasi_tool`].
    #[must_use]
    pub fn with_wasi_limits(mut self, limits: WasiResourceLimits) -> Self {
        self.orchestrator.set_wasi_limits(limits.clone());
        self.wasi_limits = limits;
        self
    }

    /// Configures a custom [`TerminalBackend`] implementation (defaulting to
    /// `PolicyCheckingTerminalBackend` on Desktop with `desktop-profiles`, or
    /// [`browser_core::DisabledTerminalBackend`] otherwise).
    #[must_use]
    pub fn with_terminal_backend(mut self, terminal_backend: Box<dyn TerminalBackend>) -> Self {
        self.orchestrator
            .set_terminal_backend_boxed(terminal_backend);
        self
    }

    /// Attaches a [`DesktopOsTerminalRunner`] on [`AppHostTarget::Desktop`]; fails closed with
    /// [`CoreError::TaintBlocked`] on mobile targets or [`CoreError::ConfigError`] on invalid config.
    ///
    /// # Errors
    /// Returns [`CoreError::TaintBlocked`] on non-desktop targets or [`CoreError::ConfigError`].
    #[cfg(feature = "desktop-profiles")]
    pub fn with_desktop_os_terminal_runner(
        mut self,
        runner_config: DesktopTerminalRunnerConfig,
    ) -> Result<Self, CoreError> {
        if self.host_target != AppHostTarget::Desktop {
            return Err(CoreError::TaintBlocked(
                "DesktopOsTerminalRunner is only available on AppHostTarget::Desktop; use WasiSandbox instead"
                    .to_owned(),
            ));
        }
        let runner = DesktopOsTerminalRunner::new(runner_config)?;
        let guarded = PolicyCheckingTerminalBackend::new(
            DeviceFormFactor::Desktop,
            self.sandbox_execution_policy(),
            runner,
        );
        self.orchestrator
            .set_terminal_backend_boxed(Box::new(guarded));
        Ok(self)
    }

    /// Overrides the configured non-secret BYOK [`VaultConfig`] metadata on the unified
    /// [`SharedStateOrchestrator`].
    #[must_use]
    pub fn with_vault_config(mut self, vault_config: VaultConfig) -> Self {
        self.orchestrator.set_vault_config(vault_config);
        self
    }

    /// Replaces the configured non-secret BYOK [`VaultConfig`] metadata at runtime on the unified
    /// [`SharedStateOrchestrator`].
    pub fn set_vault_config(&mut self, vault_config: VaultConfig) {
        self.orchestrator.set_vault_config(vault_config);
    }

    /// Returns a shared reference to the configured non-secret BYOK [`VaultConfig`] metadata.
    #[must_use]
    pub const fn vault_config(&self) -> &VaultConfig {
        self.orchestrator.vault_config()
    }

    /// Overrides the configured [`RightsPolicyEvaluator`] on the unified
    /// [`SharedStateOrchestrator`].
    #[must_use]
    pub fn with_rights_evaluator(mut self, evaluator: RightsPolicyEvaluator) -> Self {
        self.orchestrator.set_rights_evaluator(evaluator);
        self
    }

    /// Replaces the configured [`RightsPolicyEvaluator`] at runtime on the unified
    /// [`SharedStateOrchestrator`].
    pub fn set_rights_evaluator(&mut self, evaluator: RightsPolicyEvaluator) {
        self.orchestrator.set_rights_evaluator(evaluator);
    }

    /// Returns a shared reference to the configured [`RightsPolicyEvaluator`].
    #[must_use]
    pub fn rights_evaluator(&self) -> &RightsPolicyEvaluator {
        self.orchestrator.rights_evaluator()
    }

    /// Returns the configured [`WasiResourceLimits`] applied to [`Self::run_wasi_tool`].
    #[must_use]
    pub const fn wasi_limits(&self) -> &WasiResourceLimits {
        &self.wasi_limits
    }

    /// Returns the active [`SandboxExecutionPolicy`] derived from [`BrowserConfig`],
    /// [`AppHostTarget`], and the compile-time `desktop-profiles` feature flag.
    #[must_use]
    pub const fn sandbox_execution_policy(&self) -> SandboxExecutionPolicy {
        let desktop_terminal_enabled = cfg!(feature = "desktop-profiles")
            && matches!(self.host_target, AppHostTarget::Desktop);
        SandboxExecutionPolicy::new(self.config.privacy.strict_taint_firewall)
            .with_desktop_terminal(desktop_terminal_enabled)
    }

    /// Returns a shared reference to the configured compliance [`AuditSink`].
    #[must_use]
    pub fn audit_sink(&self) -> &dyn AuditSink {
        self.orchestrator.audit_sink()
    }

    /// Returns a shared reference to the configured [`WasiSandbox`].
    #[must_use]
    pub fn wasi_sandbox(&self) -> &dyn WasiSandbox {
        self.orchestrator.wasi_sandbox()
    }

    /// Returns a shared reference to the configured [`TerminalBackend`].
    #[must_use]
    pub fn terminal_backend(&self) -> &dyn TerminalBackend {
        self.orchestrator.terminal_backend()
    }

    /// Returns a shared reference to the active [`BrowserConfig`].
    #[must_use]
    pub const fn config(&self) -> &BrowserConfig {
        &self.config
    }

    /// Returns a shared reference to the wired [`SharedStateOrchestrator`].
    #[must_use]
    pub const fn orchestrator(&self) -> &SharedStateOrchestrator<PureRustWebEngine> {
        &self.orchestrator
    }

    /// Returns a mutable reference to the wired [`SharedStateOrchestrator`].
    pub fn orchestrator_mut(&mut self) -> &mut SharedStateOrchestrator<PureRustWebEngine> {
        &mut self.orchestrator
    }

    /// Returns a shared reference to the [`BrowserTabManager`] (`InMemoryTabManager` by default,
    /// or `browser_core::RedbTabManager` when attached under `persistence`).
    #[must_use]
    pub const fn tabs(&self) -> &BrowserTabManager {
        &self.tabs
    }

    /// Returns a mutable reference to the [`BrowserTabManager`] (`InMemoryTabManager` by default,
    /// or `browser_core::RedbTabManager` when attached under `persistence`).
    pub fn tabs_mut(&mut self) -> &mut BrowserTabManager {
        &mut self.tabs
    }

    /// Exposes the taint firewall for policy evaluation.
    #[must_use]
    pub fn taint_firewall(&self) -> &dyn TaintFirewall {
        self.orchestrator.taint_firewall()
    }
}
