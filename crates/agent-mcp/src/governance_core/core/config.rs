use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use browser_core::{
    ActorIdentity, AgentConfig, AgentDisclosure, ControlMode, DeviceFormFactor,
    DisabledTerminalBackend, HandoffState, InMemoryHookBus, InMemorySkillRegistry,
    NavigationPolicy, PolicyCheckingWasiSandbox, RightsPolicyEvaluator, SandboxExecutionPolicy,
    TaintFirewall, TerminalBackend, VaultConfig, WasiResourceLimits, WasiSandbox,
};
use file_normalizer::{DocumentNormalizer, PlainTextNormalizer};

use crate::protocol::ClientCapabilities;

use super::super::{DEFAULT_AGENT_DISCLOSURE_NAME, GovernanceCore};

impl GovernanceCore {
    pub(crate) fn new<F: TaintFirewall + 'static>(
        taint_firewall: F,
        navigation_policy: NavigationPolicy,
        config: &AgentConfig,
    ) -> Self {
        let mut skill_registry = InMemorySkillRegistry::new();
        if config.skills_enabled {
            let _ = browser_core::register_builtin_modern_web_guidance(&mut skill_registry);
        }
        Self {
            taint_firewall: Arc::new(taint_firewall),
            navigation_policy,
            rights_evaluator: Arc::new(RightsPolicyEvaluator::default()),
            normalizer: Arc::new(PlainTextNormalizer),
            hook_bus: InMemoryHookBus::with_enabled(config.hooks_enabled),
            skill_registry,
            skills_enabled: config.skills_enabled,
            vault_config: VaultConfig::default(),
            device_form_factor: DeviceFormFactor::Desktop,
            sandbox_policy: SandboxExecutionPolicy::default(),
            wasi_limits: WasiResourceLimits::default(),
            wasi_sandbox: Arc::new(PolicyCheckingWasiSandbox::with_noop(
                DeviceFormFactor::Desktop,
                SandboxExecutionPolicy::default(),
            )),
            custom_wasi_sandbox: false,
            terminal_backend: Arc::new(DisabledTerminalBackend),
            client_capabilities: ClientCapabilities::default(),
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: 1,
        }
    }

    /// Returns a lightweight sans-I/O execution snapshot sharing `Arc`-backed policy, sandbox,
    /// and [`InMemoryHookBus`] handles so [`crate::AsyncSharedStateOrchestrator`] can drop its
    /// `GovernanceCore` read lock before invoking [`Self::execute_sans_io_mcp_tool`] (which may
    /// execute WASI sandboxes or [`browser_core::LifecycleHook::on_event`] callbacks).
    pub(crate) fn snapshot_for_sans_io(&self) -> Self {
        Self {
            taint_firewall: Arc::clone(&self.taint_firewall),
            navigation_policy: self.navigation_policy.clone(),
            rights_evaluator: Arc::clone(&self.rights_evaluator),
            normalizer: Arc::clone(&self.normalizer),
            hook_bus: self.hook_bus.clone(),
            skill_registry: self.skill_registry.clone(),
            skills_enabled: self.skills_enabled,
            vault_config: self.vault_config.clone(),
            device_form_factor: self.device_form_factor,
            sandbox_policy: self.sandbox_policy,
            wasi_limits: self.wasi_limits.clone(),
            wasi_sandbox: Arc::clone(&self.wasi_sandbox),
            custom_wasi_sandbox: self.custom_wasi_sandbox,
            terminal_backend: Arc::clone(&self.terminal_backend),
            client_capabilities: self.client_capabilities,
            active_handoff_tickets: BTreeMap::new(),
            completed_handoffs: BTreeMap::new(),
            completed_handoff_order: VecDeque::new(),
            next_handoff_id: self.next_handoff_id,
        }
    }

    pub(crate) fn set_device_form_factor(&mut self, form_factor: DeviceFormFactor) {
        self.device_form_factor = form_factor;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_sandbox_policy(&mut self, policy: SandboxExecutionPolicy) {
        self.sandbox_policy = policy;
        if !self.custom_wasi_sandbox {
            self.wasi_sandbox = Arc::new(PolicyCheckingWasiSandbox::with_noop(
                self.device_form_factor,
                self.sandbox_policy,
            ));
        }
    }

    pub(crate) fn set_normalizer_arc(&mut self, normalizer: Arc<dyn DocumentNormalizer>) {
        self.normalizer = normalizer;
    }

    pub(crate) fn set_wasi_limits(&mut self, limits: WasiResourceLimits) {
        self.wasi_limits = limits;
    }

    pub(crate) fn set_wasi_sandbox<W: WasiSandbox + 'static>(&mut self, sandbox: W) {
        self.set_wasi_sandbox_arc(Arc::new(sandbox));
    }

    pub(crate) fn set_wasi_sandbox_arc(&mut self, sandbox: Arc<dyn WasiSandbox>) {
        self.wasi_sandbox = sandbox;
        self.custom_wasi_sandbox = true;
    }

    pub(crate) fn set_terminal_backend<T: TerminalBackend + 'static>(&mut self, backend: T) {
        self.set_terminal_backend_arc(Arc::new(backend));
    }

    pub(crate) fn set_terminal_backend_arc(&mut self, backend: Arc<dyn TerminalBackend>) {
        self.terminal_backend = backend;
    }

    /// Resolves outbound AI [`AgentDisclosure`] metadata for a [`HandoffState`].
    #[must_use]
    pub(crate) fn agent_disclosure_for_state(state: HandoffState) -> Option<AgentDisclosure> {
        match state {
            HandoffState::Active {
                mode: ControlMode::AutonomousAgent,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "shared-state-orchestrator".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::HeadlessGrounding {
                    client_id: "headless-grounding".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::Collaborative,
            } => Some(AgentDisclosure::new(
                DEFAULT_AGENT_DISCLOSURE_NAME,
                env!("CARGO_PKG_VERSION"),
                ActorIdentity::AutonomousAgent {
                    agent_id: "collaborative-agent".to_owned(),
                },
            )),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            }
            | HandoffState::WaitingForHuman { .. } => None,
        }
    }
}
