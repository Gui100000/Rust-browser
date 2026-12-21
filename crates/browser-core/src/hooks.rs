//! Pure-Rust in-process lifecycle event bus and synchronous hook execution.
//!
//! Provides deterministic, ordered hook dispatch for all 7 browser lifecycle events
//! without external runtimes, C/C++ FFI, or desktop-only assumptions.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use crate::handoff::HandoffReason;
use crate::tab::TabId;
use crate::taint::{ActionSensitivity, TrustLevel};

/// Typed lifecycle events emitted at browser and agent orchestration boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum LifecycleEvent {
    /// Fired before navigating a tab or engine to a validated URL.
    OnNavigate {
        /// Identifier of the tab being navigated.
        tab_id: TabId,
        /// Target URL for the navigation request.
        url: String,
        /// Provenance trust tier of the caller or data initiating navigation.
        trust: TrustLevel,
    },
    /// Fired after navigation completes and the semantic DOM graph is ready.
    OnDomReady {
        /// Identifier of the tab whose DOM is ready.
        tab_id: TabId,
        /// Final URL loaded in the tab.
        url: String,
        /// Merkle root hash of the extracted semantic DOM graph.
        root_hash: u64,
    },
    /// Fired when a download action is requested.
    OnDownload {
        /// Identifier of the tab initiating the download.
        tab_id: TabId,
        /// Source URL of the download.
        url: String,
        /// Optional suggested filename for the downloaded resource.
        filename: Option<String>,
        /// Provenance trust tier of the download trigger.
        trust: TrustLevel,
    },
    /// Fired after a document has been normalized into a 4-channel bundle.
    On4ChannelNormalized {
        /// Original source URI of the normalized document.
        source_uri: String,
        /// Detected MIME type of the document.
        mime_type: String,
        /// Byte length of the extracted Markdown channel.
        markdown_len: usize,
        /// Number of extracted code blocks with preserved indentation.
        code_block_count: usize,
    },
    /// Fired once when the browser transitions into `WaitingForHuman` handoff state.
    OnHandoff {
        /// Identifier of the tab requesting human intervention.
        tab_id: TabId,
        /// Structured reason why control was handed off to the human operator.
        reason: HandoffReason,
        /// Human-readable prompt explaining what action is needed.
        prompt: String,
    },
    /// Fired when the anti-loop circuit breaker trips after repeated non-mutating actions.
    OnCircuitBreakerTrip {
        /// Identifier of the tab where the loop was detected.
        tab_id: TabId,
        /// Repeated semantic DOM Merkle root hash observed at trip time.
        root_hash: u64,
        /// Number of consecutive non-mutating actions recorded before tripping.
        consecutive_repeats: u32,
    },
    /// Fired when evaluating a sensitive action alongside the taint firewall.
    OnSensitiveAction {
        /// Name or description of the sensitive action being evaluated.
        action: String,
        /// Sensitivity tier of the action.
        sensitivity: ActionSensitivity,
        /// Provenance trust tier of the data driving the action.
        trust: TrustLevel,
        /// Human-readable provenance label describing where the input originated.
        provenance: String,
    },
}

impl LifecycleEvent {
    /// Returns the canonical snake_case lifecycle hook name for this event.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::OnNavigate { .. } => "on_navigate",
            Self::OnDomReady { .. } => "on_dom_ready",
            Self::OnDownload { .. } => "on_download",
            Self::On4ChannelNormalized { .. } => "on_4channel_normalized",
            Self::OnHandoff { .. } => "on_handoff",
            Self::OnCircuitBreakerTrip { .. } => "on_circuit_breaker_trip",
            Self::OnSensitiveAction { .. } => "on_sensitive_action",
        }
    }
}

/// Decision returned by a [`LifecycleHook`] when inspecting a [`LifecycleEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum HookDecision {
    /// Permit execution to proceed to the next registered hook or operation.
    Continue,
    /// Immediately halt execution and reject the action with `reason`.
    Block {
        /// Explanation for why the hook blocked the operation.
        reason: String,
    },
    /// Pause agent execution and escalate to human-in-the-loop approval with `reason`.
    RequireHumanApproval {
        /// Explanation for why human confirmation is required.
        reason: String,
    },
}

impl HookDecision {
    /// Returns `true` if this decision permits execution to continue.
    #[must_use]
    pub const fn is_continue(&self) -> bool {
        matches!(self, Self::Continue)
    }

    /// Returns `true` if this decision short-circuits execution (`Block` or `RequireHumanApproval`).
    #[must_use]
    pub const fn is_blocking(&self) -> bool {
        !self.is_continue()
    }
}

/// Synchronous lifecycle hook interface for inspecting and gating browser events.
pub trait LifecycleHook: Send + Sync {
    /// Returns a human-readable identifier for this hook.
    fn name(&self) -> &str;

    /// Evaluates `event` and returns a [`HookDecision`].
    fn on_event(&self, event: &LifecycleEvent) -> HookDecision;
}

/// Deterministic in-memory lifecycle hook bus executing hooks in registration order.
///
/// Short-circuits immediately on the first [`HookDecision::Block`] or
/// [`HookDecision::RequireHumanApproval`]. Suppresses all dispatches when disabled
/// or paused (e.g., under Zero-Token Sleep while waiting for human intervention).
///
/// # Examples
///
/// ```
/// use browser_core::{
///     HookDecision, InMemoryHookBus, LifecycleEvent, LifecycleHook, TabId, TrustLevel,
/// };
///
/// struct BlockUntrustedNav;
///
/// impl LifecycleHook for BlockUntrustedNav {
///     fn name(&self) -> &str {
///         "block_untrusted_nav"
///     }
///
///     fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
///         match event {
///             LifecycleEvent::OnNavigate {
///                 trust: TrustLevel::UntrustedWebContent,
///                 ..
///             } => HookDecision::Block {
///                 reason: "untrusted navigation blocked".to_owned(),
///             },
///             _ => HookDecision::Continue,
///         }
///     }
/// }
///
/// let bus = InMemoryHookBus::new();
/// bus.register(BlockUntrustedNav);
///
/// let event = LifecycleEvent::OnNavigate {
///     tab_id: TabId(1),
///     url: "https://example.org".to_owned(),
///     trust: TrustLevel::UntrustedWebContent,
/// };
/// assert!(bus.dispatch(&event).is_blocking());
///
/// bus.set_paused(true);
/// assert_eq!(bus.dispatch(&event), HookDecision::Continue);
/// ```
#[derive(Clone)]
pub struct InMemoryHookBus {
    inner: Arc<InMemoryHookBusInner>,
}

struct InMemoryHookBusInner {
    hooks: RwLock<Vec<Arc<dyn LifecycleHook>>>,
    enabled: AtomicBool,
    paused: AtomicBool,
}

impl Default for InMemoryHookBus {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for InMemoryHookBus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hooks = self.snapshot_hooks();
        let hook_names: Vec<&str> = hooks.iter().map(|h| h.name()).collect();
        f.debug_struct("InMemoryHookBus")
            .field("hooks", &hook_names)
            .field("enabled", &self.is_enabled())
            .field("paused", &self.is_paused())
            .finish()
    }
}

impl InMemoryHookBus {
    /// Creates an enabled, unpaused [`InMemoryHookBus`] with no registered hooks.
    #[must_use]
    pub fn new() -> Self {
        Self::with_enabled(true)
    }

    /// Creates an [`InMemoryHookBus`] with explicit initial `enabled` state.
    #[must_use]
    pub fn with_enabled(enabled: bool) -> Self {
        Self {
            inner: Arc::new(InMemoryHookBusInner {
                hooks: RwLock::new(Vec::new()),
                enabled: AtomicBool::new(enabled),
                paused: AtomicBool::new(false),
            }),
        }
    }

    /// Returns whether lifecycle hook dispatch is enabled by configuration.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::Acquire)
    }

    /// Enables or disables lifecycle hook dispatch.
    pub fn set_enabled(&self, enabled: bool) {
        self.inner.enabled.store(enabled, Ordering::Release);
    }

    /// Returns whether hook dispatch is currently paused (e.g., during Zero-Token Sleep).
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.inner.paused.load(Ordering::Acquire)
    }

    /// Sets the pause flag used to suppress agent-facing hooks during Zero-Token Sleep.
    pub fn set_paused(&self, paused: bool) {
        self.inner.paused.store(paused, Ordering::Release);
    }

    /// Registers a [`LifecycleHook`] at the end of the deterministic execution chain.
    pub fn register<H: LifecycleHook + 'static>(&self, hook: H) {
        self.register_arc(Arc::new(hook));
    }

    /// Registers a boxed [`LifecycleHook`] at the end of the deterministic execution chain.
    pub fn register_boxed(&self, hook: Box<dyn LifecycleHook>) {
        self.register_arc(Arc::from(hook));
    }

    /// Registers a shared `Arc` [`LifecycleHook`] at the end of the deterministic execution chain.
    pub fn register_arc(&self, hook: Arc<dyn LifecycleHook>) {
        self.inner
            .hooks
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    /// Returns a cloned snapshot of all registered hooks in registration order, dropping the
    /// internal read lock before returning.
    #[must_use]
    pub fn snapshot_hooks(&self) -> Vec<Arc<dyn LifecycleHook>> {
        self.inner
            .hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Returns the number of registered hooks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no hooks are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner
            .hooks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }

    /// Synchronously dispatches `event` to all registered hooks in registration order.
    ///
    /// Returns [`HookDecision::Continue`] without invoking any hooks if the bus is
    /// disabled or paused. Snapshots the hook list under a short read lock, drops the
    /// lock guard, and invokes [`LifecycleHook::on_event`] outside all locks,
    /// short-circuiting immediately on the first non-`Continue` decision.
    #[must_use]
    pub fn dispatch(&self, event: &LifecycleEvent) -> HookDecision {
        if !self.is_enabled() || self.is_paused() {
            return HookDecision::Continue;
        }
        let hooks = self.snapshot_hooks();
        for hook in &hooks {
            let decision = hook.on_event(event);
            if decision.is_blocking() {
                return decision;
            }
        }
        HookDecision::Continue
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    struct RecordingHook {
        name: String,
        log: Arc<Mutex<Vec<String>>>,
        decision: HookDecision,
    }

    impl LifecycleHook for RecordingHook {
        fn name(&self) -> &str {
            &self.name
        }

        fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
            self.log
                .lock()
                .expect("mutex should not be poisoned")
                .push(format!("{}:{}", self.name, event.kind_name()));
            self.decision.clone()
        }
    }

    #[test]
    fn dispatches_in_registration_order_and_short_circuits_on_block() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let bus = InMemoryHookBus::new();

        bus.register(RecordingHook {
            name: "first".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::Continue,
        });
        bus.register(RecordingHook {
            name: "blocker".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::Block {
                reason: "blocked by policy".to_owned(),
            },
        });
        bus.register(RecordingHook {
            name: "never_called".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::Continue,
        });

        let event = LifecycleEvent::OnNavigate {
            tab_id: TabId(1),
            url: "https://example.org".to_owned(),
            trust: TrustLevel::UserDirect,
        };
        let decision = bus.dispatch(&event);
        assert_eq!(
            decision,
            HookDecision::Block {
                reason: "blocked by policy".to_owned()
            }
        );
        assert_eq!(
            *log.lock().expect("mutex"),
            vec!["first:on_navigate", "blocker:on_navigate"]
        );
    }

    #[test]
    fn short_circuits_on_require_human_approval() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let bus = InMemoryHookBus::new();

        bus.register(RecordingHook {
            name: "hitl_gate".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::RequireHumanApproval {
                reason: "confirm download".to_owned(),
            },
        });
        bus.register(RecordingHook {
            name: "after_gate".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::Continue,
        });

        let event = LifecycleEvent::OnDownload {
            tab_id: TabId(2),
            url: "https://example.org/file.pdf".to_owned(),
            filename: Some("file.pdf".to_owned()),
            trust: TrustLevel::UserDirect,
        };
        let decision = bus.dispatch(&event);
        assert_eq!(
            decision,
            HookDecision::RequireHumanApproval {
                reason: "confirm download".to_owned()
            }
        );
        assert_eq!(*log.lock().expect("mutex"), vec!["hitl_gate:on_download"]);
    }

    #[test]
    fn disabled_or_paused_bus_suppresses_all_dispatches() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let bus = InMemoryHookBus::new();
        bus.register(RecordingHook {
            name: "audit".to_owned(),
            log: Arc::clone(&log),
            decision: HookDecision::Block {
                reason: "would block".to_owned(),
            },
        });

        let event = LifecycleEvent::OnDomReady {
            tab_id: TabId(1),
            url: "https://example.org".to_owned(),
            root_hash: 42,
        };

        bus.set_paused(true);
        assert_eq!(bus.dispatch(&event), HookDecision::Continue);
        assert!(log.lock().expect("mutex").is_empty());

        bus.set_paused(false);
        bus.set_enabled(false);
        assert_eq!(bus.dispatch(&event), HookDecision::Continue);
        assert!(log.lock().expect("mutex").is_empty());

        bus.set_enabled(true);
        assert!(matches!(bus.dispatch(&event), HookDecision::Block { .. }));
        assert_eq!(log.lock().expect("mutex").len(), 1);
    }

    #[test]
    fn covers_all_seven_lifecycle_event_kinds() {
        let events = [
            LifecycleEvent::OnNavigate {
                tab_id: TabId(1),
                url: "https://example.org".to_owned(),
                trust: TrustLevel::UserDirect,
            },
            LifecycleEvent::OnDomReady {
                tab_id: TabId(1),
                url: "https://example.org".to_owned(),
                root_hash: 1,
            },
            LifecycleEvent::OnDownload {
                tab_id: TabId(1),
                url: "https://example.org/a.zip".to_owned(),
                filename: Some("a.zip".to_owned()),
                trust: TrustLevel::UserDirect,
            },
            LifecycleEvent::On4ChannelNormalized {
                source_uri: "https://example.org/doc.md".to_owned(),
                mime_type: "text/markdown".to_owned(),
                markdown_len: 120,
                code_block_count: 1,
            },
            LifecycleEvent::OnHandoff {
                tab_id: TabId(1),
                reason: HandoffReason::CaptchaDetected,
                prompt: "Solve CAPTCHA".to_owned(),
            },
            LifecycleEvent::OnCircuitBreakerTrip {
                tab_id: TabId(1),
                root_hash: 99,
                consecutive_repeats: 3,
            },
            LifecycleEvent::OnSensitiveAction {
                action: "submit_payment".to_owned(),
                sensitivity: ActionSensitivity::PaymentOrDestructive,
                trust: TrustLevel::UntrustedWebContent,
                provenance: "dom:button#pay".to_owned(),
            },
        ];

        let names: Vec<&str> = events.iter().map(LifecycleEvent::kind_name).collect();
        assert_eq!(
            names,
            vec![
                "on_navigate",
                "on_dom_ready",
                "on_download",
                "on_4channel_normalized",
                "on_handoff",
                "on_circuit_breaker_trip",
                "on_sensitive_action",
            ]
        );
    }

    #[test]
    fn snapshot_dispatch_allows_reentrant_mutation_and_shares_atomic_state_across_clones() {
        struct ReentrantHook {
            bus: InMemoryHookBus,
            log: Arc<Mutex<Vec<String>>>,
        }

        impl LifecycleHook for ReentrantHook {
            fn name(&self) -> &'static str {
                "reentrant"
            }

            fn on_event(&self, event: &LifecycleEvent) -> HookDecision {
                // Mutating hooks and atomic pause flag inside on_event must not deadlock
                // because snapshot dispatch drops the RwLock read guard before invoking hooks.
                self.bus.set_paused(true);
                self.bus.register(RecordingHook {
                    name: "added_during_dispatch".to_owned(),
                    log: Arc::clone(&self.log),
                    decision: HookDecision::Continue,
                });
                self.log
                    .lock()
                    .expect("mutex")
                    .push(format!("reentrant:{}", event.kind_name()));
                HookDecision::Continue
            }
        }

        let log = Arc::new(Mutex::new(Vec::new()));
        let bus = InMemoryHookBus::new();
        let cloned = bus.clone();

        bus.register(ReentrantHook {
            bus: cloned.clone(),
            log: Arc::clone(&log),
        });

        let event = LifecycleEvent::OnNavigate {
            tab_id: TabId(1),
            url: "https://example.org".to_owned(),
            trust: TrustLevel::UserDirect,
        };
        assert_eq!(bus.dispatch(&event), HookDecision::Continue);
        assert!(bus.is_paused());
        assert!(cloned.is_paused());
        assert_eq!(bus.len(), 2);
        assert_eq!(*log.lock().expect("mutex"), vec!["reentrant:on_navigate"]);

        // Subsequent dispatch is suppressed via shared AtomicBool until unpaused.
        assert_eq!(cloned.dispatch(&event), HookDecision::Continue);
        assert_eq!(log.lock().expect("mutex").len(), 1);

        cloned.set_paused(false);
        assert!(!bus.is_paused());
    }
}
