//! Shared [`BrowserAppSession`] boundary implementing [`agent_mcp::OrchestratorHost`] for live
//! loopback MCP HTTP, CDP, and MCP stdio transports.
//!
//! Hosts an isolated per-tab [`agent_mcp::AsyncSharedStateOrchestrator`] backed by
//! [`web_engine::AsyncPureRustWebEngineFactory`] alongside the full [`BrowserApp`] (including
//! `RedbTabManager`, vaults, bookmarks, history, and [`browser_ui::HeadlessUiShell`]) behind
//! `Arc<Mutex<BrowserApp>>`. Concurrent HTTP MCP and CDP requests on separate tabs execute in
//! parallel without holding the `BrowserApp` mutex; the mutex is acquired only briefly after
//! dispatch for metadata and UI reconciliation and never across blocking socket I/O, `.await`,
//! or GUI wake-up callbacks.

mod builder;
mod handoff;
mod host;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use agent_mcp::{AsyncOrchestratorHost, AsyncSharedStateOrchestrator};
use browser_core::{ControlMode, HandoffState, ViewportSize};
use web_engine::AsyncPureRustWebEngineFactory;

use crate::BrowserApp;

use builder::{apply_runtime_settings_to_async_orchestrator, build_async_orchestrator_from_app};

#[cfg_attr(
    not(all(
        feature = "gui-wgpu",
        not(any(target_os = "android", target_os = "ios"))
    )),
    allow(unused_imports)
)]
pub(crate) use handoff::AsyncHandoffResolutionRequest;

/// Notification payload emitted after a background transport mutates [`BrowserAppSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionWakeupReason {
    /// `true` when the orchestrator is currently paused in [`HandoffState::WaitingForHuman`].
    pub waiting_for_human: bool,
}

/// Callback invoked after background transport mutations release the [`BrowserApp`] mutex.
pub type WakeupCallback = Arc<dyn Fn(SessionWakeupReason) + Send + Sync>;

/// Callback invoked by loopback `POST /control/attach` to request desktop surface re-attachment.
pub type AttachCallback = Arc<dyn Fn(ViewportSize) -> Result<(), String> + Send + Sync>;

/// Callback invoked when loopback `POST /control/shutdown` requests clean desktop host shutdown.
pub type ShutdownCallback = Arc<dyn Fn() + Send + Sync>;

/// Thread-safe session wrapper hosting an isolated per-tab
/// [`AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>`] alongside a full
/// [`BrowserApp`] behind `Arc<Mutex<BrowserApp>>` so live loopback MCP HTTP, CDP, MCP stdio,
/// and desktop GUI share one authoritative application state.
///
/// Implements [`agent_mcp::OrchestratorHost`]: live HTTP MCP and CDP requests execute concurrently
/// on per-tab async engines without holding the [`BrowserApp`] mutex, acquiring the mutex only
/// briefly after dispatch for metadata and UI reconciliation and never across blocking socket I/O,
/// `.await`, or GUI wake-ups.
#[derive(Clone)]
pub struct BrowserAppSession {
    app: Arc<Mutex<BrowserApp>>,
    async_orchestrator: Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>>,
    async_host: AsyncOrchestratorHost<AsyncPureRustWebEngineFactory>,
    last_reconciled_epoch: Arc<AtomicU64>,
    wakeup_callback: Arc<Mutex<Option<WakeupCallback>>>,
    attach_callback: Arc<Mutex<Option<AttachCallback>>>,
    shutdown_callback: Arc<Mutex<Option<ShutdownCallback>>>,
}

impl BrowserAppSession {
    /// Wraps an owned [`BrowserApp`] in a new shared [`BrowserAppSession`], seeding an isolated
    /// per-tab [`AsyncSharedStateOrchestrator`] with the app's open tabs, policies, hooks,
    /// skills, and shared compliance audit sink.
    #[must_use]
    pub fn new(app: BrowserApp) -> Self {
        let async_orchestrator = build_async_orchestrator_from_app(&app);
        let initial_epoch = async_orchestrator.reconciliation_epoch();
        let async_host = AsyncOrchestratorHost::new(Arc::clone(&async_orchestrator));
        Self {
            app: Arc::new(Mutex::new(app)),
            async_orchestrator,
            async_host,
            last_reconciled_epoch: Arc::new(AtomicU64::new(initial_epoch)),
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
            shutdown_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Wraps an existing `Arc<Mutex<BrowserApp>>` handle in a [`BrowserAppSession`], seeding an
    /// isolated per-tab [`AsyncSharedStateOrchestrator`] from the current app state.
    #[must_use]
    pub fn from_shared(app: Arc<Mutex<BrowserApp>>) -> Self {
        let async_orchestrator = app
            .lock()
            .map(|guard| build_async_orchestrator_from_app(&guard))
            .unwrap_or_else(|_| {
                Arc::new(AsyncSharedStateOrchestrator::new(
                    AsyncPureRustWebEngineFactory::new(),
                ))
            });
        let initial_epoch = async_orchestrator.reconciliation_epoch();
        let async_host = AsyncOrchestratorHost::new(Arc::clone(&async_orchestrator));
        Self {
            app,
            async_orchestrator,
            async_host,
            last_reconciled_epoch: Arc::new(AtomicU64::new(initial_epoch)),
            wakeup_callback: Arc::new(Mutex::new(None)),
            attach_callback: Arc::new(Mutex::new(None)),
            shutdown_callback: Arc::new(Mutex::new(None)),
        }
    }

    /// Returns a shared reference to the underlying `Arc<Mutex<BrowserApp>>`.
    #[must_use]
    pub const fn app(&self) -> &Arc<Mutex<BrowserApp>> {
        &self.app
    }

    /// Returns a shared reference to the live per-tab
    /// [`AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>`].
    #[must_use]
    pub const fn async_orchestrator(
        &self,
    ) -> &Arc<AsyncSharedStateOrchestrator<AsyncPureRustWebEngineFactory>> {
        &self.async_orchestrator
    }

    /// Snapshots runtime settings from [`BrowserApp`] under a brief lock, releases the mutex, and
    /// applies them to [`Self::async_orchestrator`] and its tab factory.
    pub fn sync_settings_from_app(&self) {
        let snapshot = self
            .app
            .lock()
            .ok()
            .map(|app| app.runtime_settings_sync_snapshot());
        if let Some(settings) = snapshot {
            apply_runtime_settings_to_async_orchestrator(&self.async_orchestrator, &settings);
        }
    }

    fn active_async_handoff_state(&self) -> HandoffState {
        self.async_orchestrator
            .active_tab_id()
            .and_then(|id| self.async_orchestrator.tab_handoff_state(id).ok())
            .unwrap_or(HandoffState::Active {
                mode: ControlMode::HeadlessGrounding,
            })
    }

    fn reconcile_from_async_orchestrator_with_state(&self) -> (bool, HandoffState) {
        let observed_epoch = self.async_orchestrator.reconciliation_epoch();
        let snapshots = self.async_orchestrator.tab_targets_snapshot();
        let handoff_state = self.active_async_handoff_state();
        let state_changed = if let Ok(mut app) = self.app.lock() {
            if observed_epoch < self.last_reconciled_epoch.load(Ordering::Acquire) {
                false
            } else {
                let changed = app.reconcile_from_snapshots(&snapshots, handoff_state);
                self.last_reconciled_epoch
                    .fetch_max(observed_epoch, Ordering::AcqRel);
                changed
            }
        } else {
            false
        };
        (state_changed, handoff_state)
    }

    /// Snapshots tab targets and the active tab's [`HandoffState`] from
    /// [`Self::async_orchestrator`] and reconciles them into [`BrowserApp`] (including mirroring
    /// `WaitingForHuman` / `Active` transitions into `app.orchestrator`) without holding the
    /// [`BrowserApp`] mutex across async orchestrator locks or emitting a GUI wakeup callback.
    ///
    /// Returns `true` if tab, handoff, or viewport accessibility state changed.
    pub fn reconcile_from_async_orchestrator(&self) -> bool {
        let (state_changed, _) = self.reconcile_from_async_orchestrator_with_state();
        state_changed
    }

    fn reconcile_after_async_dispatch(&self) {
        let current_epoch = self.async_orchestrator.reconciliation_epoch();
        if current_epoch <= self.last_reconciled_epoch.load(Ordering::Acquire) {
            return;
        }
        let (state_changed, handoff_state) = self.reconcile_from_async_orchestrator_with_state();
        let waiting_for_human = matches!(handoff_state, HandoffState::WaitingForHuman { .. });
        if state_changed || waiting_for_human {
            self.notify_wakeup(waiting_for_human);
        }
    }

    /// Registers or clears the event-driven GUI wake-up callback invoked after background
    /// transport mutations release the [`BrowserApp`] mutex.
    pub fn set_wakeup_callback(&self, callback: Option<WakeupCallback>) {
        if let Ok(mut slot) = self.wakeup_callback.lock() {
            *slot = callback;
        }
    }

    /// Registers or clears the callback used by loopback `POST /control/attach` to send
    /// `UiHostCommand::AttachSurface` to the persistent main-thread GUI event loop.
    pub fn set_attach_callback(&self, callback: Option<AttachCallback>) {
        if let Ok(mut slot) = self.attach_callback.lock() {
            *slot = callback;
        }
    }

    /// Registers or clears the callback used to forward loopback `POST /control/shutdown` to
    /// `UiHostCommand::Shutdown` when a desktop GUI host is active.
    pub fn set_shutdown_callback(&self, callback: Option<ShutdownCallback>) {
        if let Ok(mut slot) = self.shutdown_callback.lock() {
            *slot = callback;
        }
    }

    /// Invokes the registered desktop host shutdown callback (if any) without holding the
    /// [`BrowserApp`] mutex, returning `true` if a callback was active and invoked.
    #[must_use]
    pub fn request_host_shutdown(&self) -> bool {
        let cb = self
            .shutdown_callback
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(callback) = cb {
            callback();
            true
        } else {
            false
        }
    }

    /// Invokes the registered wake-up callback (if any) without holding the [`BrowserApp`] mutex.
    pub fn notify_wakeup(&self, waiting_for_human: bool) {
        let cb = self
            .wakeup_callback
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().map(Arc::clone));
        if let Some(callback) = cb {
            callback(SessionWakeupReason { waiting_for_human });
        }
    }
}

impl BrowserApp {
    /// Consumes this [`BrowserApp`] and wraps it in an `Arc<BrowserAppSession>` suitable for
    /// sharing across live loopback MCP HTTP, CDP, MCP stdio, and desktop GUI without dropping
    /// persistence, vaults, bookmarks, history, or UI state.
    #[must_use]
    pub fn into_live_session(self) -> Arc<BrowserAppSession> {
        Arc::new(BrowserAppSession::new(self))
    }
}
