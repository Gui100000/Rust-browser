//! AccessKit desktop adapter wiring for [`crate::AccessKitBridge`] and `accesskit_winit`.
//!
//! Bridges the thread-safe [`crate::AccessKitBridge`] update buffer produced by [`crate::HeadlessUiShell`]
//! into a live desktop OS accessibility sink (`accesskit_winit::Adapter` on Linux/macOS/Windows,
//! or an in-memory recording sink for headless CI verification).

use std::collections::BTreeMap;
use std::fmt;

use crate::accessibility::{AccessKitBridge, AccessibilitySnapshot, ViewportBounds};
use crate::shell::HeadlessUiShell;

/// Summary of a `winit::event::WindowEvent` recorded by [`RecordingAccessKitSink`] during
/// headless verification.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedWindowEvent {
    /// Window gained (`true`) or lost (`false`) OS keyboard focus.
    Focused(bool),
    /// Window inner size changed to `(width, height)` physical pixels.
    Resized {
        /// New physical width in pixels.
        width: u32,
        /// New physical height in pixels.
        height: u32,
    },
    /// Window moved to `(x, y)` physical screen coordinates.
    Moved {
        /// New physical X coordinate.
        x: i32,
        /// New physical Y coordinate.
        y: i32,
    },
    /// Any other `winit::event::WindowEvent` forwarded to the sink.
    Other,
}

/// Abstract sink receiving live [`accesskit::TreeUpdate`] payloads from [`DesktopAccessKitAdapter`].
///
/// Production desktop windows implement this trait over `accesskit_winit::Adapter`, while
/// headless tests use [`RecordingAccessKitSink`] to verify attach/detach forwarding semantics
/// without requiring an OS display server.
pub trait AccessKitForwardingSink {
    /// Forwards a single [`accesskit::TreeUpdate`] to the underlying OS accessibility layer.
    fn push_tree_update(&mut self, update: accesskit::TreeUpdate);

    /// Forwards a desktop `winit::event::WindowEvent` into the underlying OS accessibility adapter
    /// so window focus, resize, and move transitions stay synchronized with screen readers.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn process_window_event(
        &mut self,
        _window: Option<&winit::window::Window>,
        _event: &winit::event::WindowEvent,
    ) {
    }
}

/// Live OS accessibility sink wrapping [`accesskit_winit::Adapter`] for desktop `winit` windows.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub struct WinitAccessKitSink {
    adapter: accesskit_winit::Adapter,
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl fmt::Debug for WinitAccessKitSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinitAccessKitSink")
            .field("adapter", &"<accesskit_winit::Adapter>")
            .finish()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl WinitAccessKitSink {
    /// Constructs a [`WinitAccessKitSink`] from an initialized [`accesskit_winit::Adapter`].
    #[must_use]
    pub fn new(adapter: accesskit_winit::Adapter) -> Self {
        Self { adapter }
    }

    /// Creates a [`WinitAccessKitSink`] attached to a desktop `winit` window and event-loop proxy.
    #[must_use]
    pub fn with_event_loop_proxy<T: From<accesskit_winit::Event> + Send + 'static>(
        event_loop: &winit::event_loop::ActiveEventLoop,
        window: &winit::window::Window,
        proxy: winit::event_loop::EventLoopProxy<T>,
    ) -> Self {
        let adapter = accesskit_winit::Adapter::with_event_loop_proxy(event_loop, window, proxy);
        Self { adapter }
    }

    /// Forwards a `winit` window event into the underlying [`accesskit_winit::Adapter`].
    pub fn process_window_event(
        &mut self,
        window: &winit::window::Window,
        event: &winit::event::WindowEvent,
    ) {
        self.adapter.process_event(window, event);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl AccessKitForwardingSink for WinitAccessKitSink {
    fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
        self.adapter.update_if_active(|| update);
    }

    fn process_window_event(
        &mut self,
        window: Option<&winit::window::Window>,
        event: &winit::event::WindowEvent,
    ) {
        if let Some(window) = window {
            self.adapter.process_event(window, event);
        }
    }
}

/// Deterministic in-memory [`AccessKitForwardingSink`] for headless testing and diagnostics.
#[derive(Debug, Default)]
pub struct RecordingAccessKitSink {
    forwarded: Vec<accesskit::TreeUpdate>,
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    window_events: Vec<RecordedWindowEvent>,
}

impl RecordingAccessKitSink {
    /// Creates an empty [`RecordingAccessKitSink`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns all forwarded [`accesskit::TreeUpdate`] payloads in delivery order.
    #[must_use]
    pub fn updates(&self) -> &[accesskit::TreeUpdate] {
        &self.forwarded
    }

    /// Returns all forwarded `winit` window events recorded in delivery order.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    #[must_use]
    pub fn window_events(&self) -> &[RecordedWindowEvent] {
        &self.window_events
    }

    /// Returns the total count of forwarded [`accesskit::TreeUpdate`] payloads.
    #[must_use]
    pub fn len(&self) -> usize {
        self.forwarded.len()
    }

    /// Returns `true` when no updates have been forwarded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.forwarded.is_empty()
    }

    /// Clears all recorded updates and window events.
    pub fn clear(&mut self) {
        self.forwarded.clear();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        self.window_events.clear();
    }
}

impl AccessKitForwardingSink for RecordingAccessKitSink {
    fn push_tree_update(&mut self, update: accesskit::TreeUpdate) {
        self.forwarded.push(update);
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    fn process_window_event(
        &mut self,
        _window: Option<&winit::window::Window>,
        event: &winit::event::WindowEvent,
    ) {
        let recorded = match event {
            winit::event::WindowEvent::Focused(focused) => RecordedWindowEvent::Focused(*focused),
            winit::event::WindowEvent::Resized(size) => RecordedWindowEvent::Resized {
                width: size.width,
                height: size.height,
            },
            winit::event::WindowEvent::Moved(pos) => {
                RecordedWindowEvent::Moved { x: pos.x, y: pos.y }
            }
            _ => RecordedWindowEvent::Other,
        };
        self.window_events.push(recorded);
    }
}

/// Coordinates [`AccessKitBridge`] with a desktop [`AccessKitForwardingSink`] across
/// `Headless <-> Gui` attach/detach transitions and OS screen-reader activation cycles.
///
/// While attached (`self.sink` present), [`Self::process_window_event`] continues forwarding
/// window focus, resize, and move events to the live OS adapter even when tree publishing is
/// paused after `AccessibilityDeactivated`. [`Self::flush_pending`] and
/// [`Self::update_chrome_bounds_if_attached`] forward tree updates only while both attached and
/// tree publishing is active. When detached, forwarding stops cleanly and any stale queued
/// updates are discarded without dropping shell state.
pub struct DesktopAccessKitAdapter {
    bridge: AccessKitBridge,
    attached: bool,
    tree_active: bool,
    sink: Option<Box<dyn AccessKitForwardingSink>>,
    forwarded_count: u64,
}

impl fmt::Debug for DesktopAccessKitAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesktopAccessKitAdapter")
            .field("attached", &self.attached)
            .field("tree_active", &self.tree_active)
            .field("has_sink", &self.sink.is_some())
            .field("forwarded_count", &self.forwarded_count)
            .finish_non_exhaustive()
    }
}

impl Default for DesktopAccessKitAdapter {
    fn default() -> Self {
        Self::new()
    }
}

impl DesktopAccessKitAdapter {
    /// Creates a new detached [`DesktopAccessKitAdapter`] with a fresh [`AccessKitBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            bridge: AccessKitBridge::new(),
            attached: false,
            tree_active: false,
            sink: None,
            forwarded_count: 0,
        }
    }

    /// Returns a clone of the shared [`AccessKitBridge`] handle.
    #[must_use]
    pub fn bridge(&self) -> AccessKitBridge {
        self.bridge.clone()
    }

    /// Installs this adapter's [`AccessKitBridge`] into `shell` so every published
    /// [`AccessibilitySnapshot`] feeds this adapter.
    pub fn install_on_shell(&self, shell: &mut HeadlessUiShell) {
        shell.set_accessibility_bridge(Box::new(self.bridge.clone()));
    }

    /// Attaches a live [`AccessKitForwardingSink`], activates accessibility publishing on `shell`,
    /// and immediately flushes the initial unified chrome + viewport [`accesskit::TreeUpdate`].
    ///
    /// Returns the number of updates forwarded during attachment.
    pub fn attach_accessibility_adapter(
        &mut self,
        shell: &mut HeadlessUiShell,
        sink: Box<dyn AccessKitForwardingSink>,
    ) -> usize {
        self.sink = Some(sink);
        self.attached = true;
        self.tree_active = true;
        // Drain any stale pre-attach updates before publishing the fresh tree.
        let _ = self.bridge.drain_updates();
        shell.set_accessibility_bridge(Box::new(self.bridge.clone()));
        shell.attach_accessibility_adapter();
        self.flush_pending()
    }

    /// Pauses accessibility tree publishing (for example, when the OS emits
    /// `accesskit_winit::WindowEvent::AccessibilityDeactivated`) while keeping the underlying
    /// [`AccessKitForwardingSink`] attached and preserving recorded chrome bounds so a later
    /// `InitialTreeRequested` reactivates cleanly.
    ///
    /// Repeated calls are idempotent.
    pub fn deactivate_accessibility_tree(&mut self, shell: &mut HeadlessUiShell) {
        shell.detach_accessibility_adapter();
        self.tree_active = false;
        let _ = self.bridge.drain_updates();
    }

    /// Reactivates accessibility tree publishing on an attached [`AccessKitForwardingSink`]
    /// (for example, in response to `accesskit_winit::WindowEvent::InitialTreeRequested`),
    /// re-attaching `shell` and forwarding exactly one fresh initial [`accesskit::TreeUpdate`].
    ///
    /// Returns `false` when no sink is currently attached.
    pub fn reactivate_and_push_initial_tree(&mut self, shell: &mut HeadlessUiShell) -> bool {
        if !self.attached || self.sink.is_none() {
            return false;
        }
        self.tree_active = true;
        // Drain any stale queued updates before publishing the fresh initial tree.
        let _ = self.bridge.drain_updates();
        shell.attach_accessibility_adapter();
        let flushed = self.flush_pending();
        if flushed > 0 {
            true
        } else {
            let snapshot = shell.accessibility_snapshot();
            self.push_initial_tree(&snapshot)
        }
    }

    /// Detaches the active [`AccessKitForwardingSink`] and disables accessibility publishing on
    /// `shell`, ensuring no further [`accesskit::TreeUpdate`] payloads are forwarded while
    /// headless.
    pub fn detach_accessibility_adapter(&mut self, shell: &mut HeadlessUiShell) {
        shell.detach_accessibility_adapter();
        self.attached = false;
        self.tree_active = false;
        self.sink = None;
        self.bridge.clear_chrome_bounds();
        let _ = self.bridge.drain_updates();
    }

    /// Forwards a `winit::event::WindowEvent` to the attached [`AccessKitForwardingSink`].
    ///
    /// Continues forwarding while the sink is attached even if tree publishing is paused so the
    /// OS adapter tracks window focus, resize, and move transitions. No-ops cleanly when the
    /// adapter is detached.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn process_window_event(
        &mut self,
        window: Option<&winit::window::Window>,
        event: &winit::event::WindowEvent,
    ) {
        if !self.attached {
            return;
        }
        if let Some(sink) = self.sink.as_mut() {
            sink.process_window_event(window, event);
        }
    }

    /// Updates live `egui` chrome bounds on the underlying [`AccessKitBridge`] when attached and
    /// tree publishing is active, pushing a refreshed [`accesskit::TreeUpdate`] only when bounds
    /// actually changed.
    ///
    /// Returns `1` if an updated tree was forwarded, or `0` when detached, paused, or unchanged.
    pub fn update_chrome_bounds_if_attached(
        &mut self,
        bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
        shell: &HeadlessUiShell,
    ) -> usize {
        if !self.attached || !self.tree_active || bounds.is_empty() {
            return 0;
        }
        if !self.bridge.set_chrome_bounds(bounds) {
            return 0;
        }
        let Some(sink) = self.sink.as_mut() else {
            return 0;
        };
        let snapshot = shell.accessibility_snapshot();
        let update = self.bridge.build_tree_update_for_bridge(&snapshot);
        sink.push_tree_update(update);
        self.forwarded_count = self.forwarded_count.saturating_add(1);
        1
    }

    /// Drains any pending [`accesskit::TreeUpdate`] payloads from [`AccessKitBridge`] and forwards
    /// them to the active sink when attached and tree publishing is active.
    ///
    /// Returns the number of updates forwarded in this call (`0` when detached or paused).
    pub fn flush_pending(&mut self) -> usize {
        if !self.attached || !self.tree_active {
            let _ = self.bridge.drain_updates();
            return 0;
        }
        let Some(sink) = self.sink.as_mut() else {
            return 0;
        };
        let updates = self.bridge.drain_updates();
        let count = updates.len();
        for update in updates {
            sink.push_tree_update(update);
            self.forwarded_count = self.forwarded_count.saturating_add(1);
        }
        count
    }

    /// Builds and forwards an immediate [`accesskit::TreeUpdate`] from `snapshot` (for example,
    /// in response to `accesskit_winit::WindowEvent::InitialTreeRequested`).
    ///
    /// Returns `true` if the update was forwarded, or `false` if detached.
    pub fn push_initial_tree(&mut self, snapshot: &AccessibilitySnapshot) -> bool {
        if !self.attached {
            return false;
        }
        let Some(sink) = self.sink.as_mut() else {
            return false;
        };
        let update = self.bridge.build_tree_update_for_bridge(snapshot);
        sink.push_tree_update(update);
        self.forwarded_count = self.forwarded_count.saturating_add(1);
        true
    }

    /// Returns `true` when an OS accessibility sink is currently attached.
    #[must_use]
    pub const fn is_attached(&self) -> bool {
        self.attached
    }

    /// Returns `true` when an OS accessibility sink is attached and tree publishing is active.
    #[must_use]
    pub const fn is_tree_active(&self) -> bool {
        self.attached && self.tree_active
    }

    /// Returns the cumulative number of [`accesskit::TreeUpdate`] payloads forwarded while
    /// attached.
    #[must_use]
    pub const fn forwarded_count(&self) -> u64 {
        self.forwarded_count
    }
}
