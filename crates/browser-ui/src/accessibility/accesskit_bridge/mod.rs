//! AccessKit 0.25.2 accessibility tree bridge for `browser-ui`.
//!
//! Translates toolkit-agnostic [`AccessibilitySnapshot`] payloads into deterministic
//! [`accesskit::TreeUpdate`] trees with live chrome bounds overlays and headless
//! [`crate::ResponsiveLayout`] fallbacks.

mod chrome_nodes;
mod constants;
mod overlays;
mod tree_builder;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use super::{AccessibilityBridge, AccessibilitySnapshot, ViewportBounds};

/// Thread-safe, cloneable [`AccessibilityBridge`] that converts every published
/// [`AccessibilitySnapshot`] into a deterministic [`accesskit::TreeUpdate`].
///
/// Cloning an [`AccessKitBridge`] shares the same underlying update buffer so callers can
/// retain an inspection or forwarding handle after installing a boxed clone into
/// [`crate::HeadlessUiShell::set_accessibility_bridge`].
///
/// This type is compiled only when the opt-in `accesskit` Cargo feature is enabled, keeping
/// minimal/headless/mobile builds free of accessibility-tree dependencies.
#[derive(Debug, Default, Clone)]
pub struct AccessKitBridge {
    updates: Arc<Mutex<Vec<accesskit::TreeUpdate>>>,
    chrome_bounds: Arc<Mutex<BTreeMap<accesskit::NodeId, ViewportBounds>>>,
}

impl AccessKitBridge {
    /// Creates an empty [`AccessKitBridge`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the live desktop chrome bounds overlay (scaled by `pixels_per_point`) used by
    /// subsequent [`AccessibilityBridge::publish`] calls, returning `true` if the overlay changed.
    pub fn set_chrome_bounds(&self, bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>) -> bool {
        let mut guard = self
            .chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard == *bounds {
            return false;
        }
        guard.clone_from(bounds);
        true
    }

    /// Clears any cached live desktop chrome bounds overlay so subsequent updates fall back to
    /// [`crate::ResponsiveLayout`] rectangles.
    pub fn clear_chrome_bounds(&self) {
        self.chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Builds an [`accesskit::TreeUpdate`] from `snapshot` using any live chrome bounds overlay
    /// currently stored on this bridge (falling back to [`crate::ResponsiveLayout`] rectangles).
    #[must_use]
    pub fn build_tree_update_for_bridge(
        &self,
        snapshot: &AccessibilitySnapshot,
    ) -> accesskit::TreeUpdate {
        let guard = self
            .chrome_bounds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let overlay = (!guard.is_empty()).then_some(&*guard);
        Self::build_tree_update_with_bounds(snapshot, overlay)
    }

    /// Returns a cloned copy of all emitted [`accesskit::TreeUpdate`] payloads in emission order.
    #[must_use]
    pub fn updates(&self) -> Vec<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Returns the most recently emitted [`accesskit::TreeUpdate`], if any.
    #[must_use]
    pub fn latest(&self) -> Option<accesskit::TreeUpdate> {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last()
            .cloned()
    }

    /// Returns the number of [`accesskit::TreeUpdate`] payloads emitted so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Returns `true` if no [`accesskit::TreeUpdate`] payloads have been emitted yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all stored [`accesskit::TreeUpdate`] payloads.
    pub fn clear(&self) {
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    /// Drains and returns all buffered [`accesskit::TreeUpdate`] payloads in FIFO order.
    #[must_use]
    pub fn drain_updates(&self) -> Vec<accesskit::TreeUpdate> {
        let mut guard = self
            .updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }
}

impl AccessibilityBridge for AccessKitBridge {
    fn publish(&mut self, snapshot: AccessibilitySnapshot) {
        let update = self.build_tree_update_for_bridge(&snapshot);
        self.updates
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(update);
    }
}
