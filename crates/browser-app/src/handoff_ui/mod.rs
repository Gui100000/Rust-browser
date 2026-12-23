//! UI shell, input command routing, host bridge lifecycle, Headless <-> GUI hot-swap,
//! DRM compatibility notices, and viewport/engine metric synchronization for [`BrowserApp`].

mod host_sync;
mod input;
mod settings;

use browser_core::TabManager;
use browser_ui::UiShell;

use crate::{AppStatusSummary, BrowserApp};

impl BrowserApp {
    /// Returns a structured status summary of the active browser instance.
    #[must_use]
    pub fn status_summary(&self) -> AppStatusSummary {
        let adblock_available = cfg!(feature = "adblock");
        AppStatusSummary {
            host_target: self.host_target,
            execution_mode: self.config.execution_mode,
            layout_mode: self.ui.layout().mode,
            active_tab_count: self.tabs.list_tabs().len(),
            desktop_profiles_enabled: browser_migrator::DESKTOP_PROFILES_ENABLED,
            handoff_badge: self.ui.handoff_switch().status_badge.clone(),
            unsupported_drm_notice_count: self.ui.compatibility_notices().len(),
            tls_provider_profile: self.tls_provider_profile,
            adblock_available,
            adblock_enabled: adblock_available && self.config.privacy.adblock_enabled,
        }
    }
}
