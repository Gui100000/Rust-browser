use serde::{Deserialize, Serialize};

/// Privacy and content-blocking configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    /// Enables built-in tracker and advertisement blocking when supported by the web engine.
    ///
    /// Defaults to `false` because `web-engine`'s `adblock` (`MPL-2.0`) Cargo feature is
    /// optional and disabled in default builds.
    pub adblock_enabled: bool,
    /// Keeps the taint firewall in strict mode; cannot be disabled via configuration.
    pub strict_taint_firewall: bool,
    /// Sends the `Sec-GPC: 1` (Global Privacy Control) header and exposes
    /// `navigator.globalPrivacyControl = true` on outbound requests and scripts.
    ///
    /// Defaults to `true` so universal privacy opt-out signaling is active out of the box.
    #[serde(default = "super::default_true")]
    pub global_privacy_control: bool,
    /// Sends the `DNT: 1` (Do Not Track) preference header and exposes
    /// `navigator.doNotTrack = "1"` on outbound requests and scripts.
    ///
    /// Defaults to `false`.
    pub send_do_not_track: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            adblock_enabled: false,
            strict_taint_firewall: true,
            global_privacy_control: true,
            send_do_not_track: false,
        }
    }
}
