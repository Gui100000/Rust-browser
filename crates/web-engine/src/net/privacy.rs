//! Lock-free shared privacy signal state (`Sec-GPC: 1` and `DNT: 1`) and cross-origin redirect
//! header sanitization helpers for [`super::PureRustHttpFetcher`] and [`crate::PureRustWebEngine`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug)]
struct SharedPrivacySignalsInner {
    global_privacy_control: AtomicBool,
    send_do_not_track: AtomicBool,
}

/// Lock-free, thread-safe privacy signal handle shared across [`super::PureRustHttpFetcher`],
/// [`crate::PureRustWebEngine`], and application settings.
///
/// Backed solely by `Arc` and `AtomicBool` so toggling Global Privacy Control (`Sec-GPC: 1` /
/// `navigator.globalPrivacyControl`) or Do Not Track (`DNT: 1` / `navigator.doNotTrack`) takes
/// effect immediately on the next outbound HTTP hop and script evaluation without rebuilding
/// the HTTP fetcher or losing [`super::CookieJar`]/TLS state.
#[derive(Debug, Clone)]
pub struct SharedPrivacySignals {
    inner: Arc<SharedPrivacySignalsInner>,
}

impl Default for SharedPrivacySignals {
    fn default() -> Self {
        Self::new(true, false)
    }
}

impl SharedPrivacySignals {
    /// Creates a new [`SharedPrivacySignals`] handle initialized with the given GPC and DNT flags.
    #[must_use]
    pub fn new(global_privacy_control: bool, send_do_not_track: bool) -> Self {
        Self {
            inner: Arc::new(SharedPrivacySignalsInner {
                global_privacy_control: AtomicBool::new(global_privacy_control),
                send_do_not_track: AtomicBool::new(send_do_not_track),
            }),
        }
    }

    /// Returns whether Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`)
    /// is currently enabled.
    #[must_use]
    pub fn global_privacy_control(&self) -> bool {
        self.inner.global_privacy_control.load(Ordering::Acquire)
    }

    /// Returns whether Do Not Track (`DNT: 1` / `navigator.doNotTrack = "1"`) is currently
    /// enabled.
    #[must_use]
    pub fn send_do_not_track(&self) -> bool {
        self.inner.send_do_not_track.load(Ordering::Acquire)
    }

    /// Updates the Global Privacy Control flag in place.
    pub fn set_global_privacy_control(&self, enabled: bool) {
        self.inner
            .global_privacy_control
            .store(enabled, Ordering::Release);
    }

    /// Updates the Do Not Track flag in place.
    pub fn set_send_do_not_track(&self, enabled: bool) {
        self.inner
            .send_do_not_track
            .store(enabled, Ordering::Release);
    }

    /// Updates both Global Privacy Control and Do Not Track flags in place.
    pub fn update(&self, global_privacy_control: bool, send_do_not_track: bool) {
        self.set_global_privacy_control(global_privacy_control);
        self.set_send_do_not_track(send_do_not_track);
    }

    /// Injects `Sec-GPC: 1` and/or `DNT: 1` into `headers` according to the current atomic flags,
    /// preserving any caller-supplied `Sec-GPC` or `DNT` header (case-insensitively).
    pub(crate) fn apply_headers(&self, headers: &mut BTreeMap<String, String>) {
        if self.global_privacy_control()
            && !headers
                .keys()
                .any(|name| name.eq_ignore_ascii_case("sec-gpc"))
        {
            headers.insert("Sec-GPC".to_owned(), "1".to_owned());
        }
        if self.send_do_not_track() && !headers.keys().any(|name| name.eq_ignore_ascii_case("dnt"))
        {
            headers.insert("DNT".to_owned(), "1".to_owned());
        }
    }
}

/// Known credential, API key, and token header names (strictly sorted lowercase) that must
/// always be stripped and zeroized on cross-origin redirects.
pub(super) const KNOWN_SENSITIVE_HEADERS: &[&str] = &[
    "api-key",
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-access-token",
    "x-api-key",
    "x-api-token",
    "x-auth-token",
    "x-csrf-token",
    "x-goog-api-key",
    "x-xsrf-token",
];

/// Safe request headers permitted to survive a cross-origin redirect unless explicitly marked
/// sensitive by the caller (strictly sorted lowercase for binary search).
///
/// All other headers (including [`KNOWN_SENSITIVE_HEADERS`] and any custom application headers)
/// are stripped fail-closed and zeroized in memory.
pub(super) const SAFE_CROSS_ORIGIN_REDIRECT_HEADERS: &[&str] = &[
    "accept",
    "accept-encoding",
    "accept-language",
    "agent-disclosure",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-type",
    "dnt",
    "pragma",
    "sec-gpc",
    "upgrade-insecure-requests",
    "user-agent",
];

fn zeroize_header_value(value: String) {
    let mut bytes = value.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&mut bytes);
}

pub(super) fn strip_sensitive_headers(
    headers: &mut BTreeMap<String, String>,
    sensitive_headers: &BTreeSet<String>,
) {
    let keys_to_remove: Vec<String> = headers
        .keys()
        .filter(|k| {
            let lower = k.to_ascii_lowercase();
            let is_known_sensitive = KNOWN_SENSITIVE_HEADERS
                .binary_search(&lower.as_str())
                .is_ok();
            let is_caller_sensitive = sensitive_headers
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&lower));
            let is_allowlisted = SAFE_CROSS_ORIGIN_REDIRECT_HEADERS
                .binary_search(&lower.as_str())
                .is_ok();
            is_known_sensitive || is_caller_sensitive || !is_allowlisted
        })
        .cloned()
        .collect();

    for key in keys_to_remove {
        if let Some(value) = headers.remove(&key) {
            zeroize_header_value(value);
        }
    }
}

pub(super) fn strip_body_headers(headers: &mut BTreeMap<String, String>) {
    headers.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "content-length" | "content-type" | "content-encoding" | "transfer-encoding"
        )
    });
}
