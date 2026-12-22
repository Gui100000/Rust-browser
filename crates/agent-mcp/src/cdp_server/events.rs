//! Per-connection CDP domain subscription filter and server-pushed event bridge.
//!
//! Bridges `SubscriptionEventLog` cursors (`OrchestratorHost::poll_subscription_events_since` and
//! `OrchestratorHost::subscription_event_notifier`) to push `Page.frameNavigated`,
//! `Page.loadEventFired`, `DOM.documentUpdated`, `Runtime.executionContextCreated`,
//! `Target.targetCreated`, and `Target.targetDestroyed` JSON-RPC notifications without blocking
//! inbound WebSocket frame reads and while strictly honoring Zero-Token Sleep and secret redaction.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "cdp-tungstenite")]
use std::collections::BTreeMap;
#[cfg(feature = "cdp-tungstenite")]
use std::io;
#[cfg(feature = "cdp-tungstenite")]
use std::sync::Arc;
#[cfg(feature = "cdp-tungstenite")]
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "cdp-tungstenite")]
use browser_core::{TabId, redact_sensitive_text};
#[cfg(feature = "cdp-tungstenite")]
use serde_json::{Value, json};

#[cfg(feature = "cdp-tungstenite")]
use crate::governance_core::{SubscriptionEventNotifier, TabTargetSnapshot, extract_origin};
#[cfg(feature = "cdp-tungstenite")]
use crate::http_transport::OrchestratorHost;
#[cfg(feature = "cdp-tungstenite")]
use crate::protocol::{SubscriptionEvent, SubscriptionFilter, redact_json_value};

#[cfg(feature = "cdp-tungstenite")]
use super::ws_session::CdpWsSession;

/// Per-connection CDP domain subscription flags toggled by `*.enable` / `*.disable` and
/// `Target.setDiscoverTargets`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CdpDomainSubscriptions {
    /// Emits `Page.frameNavigated` and `Page.loadEventFired`.
    pub page: bool,
    /// Emits `DOM.documentUpdated`.
    pub dom: bool,
    /// Emits `Runtime.executionContextCreated`.
    pub runtime: bool,
    /// Emits `Target.targetCreated` and `Target.targetDestroyed`.
    pub target_discover: bool,
}

impl CdpDomainSubscriptions {
    /// Returns `true` if at least one CDP event domain is currently subscribed.
    #[must_use]
    pub const fn any_enabled(self) -> bool {
        self.page || self.dom || self.runtime || self.target_discover
    }
}

/// Stateful per-connection CDP event pusher tracking `SubscriptionEventLog` cursors and known
/// tab targets for a single upgraded WebSocket connection.
#[cfg(feature = "cdp-tungstenite")]
pub(crate) struct CdpEventPusher {
    target_tab: Option<TabId>,
    subscriptions: CdpDomainSubscriptions,
    cursor: u64,
    notifier: Option<Arc<SubscriptionEventNotifier>>,
    last_notifier_gen: u64,
    known_targets: BTreeMap<TabId, TabTargetSnapshot>,
    next_context_id: u64,
    pending_frames: Vec<String>,
}

#[cfg(feature = "cdp-tungstenite")]
impl CdpEventPusher {
    /// Initializes a new [`CdpEventPusher`], advancing its cursor past historical events so only
    /// events occurring after upgrade (or domain enablement) are pushed.
    pub(crate) fn new(target_tab: Option<TabId>, host: &dyn OrchestratorHost) -> Self {
        let filter = SubscriptionFilter {
            tab_id: target_tab,
            ..SubscriptionFilter::default()
        };
        let mut cursor = 0u64;
        let _ = host.poll_subscription_events_since(&mut cursor, &filter);
        let notifier = host.subscription_event_notifier();
        let last_notifier_gen = notifier.as_ref().map_or(0, |n| n.current_generation());
        let known_targets = snapshot_map(host);

        Self {
            target_tab,
            subscriptions: CdpDomainSubscriptions::default(),
            cursor,
            notifier,
            last_notifier_gen,
            known_targets,
            next_context_id: 1,
            pending_frames: Vec::new(),
        }
    }

    /// Returns `true` if any CDP event domain is enabled on this connection.
    #[must_use]
    pub(crate) const fn any_enabled(&self) -> bool {
        self.subscriptions.any_enabled()
    }

    /// Updates per-connection domain subscription state after a governed CDP command succeeds.
    pub(crate) fn on_command_succeeded(
        &mut self,
        method: &str,
        params: &Value,
        host: &dyn OrchestratorHost,
    ) {
        match method {
            "Page.enable" => self.subscriptions.page = true,
            "Page.disable" => self.subscriptions.page = false,
            "DOM.enable" => self.subscriptions.dom = true,
            "DOM.disable" => self.subscriptions.dom = false,
            "Runtime.enable" => {
                let was_enabled = self.subscriptions.runtime;
                self.subscriptions.runtime = true;
                if !was_enabled {
                    let targets = snapshot_map(host);
                    let active_tab = self
                        .target_tab
                        .and_then(|id| targets.get(&id))
                        .or_else(|| targets.values().find(|t| t.active))
                        .or_else(|| targets.values().next());
                    let url = active_tab.map(|t| t.url.as_str()).unwrap_or("about:blank");
                    let ctx_id = self.next_context_id;
                    self.next_context_id = self.next_context_id.saturating_add(1);
                    self.pending_frames.push(encode_cdp_event(
                        "Runtime.executionContextCreated",
                        json!({
                            "context": {
                                "id": ctx_id,
                                "origin": extract_origin(url),
                                "name": "",
                                "auxData": {
                                    "isDefault": true,
                                    "frameId": "main",
                                }
                            }
                        }),
                    ));
                }
            }
            "Runtime.disable" => self.subscriptions.runtime = false,
            "Target.setDiscoverTargets" => {
                if let Some(discover) = params.get("discover").and_then(Value::as_bool) {
                    self.subscriptions.target_discover = discover;
                    if discover {
                        self.known_targets = snapshot_map(host);
                    }
                }
            }
            _ => {}
        }
    }

    /// Polls `SubscriptionEventLog` and target snapshots without blocking inbound WebSocket reads,
    /// writing any matching redacted CDP event frames to `ws`.
    ///
    /// During Zero-Token Sleep (`paused == true`), zero frames are emitted.
    pub(crate) fn flush_events(
        &mut self,
        ws: &mut CdpWsSession,
        host: &dyn OrchestratorHost,
        force_poll: bool,
    ) -> io::Result<()> {
        if !self.subscriptions.any_enabled() && self.pending_frames.is_empty() {
            return Ok(());
        }

        let current_gen = self.notifier.as_ref().map_or(0, |n| n.current_generation());
        let should_poll =
            force_poll || self.notifier.is_none() || current_gen != self.last_notifier_gen;

        let filter = SubscriptionFilter {
            tab_id: self.target_tab,
            ..SubscriptionFilter::default()
        };

        let Some((paused, events)) = (if should_poll || !self.pending_frames.is_empty() {
            host.poll_subscription_events_since(&mut self.cursor, &filter)
        } else {
            return Ok(());
        }) else {
            return Ok(());
        };

        if paused {
            // Strict Zero-Token Sleep invariant: drop/pause all event emission with zero leaked
            // frames while human control is active.
            self.pending_frames.clear();
            return Ok(());
        }

        self.last_notifier_gen = current_gen;

        let mut outbound = std::mem::take(&mut self.pending_frames);
        let current_targets = snapshot_map(host);

        for event in events {
            if let SubscriptionEvent::SemanticDiffAvailable { tab_id, .. } = event {
                let url = current_targets
                    .get(&tab_id)
                    .map(|t| t.url.as_str())
                    .unwrap_or("about:blank");
                if self.subscriptions.page {
                    outbound.push(encode_cdp_event(
                        "Page.frameNavigated",
                        json!({
                            "frame": {
                                "id": "main",
                                "url": redact_sensitive_text(url),
                                "securityOrigin": extract_origin(url),
                                "mimeType": "text/html",
                                "tabId": tab_id.0,
                            }
                        }),
                    ));
                    outbound.push(encode_cdp_event(
                        "Page.loadEventFired",
                        json!({
                            "timestamp": unix_timestamp_secs(),
                            "tabId": tab_id.0,
                        }),
                    ));
                }
                if self.subscriptions.dom {
                    outbound.push(encode_cdp_event(
                        "DOM.documentUpdated",
                        json!({ "tabId": tab_id.0 }),
                    ));
                }
                if self.subscriptions.runtime {
                    let ctx_id = self.next_context_id;
                    self.next_context_id = self.next_context_id.saturating_add(1);
                    outbound.push(encode_cdp_event(
                        "Runtime.executionContextCreated",
                        json!({
                            "context": {
                                "id": ctx_id,
                                "origin": extract_origin(url),
                                "name": "",
                                "auxData": {
                                    "isDefault": true,
                                    "frameId": "main",
                                    "tabId": tab_id.0,
                                }
                            }
                        }),
                    ));
                }
            }
        }

        if self.subscriptions.target_discover {
            for (tab_id, tab) in &current_targets {
                if !self.known_targets.contains_key(tab_id) {
                    outbound.push(encode_cdp_event(
                        "Target.targetCreated",
                        json!({
                            "targetInfo": {
                                "targetId": format!("tab-{}", tab.tab_id.0),
                                "tabId": tab.tab_id.0,
                                "type": "page",
                                "title": redact_sensitive_text(&tab.title),
                                "url": redact_sensitive_text(&tab.url),
                                "attached": tab.active,
                            }
                        }),
                    ));
                }
            }
            for tab_id in self.known_targets.keys() {
                if !current_targets.contains_key(tab_id) {
                    outbound.push(encode_cdp_event(
                        "Target.targetDestroyed",
                        json!({
                            "targetId": format!("tab-{}", tab_id.0),
                            "tabId": tab_id.0,
                        }),
                    ));
                }
            }
            self.known_targets = current_targets;
        }

        for frame in outbound {
            ws.send_text(&frame)?;
        }
        Ok(())
    }
}

#[cfg(feature = "cdp-tungstenite")]
fn snapshot_map(host: &dyn OrchestratorHost) -> BTreeMap<TabId, TabTargetSnapshot> {
    host.tab_targets_snapshot()
        .unwrap_or_default()
        .into_iter()
        .map(|tab| (tab.tab_id, tab))
        .collect()
}

#[cfg(feature = "cdp-tungstenite")]
fn unix_timestamp_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Encodes a server-pushed CDP JSON-RPC notification frame with mandatory secret redaction.
#[cfg(feature = "cdp-tungstenite")]
pub(crate) fn encode_cdp_event(method: &str, mut params: Value) -> String {
    redact_json_value(&mut params);
    json!({
        "method": method,
        "params": params,
    })
    .to_string()
}
