//! Bounded in-memory MCP `2026-07-28` Streamable-HTTP session registry (`Mcp-Session-Id`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::protocol::SubscriptionFilter;

/// Default maximum number of concurrent Streamable-HTTP MCP sessions retained in memory.
pub const DEFAULT_MAX_HTTP_SESSIONS: usize = 64;

/// Hard upper bound for concurrent Streamable-HTTP MCP sessions.
pub const HARD_MAX_HTTP_SESSIONS: usize = 512;

static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Metadata for an active Streamable-HTTP MCP session.
#[derive(Debug, Clone)]
pub struct McpHttpSession {
    /// Opaque `Mcp-Session-Id` token assigned to this client session.
    pub session_id: String,
    /// Optional active `subscriptions/listen` filter for SSE streaming on `GET /mcp`.
    pub subscription_filter: SubscriptionFilter,
}

/// Bounded registry of active Streamable-HTTP MCP sessions.
#[derive(Debug)]
pub struct McpSessionStore {
    max_sessions: usize,
    sessions: BTreeMap<String, McpHttpSession>,
}

impl McpSessionStore {
    /// Creates a new [`McpSessionStore`] bounded to `max_sessions` (clamped to `1..=HARD_MAX_HTTP_SESSIONS`).
    #[must_use]
    pub fn new(max_sessions: usize) -> Self {
        let clamped = max_sessions.clamp(1, HARD_MAX_HTTP_SESSIONS);
        Self {
            max_sessions: clamped,
            sessions: BTreeMap::new(),
        }
    }

    /// Allocates and registers a new session, returning its `Mcp-Session-Id` token.
    ///
    /// If the registry is at capacity, evicts the oldest session (deterministic FIFO by key).
    pub fn create_session(&mut self) -> String {
        while self.sessions.len() >= self.max_sessions {
            if let Some(oldest_key) = self.sessions.keys().next().cloned() {
                self.sessions.remove(&oldest_key);
            } else {
                break;
            }
        }
        let seq = SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let session_id = format!("mcp-{seq:016x}-{:016x}", nanos as u64);
        self.sessions.insert(
            session_id.clone(),
            McpHttpSession {
                session_id: session_id.clone(),
                subscription_filter: SubscriptionFilter::default(),
            },
        );
        session_id
    }

    /// Returns `true` if `session_id` is currently active.
    #[must_use]
    pub fn contains(&self, session_id: &str) -> bool {
        self.sessions.contains_key(session_id)
    }

    /// Removes `session_id` from the store, returning `true` if it existed.
    pub fn remove(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }

    /// Updates the [`SubscriptionFilter`] associated with an active session.
    pub fn set_filter(&mut self, session_id: &str, filter: SubscriptionFilter) {
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.subscription_filter = filter;
        }
    }

    /// Returns the active [`SubscriptionFilter`] for `session_id`, if present.
    #[must_use]
    pub fn get_filter(&self, session_id: &str) -> Option<SubscriptionFilter> {
        self.sessions
            .get(session_id)
            .map(|s| s.subscription_filter.clone())
    }

    /// Returns the current number of active sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if no sessions are currently active.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}
