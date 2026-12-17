//! Bounded in-memory MCP `2026-07-28` Streamable-HTTP session registry (`Mcp-Session-Id`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::protocol::SubscriptionFilter;

/// Default maximum number of concurrent Streamable-HTTP MCP sessions retained in memory.
pub const DEFAULT_MAX_HTTP_SESSIONS: usize = 64;

/// Hard upper bound for concurrent Streamable-HTTP MCP sessions.
pub const HARD_MAX_HTTP_SESSIONS: usize = 512;

/// Default idle TTL for Streamable-HTTP MCP sessions (30 minutes).
pub const DEFAULT_HTTP_SESSION_TTL: Duration = Duration::from_secs(30 * 60);

/// Number of CSPRNG bytes embedded in each `Mcp-Session-Id` token (128 bits = 32 hex chars).
const SESSION_TOKEN_BYTES: usize = 16;

/// Errors returned when allocating a new Streamable-HTTP MCP session.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SessionCreateError {
    /// All session slots are occupied by non-expired active sessions.
    #[error("maximum active MCP HTTP sessions ({max_sessions}) reached")]
    CapacityExceeded {
        /// Configured maximum number of concurrent sessions.
        max_sessions: usize,
    },
    /// Operating system CSPRNG failed to produce session token entropy.
    #[error("failed to generate cryptographic session token: {0}")]
    EntropyUnavailable(String),
}

/// Metadata for an active Streamable-HTTP MCP session.
#[derive(Debug, Clone)]
pub struct McpHttpSession {
    /// Opaque 128-bit CSPRNG `Mcp-Session-Id` token assigned to this client session.
    pub session_id: String,
    /// Optional active `subscriptions/listen` filter for SSE streaming on `GET /mcp`.
    pub subscription_filter: SubscriptionFilter,
    /// Monotonic timestamp of the most recent valid activity on this session.
    pub last_active: Instant,
}

/// Bounded registry of active Streamable-HTTP MCP sessions.
#[derive(Debug)]
pub struct McpSessionStore {
    max_sessions: usize,
    session_ttl: Duration,
    sessions: BTreeMap<String, McpHttpSession>,
}

impl McpSessionStore {
    /// Creates a new [`McpSessionStore`] bounded to `max_sessions` (clamped to
    /// `1..=HARD_MAX_HTTP_SESSIONS`) with [`DEFAULT_HTTP_SESSION_TTL`].
    #[must_use]
    pub fn new(max_sessions: usize) -> Self {
        Self::with_ttl(max_sessions, DEFAULT_HTTP_SESSION_TTL)
    }

    /// Creates a new [`McpSessionStore`] bounded to `max_sessions` (clamped to
    /// `1..=HARD_MAX_HTTP_SESSIONS`) and expiring idle sessions after `session_ttl`.
    #[must_use]
    pub fn with_ttl(max_sessions: usize, session_ttl: Duration) -> Self {
        let clamped = max_sessions.clamp(1, HARD_MAX_HTTP_SESSIONS);
        Self {
            max_sessions: clamped,
            session_ttl: session_ttl.max(Duration::from_millis(1)),
            sessions: BTreeMap::new(),
        }
    }

    /// Purges all sessions whose idle time has reached or exceeded `session_ttl`, returning the
    /// number of expired sessions removed.
    pub fn purge_expired(&mut self) -> usize {
        let now = Instant::now();
        let ttl = self.session_ttl;
        let before = self.sessions.len();
        self.sessions
            .retain(|_, session| now.saturating_duration_since(session.last_active) < ttl);
        before.saturating_sub(self.sessions.len())
    }

    /// Allocates and registers a new session with a 128-bit CSPRNG hex `Mcp-Session-Id` token.
    ///
    /// When the registry is at capacity, only expired sessions are purged. If all slots remain
    /// occupied by valid active sessions, this fails closed with
    /// [`SessionCreateError::CapacityExceeded`] without evicting any active session.
    ///
    /// # Errors
    /// - Returns [`SessionCreateError::CapacityExceeded`] if all active session slots are valid.
    /// - Returns [`SessionCreateError::EntropyUnavailable`] if the OS CSPRNG fails.
    pub fn create_session(&mut self) -> Result<String, SessionCreateError> {
        if self.sessions.len() >= self.max_sessions {
            self.purge_expired();
        }
        if self.sessions.len() >= self.max_sessions {
            return Err(SessionCreateError::CapacityExceeded {
                max_sessions: self.max_sessions,
            });
        }

        let session_id = generate_csprng_session_id()?;
        let now = Instant::now();
        self.sessions.insert(
            session_id.clone(),
            McpHttpSession {
                session_id: session_id.clone(),
                subscription_filter: SubscriptionFilter::default(),
                last_active: now,
            },
        );
        Ok(session_id)
    }

    /// Returns `true` if `session_id` is currently active and not expired.
    #[must_use]
    pub fn contains(&self, session_id: &str) -> bool {
        let now = Instant::now();
        self.sessions
            .get(session_id)
            .is_some_and(|s| now.saturating_duration_since(s.last_active) < self.session_ttl)
    }

    /// Refreshes `last_active` for `session_id` if present and not expired, returning `true`.
    ///
    /// If the session has expired, removes it and returns `false`.
    pub fn touch(&mut self, session_id: &str) -> bool {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(session_id) {
            if now.saturating_duration_since(session.last_active) < self.session_ttl {
                session.last_active = now;
                return true;
            }
            self.sessions.remove(session_id);
        }
        false
    }

    /// Removes `session_id` from the store, returning `true` if it existed.
    pub fn remove(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }

    /// Updates the [`SubscriptionFilter`] and `last_active` timestamp for an active session.
    pub fn set_filter(&mut self, session_id: &str, filter: SubscriptionFilter) {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(session_id)
            && now.saturating_duration_since(session.last_active) < self.session_ttl
        {
            session.subscription_filter = filter;
            session.last_active = now;
        }
    }

    /// Returns the active [`SubscriptionFilter`] for `session_id`, if present and not expired.
    #[must_use]
    pub fn get_filter(&self, session_id: &str) -> Option<SubscriptionFilter> {
        let now = Instant::now();
        self.sessions
            .get(session_id)
            .filter(|s| now.saturating_duration_since(s.last_active) < self.session_ttl)
            .map(|s| s.subscription_filter.clone())
    }

    /// Returns the active [`SubscriptionFilter`] for `session_id` and refreshes `last_active`.
    ///
    /// Removes the session and returns `None` if it has expired.
    pub fn get_filter_and_touch(&mut self, session_id: &str) -> Option<SubscriptionFilter> {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(session_id) {
            if now.saturating_duration_since(session.last_active) < self.session_ttl {
                session.last_active = now;
                return Some(session.subscription_filter.clone());
            }
            self.sessions.remove(session_id);
        }
        None
    }

    /// Returns the current number of stored sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if no sessions are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

fn generate_csprng_session_id() -> Result<String, SessionCreateError> {
    let mut raw = [0u8; SESSION_TOKEN_BYTES];
    getrandom::fill(&mut raw)
        .map_err(|err| SessionCreateError::EntropyUnavailable(err.to_string()))?;
    let mut token = String::with_capacity(4 + SESSION_TOKEN_BYTES * 2);
    token.push_str("mcp-");
    for byte in raw {
        let _ = write!(&mut token, "{byte:02x}");
    }
    Ok(token)
}
