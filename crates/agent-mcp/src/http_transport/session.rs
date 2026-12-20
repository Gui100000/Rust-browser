//! Bounded in-memory MCP `2026-07-28` Streamable-HTTP session registry (`Mcp-Session-Id`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::protocol::SubscriptionFilter;

/// High-entropy 256-bit CSPRNG bearer secret protecting local Streamable-HTTP MCP and CDP
/// listeners against unauthorized local processes.
///
/// Redacts its value in [`fmt::Debug`] and zeroizes its backing bytes on [`Drop`].
#[derive(Clone)]
pub struct LaunchSecret {
    secret: Vec<u8>,
}

impl fmt::Debug for LaunchSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LaunchSecret([REDACTED])")
    }
}

impl Drop for LaunchSecret {
    fn drop(&mut self) {
        self.secret.fill(0);
        compiler_fence(Ordering::SeqCst);
    }
}

/// Number of CSPRNG bytes embedded in each [`LaunchSecret`] (256 bits = 64 hex chars).
const LAUNCH_SECRET_BYTES: usize = 32;

impl LaunchSecret {
    /// Generates a fresh 256-bit CSPRNG hex launch secret via `getrandom`.
    ///
    /// # Errors
    /// Returns [`SessionCreateError::EntropyUnavailable`] if the OS CSPRNG fails.
    pub fn generate() -> Result<Self, SessionCreateError> {
        let mut raw = [0u8; LAUNCH_SECRET_BYTES];
        getrandom::fill(&mut raw)
            .map_err(|err| SessionCreateError::EntropyUnavailable(err.to_string()))?;
        let mut hex = String::with_capacity(LAUNCH_SECRET_BYTES * 2);
        for byte in raw {
            let _ = write!(&mut hex, "{byte:02x}");
        }
        raw.fill(0);
        compiler_fence(Ordering::SeqCst);
        Ok(Self {
            secret: hex.into_bytes(),
        })
    }

    /// Wraps an explicit caller-supplied non-empty secret token.
    ///
    /// Returns `None` if `token` is empty or contains whitespace/control characters.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        if token.is_empty()
            || token
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        Some(Self {
            secret: token.as_bytes().to_vec(),
        })
    }

    /// Returns the raw bearer secret string for passing to an authorized local client.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.secret).unwrap_or("")
    }

    /// Compares two [`LaunchSecret`] values in constant time to detect secret aliasing without
    /// leaking secret bytes through timing side channels.
    #[must_use]
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.secret, &other.secret)
    }

    /// Verifies an HTTP `Authorization` header value (`Bearer <secret>`) using constant-time
    /// byte comparison.
    #[must_use]
    pub fn verify_authorization_header(&self, header_value: Option<&str>) -> bool {
        let Some(raw) = header_value else {
            return false;
        };
        let trimmed = raw.trim();
        let Some((scheme, token)) = trimmed.split_once(' ') else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("bearer") {
            return false;
        }
        constant_time_eq(&self.secret, token.trim().as_bytes())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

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
    /// Per-session non-destructive sequence cursor into the orchestrator's subscription event log.
    pub last_event_seq: u64,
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
                last_event_seq: 0,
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

    /// Returns the active [`SubscriptionFilter`] and current `last_event_seq` cursor for
    /// `session_id` and refreshes `last_active`.
    ///
    /// Removes the session and returns `None` if it has expired.
    pub fn get_filter_cursor_and_touch(
        &mut self,
        session_id: &str,
    ) -> Option<(SubscriptionFilter, u64)> {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(session_id) {
            if now.saturating_duration_since(session.last_active) < self.session_ttl {
                session.last_active = now;
                return Some((session.subscription_filter.clone(), session.last_event_seq));
            }
            self.sessions.remove(session_id);
        }
        None
    }

    /// Advances the per-session `last_event_seq` cursor monotonically and refreshes `last_active`.
    pub fn update_event_cursor(&mut self, session_id: &str, new_cursor: u64) {
        let now = Instant::now();
        if let Some(session) = self.sessions.get_mut(session_id)
            && now.saturating_duration_since(session.last_active) < self.session_ttl
        {
            if new_cursor > session.last_event_seq {
                session.last_event_seq = new_cursor;
            }
            session.last_active = now;
        }
    }

    /// Returns the active [`SubscriptionFilter`] for `session_id` and refreshes `last_active`.
    ///
    /// Removes the session and returns `None` if it has expired.
    pub fn get_filter_and_touch(&mut self, session_id: &str) -> Option<SubscriptionFilter> {
        self.get_filter_cursor_and_touch(session_id)
            .map(|(filter, _)| filter)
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
