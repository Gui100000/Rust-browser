//! Bounded TTL DNS cache with single-flight in-flight coalescing and fail-closed SSRF validation.
//!
//! Entries are keyed by canonical ASCII-lowercase `(host, port)`, capped at
//! [`DEFAULT_DNS_CACHE_MAX_ENTRIES`] (128) with LRU eviction, and expire after
//! [`DEFAULT_DNS_CACHE_TTL`] (30 seconds). Resolved address lists are only inserted after
//! **every** [`IpAddr`] passes [`EngineNavigationPolicy`](crate::backend::EngineNavigationPolicy)
//! validation, and every cached [`IpAddr`] is re-validated on every cache hit before being
//! returned to connection pool checkout or TCP dial.

use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::net::pool::DEFAULT_IDLE_TIMEOUT;
use crate::net::{FetchCancellation, HttpFetchError};

use super::stream::check_cancelled;

mod cache;
mod coalesce;
mod types;

#[cfg(test)]
mod tests;

use self::cache::validate_all_addrs;
use self::coalesce::{execute_leader_lookup, handle_wait_outcome, wait_for_flight};
use self::types::{DnsCacheKey, DnsCacheState, LookupAction, lock_unpoisoned};

pub(super) use self::types::ResolvedAddrs;

/// Default maximum number of `(host, port)` entries retained in the DNS cache.
pub(super) const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 128;

/// Default TTL for cached validated DNS entries, aligned with [`DEFAULT_IDLE_TIMEOUT`] (30s).
pub(super) const DEFAULT_DNS_CACHE_TTL: Duration = DEFAULT_IDLE_TIMEOUT;

/// Bounded wait interval when waiting on an in-flight leader so peer waiters observe
/// [`FetchCancellation`] promptly without busy-spinning.
const COALESCE_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Bounded TTL DNS cache with single-flight coalescing owned by
/// [`PureRustHttpFetcher`](super::PureRustHttpFetcher).
pub(super) struct DnsCache {
    state: Mutex<DnsCacheState>,
    max_entries: usize,
    ttl: Duration,
}

impl DnsCache {
    /// Creates a new [`DnsCache`] with default capacity (`128`) and TTL (`30s`).
    #[must_use]
    pub(super) fn new() -> Self {
        Self::with_config(DEFAULT_DNS_CACHE_MAX_ENTRIES, DEFAULT_DNS_CACHE_TTL)
    }

    /// Creates a new [`DnsCache`] with custom capacity and TTL bounds.
    #[must_use]
    pub(super) fn with_config(max_entries: usize, ttl: Duration) -> Self {
        Self {
            state: Mutex::new(DnsCacheState::new()),
            max_entries,
            ttl,
        }
    }

    /// Resolves `(host, port)` from the cache or via a single-flight coalesced live lookup.
    ///
    /// - Cache hits re-validate every cached [`IpAddr`] via `validator` before returning.
    /// - Cold lookups coalesce concurrent callers for the same canonical `(host, port)` so only
    ///   one leader executes `resolver` while peer waiters honor `cancellation`.
    /// - Only address lists where every [`IpAddr`] passes `validator` are cached. Failed lookups
    ///   and SSRF-blocked or dual-record poisoned responses are never cached.
    pub(super) fn resolve_or_coalesce<R, V>(
        &self,
        host: &str,
        port: u16,
        redacted_url: &str,
        cancellation: Option<&FetchCancellation>,
        mut resolver: R,
        validator: V,
    ) -> Result<ResolvedAddrs, HttpFetchError>
    where
        R: FnMut() -> Result<Vec<SocketAddr>, HttpFetchError>,
        V: Fn(IpAddr) -> Result<(), HttpFetchError>,
    {
        check_cancelled(cancellation, redacted_url)?;
        let key = DnsCacheKey::new(host, port);

        loop {
            check_cancelled(cancellation, redacted_url)?;
            let now = Instant::now();

            let action = {
                let mut state = lock_unpoisoned(&self.state);
                state.lookup_or_join_flight(&key, now)
            };

            match action {
                LookupAction::CacheHit(addrs) => {
                    validate_all_addrs(&addrs, &validator)?;
                    return Ok(ResolvedAddrs {
                        addrs,
                        from_cache: true,
                    });
                }
                LookupAction::WaitOn(slot) => {
                    let outcome = wait_for_flight(&slot, redacted_url, cancellation)?;
                    if let Some(result) = handle_wait_outcome(outcome, redacted_url, &validator) {
                        return result;
                    }
                    // Leader was cancelled or aborted; retry to check cache or become leader.
                }
                LookupAction::Lead(slot) => {
                    return execute_leader_lookup(
                        self,
                        key,
                        slot,
                        redacted_url,
                        cancellation,
                        &mut resolver,
                        &validator,
                    );
                }
            }
        }
    }

    /// Invalidates the cached entry for canonical `(host, port)` if its stored addresses match
    /// `failed_addrs`, avoiding clobbering a concurrent refresh by another thread.
    pub(super) fn invalidate_if_matching(
        &self,
        host: &str,
        port: u16,
        failed_addrs: &[SocketAddr],
    ) {
        let key = DnsCacheKey::new(host, port);
        let mut state = lock_unpoisoned(&self.state);
        state.invalidate_if_matching(&key, failed_addrs);
    }

    /// Returns the number of currently cached entries (including not-yet-purged expired entries).
    #[cfg(test)]
    #[must_use]
    pub(super) fn len(&self) -> usize {
        let now = Instant::now();
        let mut state = lock_unpoisoned(&self.state);
        state.purge_expired(now);
        state.entries.len()
    }
}
