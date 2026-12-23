//! Single-flight leader/waiter coalescing and cancellation handling for [`super::DnsCache`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use crate::net::{FetchCancellation, HttpFetchError};

use super::super::stream::check_cancelled;
use super::cache::validate_all_addrs;
use super::types::{
    DnsCacheKey, DnsCacheState, InFlightOutcome, InFlightSlot, ResolvedAddrs, lock_unpoisoned,
};
use super::{COALESCE_WAIT_POLL_INTERVAL, DnsCache};

struct InFlightGuard<'a> {
    cache: &'a DnsCache,
    key: DnsCacheKey,
    slot: Arc<InFlightSlot>,
    finished: bool,
}

impl InFlightGuard<'_> {
    fn finish(&mut self, outcome: InFlightOutcome) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut state = lock_unpoisoned(&self.cache.state);
            remove_matching_flight(&mut state, &self.key, &self.slot);
        }
        self.slot.publish(outcome);
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(InFlightOutcome::LeaderAborted);
        }
    }
}

fn remove_matching_flight(state: &mut DnsCacheState, key: &DnsCacheKey, slot: &Arc<InFlightSlot>) {
    if state
        .in_flight
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, slot))
    {
        state.in_flight.remove(key);
    }
}

pub(super) fn wait_for_flight(
    slot: &InFlightSlot,
    redacted_url: &str,
    cancellation: Option<&FetchCancellation>,
) -> Result<InFlightOutcome, HttpFetchError> {
    let mut guard = lock_unpoisoned(&slot.result);
    loop {
        if let Some(ref outcome) = *guard {
            return Ok(outcome.clone());
        }
        if cancellation.is_some_and(FetchCancellation::is_cancelled) {
            return Err(HttpFetchError::Cancelled {
                redacted_url: redacted_url.to_owned(),
            });
        }
        let (next_guard, _) = match slot
            .condvar
            .wait_timeout(guard, COALESCE_WAIT_POLL_INTERVAL)
        {
            Ok(res) => res,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard = next_guard;
    }
}

pub(super) fn handle_wait_outcome<V>(
    outcome: InFlightOutcome,
    redacted_url: &str,
    validator: &V,
) -> Option<Result<ResolvedAddrs, HttpFetchError>>
where
    V: Fn(IpAddr) -> Result<(), HttpFetchError>,
{
    match outcome {
        InFlightOutcome::Resolved(addrs) => {
            Some(
                validate_all_addrs(&addrs, validator).map(|()| ResolvedAddrs {
                    addrs,
                    from_cache: false,
                }),
            )
        }
        InFlightOutcome::DnsFailed(reason) => Some(Err(HttpFetchError::DnsResolutionFailed {
            redacted_url: redacted_url.to_owned(),
            reason,
        })),
        InFlightOutcome::SsrfBlocked(reason) => Some(Err(HttpFetchError::SsrfBlocked {
            redacted_url: redacted_url.to_owned(),
            reason,
        })),
        InFlightOutcome::LeaderAborted => None,
    }
}

pub(super) fn execute_leader_lookup<R, V>(
    cache: &DnsCache,
    key: DnsCacheKey,
    slot: Arc<InFlightSlot>,
    redacted_url: &str,
    cancellation: Option<&FetchCancellation>,
    resolver: &mut R,
    validator: &V,
) -> Result<ResolvedAddrs, HttpFetchError>
where
    R: FnMut() -> Result<Vec<SocketAddr>, HttpFetchError>,
    V: Fn(IpAddr) -> Result<(), HttpFetchError>,
{
    let mut guard = InFlightGuard {
        cache,
        key: key.clone(),
        slot: Arc::clone(&slot),
        finished: false,
    };

    let resolved = match resolver() {
        Ok(addrs) => addrs,
        Err(err) => {
            match &err {
                HttpFetchError::DnsResolutionFailed { reason, .. } => {
                    guard.finish(InFlightOutcome::DnsFailed(reason.clone()));
                }
                HttpFetchError::SsrfBlocked { reason, .. } => {
                    guard.finish(InFlightOutcome::SsrfBlocked(reason.clone()));
                }
                _ => {
                    guard.finish(InFlightOutcome::LeaderAborted);
                }
            }
            return Err(err);
        }
    };

    if let Err(cancel_err) = check_cancelled(cancellation, redacted_url) {
        guard.finish(InFlightOutcome::LeaderAborted);
        return Err(cancel_err);
    }

    if resolved.is_empty() {
        let reason = "DNS lookup returned no socket addresses".to_owned();
        guard.finish(InFlightOutcome::DnsFailed(reason.clone()));
        return Err(HttpFetchError::DnsResolutionFailed {
            redacted_url: redacted_url.to_owned(),
            reason,
        });
    }

    // Fail-closed: validate EVERY resolved IP before caching or returning ANY of them.
    if let Err(err) = validate_all_addrs(&resolved, validator) {
        match &err {
            HttpFetchError::SsrfBlocked { reason, .. } => {
                guard.finish(InFlightOutcome::SsrfBlocked(reason.clone()));
            }
            _ => {
                guard.finish(InFlightOutcome::LeaderAborted);
            }
        }
        return Err(err);
    }

    // All IPs passed policy validation: insert into cache, remove in-flight slot,
    // and notify all coalesced peer waiters.
    {
        let mut state = lock_unpoisoned(&cache.state);
        state.insert_bounded(
            key,
            resolved.clone(),
            cache.max_entries,
            cache.ttl,
            Instant::now(),
        );
        remove_matching_flight(&mut state, &guard.key, &guard.slot);
    }
    guard.finished = true;
    slot.publish(InFlightOutcome::Resolved(resolved.clone()));

    Ok(ResolvedAddrs {
        addrs: resolved,
        from_cache: false,
    })
}
