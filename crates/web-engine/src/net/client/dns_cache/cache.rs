//! Bounded LRU eviction, TTL expiration, invalidation, and fail-closed IP policy validation.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::net::HttpFetchError;

use super::types::{CachedDnsEntry, DnsCacheKey, DnsCacheState, InFlightSlot, LookupAction};

impl DnsCacheState {
    pub(super) fn purge_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    pub(super) fn insert_bounded(
        &mut self,
        key: DnsCacheKey,
        addrs: Vec<SocketAddr>,
        max_entries: usize,
        ttl: Duration,
        now: Instant,
    ) {
        if max_entries == 0 || ttl.is_zero() || addrs.is_empty() {
            return;
        }
        let Some(expires_at) = now.checked_add(ttl) else {
            return;
        };
        self.purge_expired(now);
        if !self.entries.contains_key(&key)
            && self.entries.len() >= max_entries
            && let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&lru_key);
        }
        let seq = self.next_sequence();
        self.entries.insert(
            key,
            CachedDnsEntry {
                addrs,
                expires_at,
                last_used_seq: seq,
            },
        );
    }

    pub(super) fn lookup_or_join_flight(
        &mut self,
        key: &DnsCacheKey,
        now: Instant,
    ) -> LookupAction {
        if let Some(entry) = self.entries.get_mut(key) {
            if entry.expires_at > now && !entry.addrs.is_empty() {
                let addrs = entry.addrs.clone();
                let seq = self.next_sequence();
                if let Some(entry) = self.entries.get_mut(key) {
                    entry.last_used_seq = seq;
                }
                LookupAction::CacheHit(addrs)
            } else {
                self.entries.remove(key);
                self.join_or_lead(key)
            }
        } else {
            self.join_or_lead(key)
        }
    }

    pub(super) fn invalidate_if_matching(
        &mut self,
        key: &DnsCacheKey,
        failed_addrs: &[SocketAddr],
    ) {
        if self
            .entries
            .get(key)
            .is_some_and(|entry| entry.addrs == failed_addrs)
        {
            self.entries.remove(key);
        }
    }

    fn join_or_lead(&mut self, key: &DnsCacheKey) -> LookupAction {
        if let Some(existing) = self.in_flight.get(key) {
            LookupAction::WaitOn(Arc::clone(existing))
        } else {
            let slot = Arc::new(InFlightSlot::new());
            self.in_flight.insert(key.clone(), Arc::clone(&slot));
            LookupAction::Lead(slot)
        }
    }
}

pub(super) fn validate_all_addrs<V>(
    addrs: &[SocketAddr],
    validator: &V,
) -> Result<(), HttpFetchError>
where
    V: Fn(IpAddr) -> Result<(), HttpFetchError>,
{
    for addr in addrs {
        validator(addr.ip())?;
    }
    Ok(())
}
