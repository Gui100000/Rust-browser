//! Core state, key, entry, and in-flight coordination types for [`super::DnsCache`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct DnsCacheKey {
    host: String,
    port: u16,
}

impl DnsCacheKey {
    pub(super) fn new(host: &str, port: u16) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

pub(super) struct CachedDnsEntry {
    pub(super) addrs: Vec<SocketAddr>,
    pub(super) expires_at: Instant,
    pub(super) last_used_seq: u64,
}

#[derive(Clone)]
pub(super) enum InFlightOutcome {
    Resolved(Vec<SocketAddr>),
    DnsFailed(String),
    SsrfBlocked(String),
    LeaderAborted,
}

pub(super) struct InFlightSlot {
    pub(super) result: Mutex<Option<InFlightOutcome>>,
    pub(super) condvar: Condvar,
}

impl InFlightSlot {
    pub(super) fn new() -> Self {
        Self {
            result: Mutex::new(None),
            condvar: Condvar::new(),
        }
    }

    pub(super) fn publish(&self, outcome: InFlightOutcome) {
        let mut guard = lock_unpoisoned(&self.result);
        if guard.is_none() {
            *guard = Some(outcome);
            self.condvar.notify_all();
        }
    }
}

pub(super) struct DnsCacheState {
    pub(super) entries: HashMap<DnsCacheKey, CachedDnsEntry>,
    pub(super) in_flight: HashMap<DnsCacheKey, Arc<InFlightSlot>>,
    next_seq: u64,
}

impl DnsCacheState {
    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            in_flight: HashMap::new(),
            next_seq: 0,
        }
    }

    pub(super) fn next_sequence(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }
}

pub(super) enum LookupAction {
    CacheHit(Vec<SocketAddr>),
    WaitOn(Arc<InFlightSlot>),
    Lead(Arc<InFlightSlot>),
}

/// Result of a validated DNS lookup, indicating whether the addresses came from the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct ResolvedAddrs {
    pub(in super::super) addrs: Vec<SocketAddr>,
    pub(in super::super) from_cache: bool,
}

pub(super) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
