//! Bounded TTL DNS cache with single-flight in-flight coalescing and fail-closed SSRF validation.
//!
//! Entries are keyed by canonical ASCII-lowercase `(host, port)`, capped at
//! [`DEFAULT_DNS_CACHE_MAX_ENTRIES`] (128) with LRU eviction, and expire after
//! [`DEFAULT_DNS_CACHE_TTL`] (30 seconds). Resolved address lists are only inserted after
//! **every** [`IpAddr`] passes [`EngineNavigationPolicy`](crate::backend::EngineNavigationPolicy)
//! validation, and every cached [`IpAddr`] is re-validated on every cache hit before being
//! returned to connection pool checkout or TCP dial.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::net::pool::DEFAULT_IDLE_TIMEOUT;
use crate::net::{FetchCancellation, HttpFetchError};

use super::stream::check_cancelled;

/// Default maximum number of `(host, port)` entries retained in the DNS cache.
pub(super) const DEFAULT_DNS_CACHE_MAX_ENTRIES: usize = 128;

/// Default TTL for cached validated DNS entries, aligned with [`DEFAULT_IDLE_TIMEOUT`] (30s).
pub(super) const DEFAULT_DNS_CACHE_TTL: Duration = DEFAULT_IDLE_TIMEOUT;

/// Bounded wait interval when waiting on an in-flight leader so peer waiters observe
/// [`FetchCancellation`] promptly without busy-spinning.
const COALESCE_WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    host: String,
    port: u16,
}

impl DnsCacheKey {
    fn new(host: &str, port: u16) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            port,
        }
    }
}

struct CachedDnsEntry {
    addrs: Vec<SocketAddr>,
    expires_at: Instant,
    last_used_seq: u64,
}

#[derive(Clone)]
enum InFlightOutcome {
    Resolved(Vec<SocketAddr>),
    DnsFailed(String),
    SsrfBlocked(String),
    LeaderAborted,
}

struct InFlightSlot {
    result: Mutex<Option<InFlightOutcome>>,
    condvar: Condvar,
}

impl InFlightSlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            condvar: Condvar::new(),
        }
    }

    fn publish(&self, outcome: InFlightOutcome) {
        let mut guard = lock_unpoisoned(&self.result);
        if guard.is_none() {
            *guard = Some(outcome);
            self.condvar.notify_all();
        }
    }
}

struct DnsCacheState {
    entries: HashMap<DnsCacheKey, CachedDnsEntry>,
    in_flight: HashMap<DnsCacheKey, Arc<InFlightSlot>>,
    next_seq: u64,
}

impl DnsCacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            in_flight: HashMap::new(),
            next_seq: 0,
        }
    }

    fn next_sequence(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        seq
    }

    fn purge_expired(&mut self, now: Instant) {
        self.entries.retain(|_, entry| entry.expires_at > now);
    }

    fn insert_bounded(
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
}

/// Result of a validated DNS lookup, indicating whether the addresses came from the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedAddrs {
    pub(super) addrs: Vec<SocketAddr>,
    pub(super) from_cache: bool,
}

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
                if let Some(entry) = state.entries.get_mut(&key) {
                    if entry.expires_at > now && !entry.addrs.is_empty() {
                        let addrs = entry.addrs.clone();
                        let seq = state.next_sequence();
                        if let Some(entry) = state.entries.get_mut(&key) {
                            entry.last_used_seq = seq;
                        }
                        LookupAction::CacheHit(addrs)
                    } else {
                        state.entries.remove(&key);
                        Self::join_or_lead(&mut state, &key)
                    }
                } else {
                    Self::join_or_lead(&mut state, &key)
                }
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
                    match outcome {
                        InFlightOutcome::Resolved(addrs) => {
                            validate_all_addrs(&addrs, &validator)?;
                            return Ok(ResolvedAddrs {
                                addrs,
                                from_cache: false,
                            });
                        }
                        InFlightOutcome::DnsFailed(reason) => {
                            return Err(HttpFetchError::DnsResolutionFailed {
                                redacted_url: redacted_url.to_owned(),
                                reason,
                            });
                        }
                        InFlightOutcome::SsrfBlocked(reason) => {
                            return Err(HttpFetchError::SsrfBlocked {
                                redacted_url: redacted_url.to_owned(),
                                reason,
                            });
                        }
                        InFlightOutcome::LeaderAborted => {
                            // Leader was cancelled or aborted; retry to check cache or become leader.
                            continue;
                        }
                    }
                }
                LookupAction::Lead(slot) => {
                    let mut guard = InFlightGuard {
                        cache: self,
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
                    if let Err(err) = validate_all_addrs(&resolved, &validator) {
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
                        let mut state = lock_unpoisoned(&self.state);
                        state.insert_bounded(
                            key,
                            resolved.clone(),
                            self.max_entries,
                            self.ttl,
                            Instant::now(),
                        );
                        remove_matching_flight(&mut state, &guard.key, &guard.slot);
                    }
                    guard.finished = true;
                    slot.publish(InFlightOutcome::Resolved(resolved.clone()));

                    return Ok(ResolvedAddrs {
                        addrs: resolved,
                        from_cache: false,
                    });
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
        if state
            .entries
            .get(&key)
            .is_some_and(|entry| entry.addrs == failed_addrs)
        {
            state.entries.remove(&key);
        }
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

    fn join_or_lead(state: &mut DnsCacheState, key: &DnsCacheKey) -> LookupAction {
        if let Some(existing) = state.in_flight.get(key) {
            LookupAction::WaitOn(Arc::clone(existing))
        } else {
            let slot = Arc::new(InFlightSlot::new());
            state.in_flight.insert(key.clone(), Arc::clone(&slot));
            LookupAction::Lead(slot)
        }
    }
}

enum LookupAction {
    CacheHit(Vec<SocketAddr>),
    WaitOn(Arc<InFlightSlot>),
    Lead(Arc<InFlightSlot>),
}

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

fn validate_all_addrs<V>(addrs: &[SocketAddr], validator: &V) -> Result<(), HttpFetchError>
where
    V: Fn(IpAddr) -> Result<(), HttpFetchError>,
{
    for addr in addrs {
        validator(addr.ip())?;
    }
    Ok(())
}

fn wait_for_flight(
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

fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, BufRead, BufReader, Write};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::thread;
    use std::time::Duration;

    use crate::net::{FetchCancellation, HttpFetchError, HttpFetcher, PureRustHttpFetcher};

    use super::{DnsCache, ResolvedAddrs};

    fn public_addr(last_octet: u8, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, last_octet)), port)
    }

    fn allow_public_only(ip: IpAddr) -> Result<(), HttpFetchError> {
        match ip {
            IpAddr::V4(v4)
                if !v4.is_private()
                    && !v4.is_loopback()
                    && !v4.is_link_local()
                    && !v4.is_unspecified() =>
            {
                Ok(())
            }
            _ => Err(HttpFetchError::SsrfBlocked {
                redacted_url: "https://example.test".to_owned(),
                reason: "blocked by SSRF policy".to_owned(),
            }),
        }
    }

    fn spawn_single_response_http_server(
        body: &'static str,
    ) -> (SocketAddr, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept client");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut writer = stream.try_clone().expect("clone stream");
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap_or(0);
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = writer.write_all(resp.as_bytes());
            let _ = writer.flush();
        });
        (addr, handle)
    }

    #[test]
    fn cache_reuses_canonical_host_port_and_distinguishes_ports() {
        let cache = DnsCache::with_config(16, Duration::from_secs(30));
        let calls = AtomicUsize::new(0);

        let first = cache
            .resolve_or_coalesce(
                "Example.COM",
                443,
                "https://example.com",
                None,
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(34, 443)])
                },
                allow_public_only,
            )
            .expect("initial lookup");
        assert!(!first.from_cache);
        assert_eq!(first.addrs, vec![public_addr(34, 443)]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let second = cache
            .resolve_or_coalesce(
                "example.com",
                443,
                "https://example.com/sub",
                None,
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(35, 443)])
                },
                allow_public_only,
            )
            .expect("cached lookup");
        assert!(second.from_cache);
        assert_eq!(second.addrs, vec![public_addr(34, 443)]);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Distinct port is a distinct cache key.
        let other_port = cache
            .resolve_or_coalesce(
                "example.com",
                80,
                "http://example.com",
                None,
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(36, 80)])
                },
                allow_public_only,
            )
            .expect("other port lookup");
        assert!(!other_port.from_cache);
        assert_eq!(other_port.addrs, vec![public_addr(36, 80)]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn cache_expires_entries_after_ttl() {
        let cache = DnsCache::with_config(16, Duration::from_millis(30));
        let calls = AtomicUsize::new(0);

        let first = cache
            .resolve_or_coalesce(
                "ttl.example",
                443,
                "https://ttl.example",
                None,
                || {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(10 + n as u8, 443)])
                },
                allow_public_only,
            )
            .expect("first lookup");
        assert!(!first.from_cache);
        assert_eq!(first.addrs, vec![public_addr(10, 443)]);

        thread::sleep(Duration::from_millis(50));

        let refreshed = cache
            .resolve_or_coalesce(
                "ttl.example",
                443,
                "https://ttl.example",
                None,
                || {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(10 + n as u8, 443)])
                },
                allow_public_only,
            )
            .expect("post-ttl lookup");
        assert!(!refreshed.from_cache);
        assert_eq!(refreshed.addrs, vec![public_addr(11, 443)]);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn cache_evicts_lru_entry_when_capacity_exceeded() {
        let cache = DnsCache::with_config(2, Duration::from_secs(30));

        // Insert a and b.
        cache
            .resolve_or_coalesce(
                "a.example",
                80,
                "http://a.example",
                None,
                || Ok(vec![public_addr(1, 80)]),
                allow_public_only,
            )
            .expect("insert a");
        cache
            .resolve_or_coalesce(
                "b.example",
                80,
                "http://b.example",
                None,
                || Ok(vec![public_addr(2, 80)]),
                allow_public_only,
            )
            .expect("insert b");

        // Touch a so b becomes least recently used.
        let hit_a = cache
            .resolve_or_coalesce(
                "a.example",
                80,
                "http://a.example",
                None,
                || panic!("a.example should hit cache"),
                allow_public_only,
            )
            .expect("hit a");
        assert!(hit_a.from_cache);

        // Insert c: capacity 2 must evict b.example, retaining a.example and c.example.
        cache
            .resolve_or_coalesce(
                "c.example",
                80,
                "http://c.example",
                None,
                || Ok(vec![public_addr(3, 80)]),
                allow_public_only,
            )
            .expect("insert c");
        assert_eq!(cache.len(), 2);

        let still_cached_a = cache
            .resolve_or_coalesce(
                "a.example",
                80,
                "http://a.example",
                None,
                || panic!("a.example should remain cached"),
                allow_public_only,
            )
            .expect("a still cached");
        assert!(still_cached_a.from_cache);

        let b_calls = AtomicUsize::new(0);
        let evicted_b = cache
            .resolve_or_coalesce(
                "b.example",
                80,
                "http://b.example",
                None,
                || {
                    b_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(vec![public_addr(22, 80)])
                },
                allow_public_only,
            )
            .expect("re-resolve b");
        assert!(!evicted_b.from_cache);
        assert_eq!(b_calls.load(Ordering::SeqCst), 1);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn single_flight_coalesces_four_concurrent_threads_into_one_lookup() {
        let cache = Arc::new(DnsCache::with_config(16, Duration::from_secs(30)));
        let start_barrier = Arc::new(Barrier::new(4));
        let resolver_calls = Arc::new(AtomicUsize::new(0));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));

        let mut handles = Vec::new();
        for idx in 0..4 {
            let cache = Arc::clone(&cache);
            let barrier = Arc::clone(&start_barrier);
            let calls = Arc::clone(&resolver_calls);
            let entered_tx = Arc::clone(&entered_tx);
            let release_rx = Arc::clone(&release_rx);
            handles.push(thread::spawn(move || {
                barrier.wait();
                cache.resolve_or_coalesce(
                    "cdn.example.test",
                    443,
                    &format!("https://cdn.example.test/asset-{idx}.js"),
                    None,
                    || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if let Some(tx) = entered_tx.lock().expect("entered_tx").take() {
                            let _ = tx.send(());
                        }
                        let _ = release_rx
                            .lock()
                            .expect("release_rx")
                            .recv_timeout(Duration::from_secs(2));
                        Ok(vec![public_addr(42, 443)])
                    },
                    allow_public_only,
                )
            }));
        }

        // Wait until the single leader enters the resolver, give peers a moment to join in-flight,
        // then release the leader.
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("leader entered resolver");
        thread::sleep(Duration::from_millis(30));
        release_tx.send(()).expect("release leader");

        for handle in handles {
            let res = handle.join().expect("worker joined").expect("lookup ok");
            assert_eq!(res.addrs, vec![public_addr(42, 443)]);
        }

        assert_eq!(
            resolver_calls.load(Ordering::SeqCst),
            1,
            "4 concurrent cold lookups must coalesce into exactly 1 OS lookup"
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn cancelled_waiter_aborts_while_leader_completes() {
        let cache = Arc::new(DnsCache::with_config(16, Duration::from_secs(30)));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let leader_cache = Arc::clone(&cache);
        let leader = thread::spawn(move || {
            leader_cache.resolve_or_coalesce(
                "slow.example.test",
                443,
                "https://slow.example.test/doc",
                None,
                || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                    Ok(vec![public_addr(77, 443)])
                },
                allow_public_only,
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("leader started");

        let waiter_cancel = FetchCancellation::new();
        let waiter_cancel_trigger = waiter_cancel.clone();
        let waiter_cache = Arc::clone(&cache);
        let waiter = thread::spawn(move || {
            waiter_cache.resolve_or_coalesce(
                "slow.example.test",
                443,
                "https://slow.example.test/subresource.css",
                Some(&waiter_cancel),
                || panic!("waiter must not execute resolver while leader is in flight"),
                allow_public_only,
            )
        });

        thread::sleep(Duration::from_millis(25));
        waiter_cancel_trigger.cancel();

        let waiter_err = waiter
            .join()
            .expect("waiter joined")
            .expect_err("cancelled waiter must fail with Cancelled");
        assert!(matches!(waiter_err, HttpFetchError::Cancelled { .. }));

        // Leader still completes and populates cache.
        release_tx.send(()).expect("release leader");
        let leader_res = leader.join().expect("leader joined").expect("leader ok");
        assert_eq!(leader_res.addrs, vec![public_addr(77, 443)]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn leader_cancellation_promotes_waiting_peer_to_resolve() {
        let cache = Arc::new(DnsCache::with_config(16, Duration::from_secs(30)));
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let leader_cancel = FetchCancellation::new();
        let leader_cancel_trigger = leader_cancel.clone();

        let leader_cache = Arc::clone(&cache);
        let leader = thread::spawn(move || {
            leader_cache.resolve_or_coalesce(
                "handoff.example.test",
                443,
                "https://handoff.example.test/a",
                Some(&leader_cancel),
                || {
                    let _ = entered_tx.send(());
                    let _ = release_rx.recv_timeout(Duration::from_secs(2));
                    Err(HttpFetchError::Cancelled {
                        redacted_url: "https://handoff.example.test/a".to_owned(),
                    })
                },
                allow_public_only,
            )
        });

        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("leader started");

        let peer_cache = Arc::clone(&cache);
        let peer = thread::spawn(move || {
            peer_cache.resolve_or_coalesce(
                "handoff.example.test",
                443,
                "https://handoff.example.test/b",
                None,
                || Ok(vec![public_addr(88, 443)]),
                allow_public_only,
            )
        });

        thread::sleep(Duration::from_millis(25));
        leader_cancel_trigger.cancel();
        let _ = release_tx.send(());

        let leader_err = leader
            .join()
            .expect("leader joined")
            .expect_err("leader cancelled");
        assert!(matches!(leader_err, HttpFetchError::Cancelled { .. }));

        let peer_res = peer
            .join()
            .expect("peer joined")
            .expect("peer promoted to leader and succeeded");
        assert_eq!(peer_res.addrs, vec![public_addr(88, 443)]);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn ssrf_blocked_dual_record_and_failed_lookups_are_never_cached() {
        let cache = DnsCache::with_config(16, Duration::from_secs(30));

        // 1. Dual-record poisoned response: one public IP + one metadata IP -> fail closed.
        let dual_err = cache
            .resolve_or_coalesce(
                "dual.example.test",
                80,
                "http://dual.example.test",
                None,
                || {
                    Ok(vec![
                        public_addr(34, 80),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80),
                    ])
                },
                allow_public_only,
            )
            .expect_err("dual-record poisoned DNS must be rejected");
        assert!(matches!(dual_err, HttpFetchError::SsrfBlocked { .. }));
        assert_eq!(cache.len(), 0);

        // 2. DNS error -> never cached.
        let dns_err = cache
            .resolve_or_coalesce(
                "nxdomain.example.test",
                80,
                "http://nxdomain.example.test",
                None,
                || {
                    Err(HttpFetchError::DnsResolutionFailed {
                        redacted_url: "http://nxdomain.example.test".to_owned(),
                        reason: "NXDOMAIN".to_owned(),
                    })
                },
                allow_public_only,
            )
            .expect_err("DNS error must propagate");
        assert!(matches!(
            dns_err,
            HttpFetchError::DnsResolutionFailed { .. }
        ));
        assert_eq!(cache.len(), 0);

        // 3. Empty address list -> never cached.
        let empty_err = cache
            .resolve_or_coalesce(
                "empty.example.test",
                80,
                "http://empty.example.test",
                None,
                || Ok(Vec::new()),
                allow_public_only,
            )
            .expect_err("empty address list must fail");
        assert!(matches!(
            empty_err,
            HttpFetchError::DnsResolutionFailed { .. }
        ));
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn cache_hit_revalidates_every_ip_against_policy() {
        let cache = DnsCache::with_config(16, Duration::from_secs(30));
        let allow_flag = AtomicBool::new(true);

        let first = cache
            .resolve_or_coalesce(
                "recheck.example.test",
                443,
                "https://recheck.example.test",
                None,
                || Ok(vec![public_addr(55, 443)]),
                |ip| {
                    if allow_flag.load(Ordering::SeqCst) {
                        allow_public_only(ip)
                    } else {
                        Err(HttpFetchError::SsrfBlocked {
                            redacted_url: "https://recheck.example.test".to_owned(),
                            reason: "dynamically blocked".to_owned(),
                        })
                    }
                },
            )
            .expect("initial lookup succeeds");
        assert_eq!(
            first,
            ResolvedAddrs {
                addrs: vec![public_addr(55, 443)],
                from_cache: false,
            }
        );

        // Flip policy to reject on cache hit: must fail closed before returning cached address.
        allow_flag.store(false, Ordering::SeqCst);
        let hit_err = cache
            .resolve_or_coalesce(
                "recheck.example.test",
                443,
                "https://recheck.example.test",
                None,
                || panic!("resolver must not run on cache hit"),
                |_| {
                    Err(HttpFetchError::SsrfBlocked {
                        redacted_url: "https://recheck.example.test".to_owned(),
                        reason: "dynamically blocked".to_owned(),
                    })
                },
            )
            .expect_err("cache hit must fail closed when policy rejects cached IP");
        assert!(matches!(hit_err, HttpFetchError::SsrfBlocked { .. }));
    }

    #[test]
    fn fetcher_reuses_dns_cache_and_coalesces_concurrent_requests() {
        // Spawn a multi-accept local HTTP server handling 5 sequential/concurrent requests.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let addr = listener.local_addr().expect("local_addr");
        let server = thread::spawn(move || {
            for _ in 0..5 {
                let (stream, _) = listener.accept().expect("accept");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut writer = stream.try_clone().expect("clone");
                let mut reader = BufReader::new(stream);
                loop {
                    let mut line = String::new();
                    let n = reader.read_line(&mut line).unwrap_or(0);
                    if n == 0 || line == "\r\n" || line == "\n" {
                        break;
                    }
                }
                let _ = writer.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = writer.flush();
            }
        });

        let dns_calls = Arc::new(AtomicUsize::new(0));
        let dns_calls_clone = Arc::clone(&dns_calls);
        let fetcher = Arc::new(
            PureRustHttpFetcher::new()
                .with_allow_loopback_for_tests(true)
                .with_test_dns_resolver(move |_host, _port| {
                    dns_calls_clone.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(20));
                    Ok(vec![addr])
                }),
        );

        // 4 concurrent cold requests to the same hostname must coalesce into 1 DNS lookup.
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for idx in 0..4 {
            let fetcher = Arc::clone(&fetcher);
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                fetcher
                    .get(&format!(
                        "http://cdn.local.example:{}/asset-{idx}",
                        addr.port()
                    ))
                    .expect("concurrent GET")
            }));
        }
        for handle in handles {
            assert_eq!(handle.join().expect("join").body_text_lossy(), "ok");
        }
        assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fetcher.dns_cache_len(), 1);

        // 5th request hits the DNS cache without calling the resolver again.
        let fifth = fetcher
            .get(&format!(
                "http://CDN.LOCAL.EXAMPLE:{}/robots.txt",
                addr.port()
            ))
            .expect("cached GET");
        assert_eq!(fifth.body_text_lossy(), "ok");
        assert_eq!(dns_calls.load(Ordering::SeqCst), 1);

        server.join().expect("server thread");
    }

    #[test]
    fn fetcher_invalidates_stale_dns_cache_on_fresh_dial_failure_and_retries_once() {
        // Server 1 handles request 1, then closes its listener so its port stops accepting TCP.
        let (addr1, server1) = spawn_single_response_http_server("first");
        let (addr2, server2) = spawn_single_response_http_server("rotated");

        let dns_calls = Arc::new(AtomicUsize::new(0));
        let dns_calls_clone = Arc::clone(&dns_calls);
        let fetcher = PureRustHttpFetcher::new()
            .with_allow_loopback_for_tests(true)
            .with_test_dns_resolver(move |_host, _port| {
                let call = dns_calls_clone.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    Ok(vec![addr1])
                } else {
                    Ok(vec![addr2])
                }
            });

        let url = format!("http://rotating.example.test:{}/page", addr1.port());
        let r1 = fetcher.get(&url).expect("initial fetch on addr1");
        assert_eq!(r1.body_text_lossy(), "first");
        assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
        assert_eq!(fetcher.dns_cache_len(), 1);

        // Wait for server1 to finish and drop its TcpListener so addr1 refuses fresh connections.
        server1.join().expect("server1 done");

        // Request 2 hits the cached stale addr1, fails fresh TCP dial, invalidates the cache,
        // retries resolution once (getting addr2), and succeeds!
        let r2 = fetcher
            .get(&url)
            .expect("second fetch should invalidate stale cache and succeed on rotated addr2");
        assert_eq!(r2.body_text_lossy(), "rotated");
        assert_eq!(
            dns_calls.load(Ordering::SeqCst),
            2,
            "stale dial failure must trigger exactly one live re-resolution"
        );
        assert_eq!(fetcher.dns_cache_len(), 1);

        server2.join().expect("server2 done");
    }

    #[test]
    fn fetcher_rejects_dual_record_poisoned_dns_and_keeps_fast_paths_off_cache() {
        let (addr, server) = spawn_single_response_http_server("literal");

        // 1. Dual-record poisoned DNS response must fail closed and leave DNS cache empty.
        let poisoned_fetcher = PureRustHttpFetcher::new().with_test_dns_resolver(|_host, port| {
            Ok(vec![
                public_addr(34, port),
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), port),
            ])
        });
        let err = poisoned_fetcher
            .get("http://poisoned.example.test/secret")
            .expect_err("dual-record poisoned DNS must be SSRF-blocked");
        assert!(matches!(err, HttpFetchError::SsrfBlocked { .. }));
        assert_eq!(poisoned_fetcher.dns_cache_len(), 0);

        // 2. IP literal and test_dns_overrides fast paths must not populate the DNS cache.
        let fast_path_fetcher = PureRustHttpFetcher::new()
            .with_allow_loopback_for_tests(true)
            .with_test_dns_override("override.example.test", IpAddr::V4(Ipv4Addr::LOCALHOST))
            .with_test_dns_resolver(|_host, _port| {
                Err(io::Error::other("fast paths must bypass DNS resolver"))
            });
        let resp = fast_path_fetcher
            .get(&format!("http://127.0.0.1:{}/direct", addr.port()))
            .expect("IP literal fetch");
        assert_eq!(resp.body_text_lossy(), "literal");
        assert_eq!(fast_path_fetcher.dns_cache_len(), 0);

        server.join().expect("server done");

        let (addr_override, server_override) = spawn_single_response_http_server("override");
        let resp2 = fast_path_fetcher
            .get(&format!(
                "http://override.example.test:{}/via-override",
                addr_override.port()
            ))
            .expect("test_dns_override fetch");
        assert_eq!(resp2.body_text_lossy(), "override");
        assert_eq!(fast_path_fetcher.dns_cache_len(), 0);
        server_override.join().expect("server_override done");
    }

    #[cfg(feature = "net")]
    #[test]
    fn net_feature_spawn_blocking_dns_honors_cancellation() {
        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
        let release_rx = Arc::new(Mutex::new(release_rx));

        let fetcher = PureRustHttpFetcher::new()
            .with_allow_loopback_for_tests(true)
            .with_test_dns_resolver(move |_host, port| {
                if let Some(tx) = entered_tx.lock().expect("entered_tx").take() {
                    let _ = tx.send(());
                }
                let _ = release_rx
                    .lock()
                    .expect("release_rx")
                    .recv_timeout(Duration::from_secs(2));
                Ok(vec![public_addr(99, port)])
            });

        let cancel = FetchCancellation::new();
        let cancel_trigger = cancel.clone();
        let canceller = thread::spawn(move || {
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("resolver entered spawn_blocking");
            cancel_trigger.cancel();
        });

        let err = fetcher
            .get_cancellable("http://stalled-dns.example.test/page", &cancel)
            .expect_err("cancelled spawn_blocking DNS lookup must abort promptly");
        assert!(
            matches!(err, HttpFetchError::Cancelled { .. }),
            "expected Cancelled, got {err:?}"
        );
        assert_eq!(fetcher.dns_cache_len(), 0);

        let _ = release_tx.send(());
        canceller.join().expect("canceller thread");
    }
}
