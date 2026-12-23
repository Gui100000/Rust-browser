use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use crate::net::HttpFetchError;

use super::{DnsCache, ResolvedAddrs};

mod coalesce_tests;
mod fetcher_tests;

pub(super) fn public_addr(last_octet: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, last_octet)), port)
}

pub(super) fn allow_public_only(ip: IpAddr) -> Result<(), HttpFetchError> {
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
