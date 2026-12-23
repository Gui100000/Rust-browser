use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use crate::net::{FetchCancellation, HttpFetchError};

use super::super::DnsCache;
use super::{allow_public_only, public_addr};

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
