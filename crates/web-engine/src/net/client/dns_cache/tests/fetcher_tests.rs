use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
#[cfg(feature = "net")]
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::Duration;

#[cfg(feature = "net")]
use crate::net::FetchCancellation;
use crate::net::{HttpFetchError, HttpFetcher, PureRustHttpFetcher};

use super::public_addr;

fn spawn_single_response_http_server(body: &'static str) -> (SocketAddr, thread::JoinHandle<()>) {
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
            let _ = writer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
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
