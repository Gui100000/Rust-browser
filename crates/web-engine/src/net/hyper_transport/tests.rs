use std::net::Ipv4Addr;
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::hyper_pool::TokioIo;
use super::connect::{build_h2_client, h2_max_header_list_size};
use super::response::map_hyper_error;
use super::*;

fn test_parsed_url(scheme: &str, port: u16) -> ParsedHttpUrl {
    ParsedHttpUrl::parse(&format!("{scheme}://127.0.0.1:{port}/test")).unwrap()
}

#[test]
fn h2_max_header_list_size_saturates_without_truncating() {
    let mut limits = HttpFetchLimits {
        max_header_bytes: 16 * 1024,
        ..HttpFetchLimits::default()
    };
    assert_eq!(h2_max_header_list_size(&limits), 16 * 1024);

    limits.max_header_bytes = usize::MAX;
    assert_eq!(h2_max_header_list_size(&limits), u32::MAX);
}

#[tokio::test]
async fn h2_client_rejects_oversized_response_header_list() {
    let limits = HttpFetchLimits {
        max_header_bytes: 256,
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        ..HttpFetchLimits::default()
    };
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server = tokio::spawn(async move {
        let mut h2_server = h2::server::handshake(server_io).await.unwrap();
        if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
            let oversized = "x".repeat(2048);
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("x-oversized", oversized)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
        }
        // Keep server alive briefly while client observes rejection.
        while let Some(Ok(_)) = h2_server.accept().await {}
    });

    let (sender, conn) = build_h2_client(&limits)
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let pool = HyperConnectionPool::new();
    let parsed = test_parsed_url("https", 443);
    let res = execute_on_conn(
        ActiveConn::Http2 {
            sender,
            resolved_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        &pool,
        HttpMethod::Get,
        &parsed,
        "RustBrowser-Test/1.0",
        &BTreeMap::new(),
        None,
        &limits,
        false,
        None,
    )
    .await;

    let err = res
        .err()
        .expect("oversized HTTP/2 header list must fail closed")
        .error;
    assert!(
        matches!(
            err,
            HttpFetchError::HeaderLimitExceeded { .. } | HttpFetchError::ProtocolError { .. }
        ),
        "expected HeaderLimitExceeded or ProtocolError, got: {err:?}"
    );

    server.abort();
}

#[tokio::test]
async fn h2_builder_enforces_max_header_list_size_at_framing_layer() {
    let limits = HttpFetchLimits {
        max_header_bytes: 256,
        ..HttpFetchLimits::default()
    };
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server = tokio::spawn(async move {
        let mut h2_server = h2::server::handshake(server_io).await.unwrap();
        if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
            let oversized = "y".repeat(2048);
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("x-oversized", oversized)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
        }
        while let Some(Ok(_)) = h2_server.accept().await {}
    });

    let (mut sender, conn) = build_h2_client(&limits)
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://127.0.0.1/test")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let err = sender
        .send_request(req)
        .await
        .expect_err("h2 framing layer must reject 2 KiB header under 256-byte limit");
    let mapped = map_hyper_error(&err, "https://127.0.0.1/test", None, None);
    assert!(
        matches!(
            mapped,
            HttpFetchError::HeaderLimitExceeded { .. } | HttpFetchError::ProtocolError { .. }
        ),
        "expected HeaderLimitExceeded or ProtocolError, got: {mapped:?}"
    );
    server.abort();
}

#[tokio::test]
async fn h2_client_accepts_response_headers_within_budget() {
    let limits = HttpFetchLimits {
        max_header_bytes: 4096,
        read_timeout: Duration::from_secs(5),
        write_timeout: Duration::from_secs(5),
        ..HttpFetchLimits::default()
    };
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    let server = tokio::spawn(async move {
        let mut h2_server = h2::server::handshake(server_io).await.unwrap();
        if let Some(Ok((_req, mut respond))) = h2_server.accept().await {
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header("content-type", "text/plain")
                .body(())
                .unwrap();
            let mut stream = respond.send_response(resp, false).unwrap();
            stream
                .send_data(Bytes::from_static(b"h2-ok"), true)
                .unwrap();
        }
        while let Some(Ok(_)) = h2_server.accept().await {}
    });

    let (sender, conn) = build_h2_client(&limits)
        .handshake(TokioIo::new(client_io))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let pool = HyperConnectionPool::new();
    let parsed = test_parsed_url("https", 443);
    let resp = execute_on_conn(
        ActiveConn::Http2 {
            sender,
            resolved_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        &pool,
        HttpMethod::Get,
        &parsed,
        "RustBrowser-Test/1.0",
        &BTreeMap::new(),
        None,
        &limits,
        false,
        None,
    )
    .await
    .map_err(|fail| fail.error)
    .expect("headers within budget should succeed");

    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body, b"h2-ok");
    server.abort();
}

#[tokio::test]
async fn h1_accepts_up_to_max_interim_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let mut wire = Vec::new();
        for _ in 0..MAX_INTERIM_RESPONSES {
            wire.extend_from_slice(
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
            );
        }
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        sock.write_all(&wire).await.unwrap();
        let _ = sock.shutdown().await;
    });

    let pool = HyperConnectionPool::new();
    let parsed = test_parsed_url("http", addr.port());
    let limits = HttpFetchLimits {
        read_timeout: Duration::from_secs(5),
        ..HttpFetchLimits::default()
    };
    let resp = execute_hyper_hop(
        &pool,
        HttpMethod::Get,
        &parsed,
        &[addr],
        "RustBrowser-Test/1.0",
        &BTreeMap::new(),
        None,
        &limits,
        None,
        None,
    )
    .await
    .expect("MAX_INTERIM_RESPONSES interim heads before 200 OK must succeed");

    assert_eq!(resp.status_code, 200);
    assert_eq!(resp.body, b"ok");
    server.await.unwrap();
}

#[tokio::test]
async fn h1_rejects_excessive_coalesced_interim_responses() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        let mut wire = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            wire.extend_from_slice(
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
            );
        }
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = sock.write_all(&wire).await;
        let _ = sock.shutdown().await;
    });

    let pool = HyperConnectionPool::new();
    let parsed = test_parsed_url("http", addr.port());
    let limits = HttpFetchLimits {
        read_timeout: Duration::from_secs(5),
        ..HttpFetchLimits::default()
    };
    let err = execute_hyper_hop(
        &pool,
        HttpMethod::Get,
        &parsed,
        &[addr],
        "RustBrowser-Test/1.0",
        &BTreeMap::new(),
        None,
        &limits,
        None,
        None,
    )
    .await
    .err()
    .expect("exceeding MAX_INTERIM_RESPONSES must fail closed");

    match err {
        HttpFetchError::ProtocolError { reason, .. } => {
            assert!(
                reason.contains("interim 1xx"),
                "unexpected plain-language reason: {reason}"
            );
        }
        other => panic!("expected ProtocolError, got: {other:?}"),
    }
    let _ = server.await;
}

#[tokio::test]
async fn h1_aborts_unbounded_interim_response_stream_without_waiting_for_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req_buf = [0u8; 1024];
        let _ = sock.read(&mut req_buf).await;
        for _ in 0..(MAX_INTERIM_RESPONSES + 4) {
            if sock
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </flood.css>; rel=preload\r\n\r\n")
                .await
                .is_err()
            {
                break;
            }
        }
        // Never send a final status; hold connection open so a missing cap would hang.
        tokio::time::sleep(Duration::from_secs(10)).await;
    });

    let pool = HyperConnectionPool::new();
    let parsed = test_parsed_url("http", addr.port());
    let limits = HttpFetchLimits {
        read_timeout: Duration::from_secs(10),
        ..HttpFetchLimits::default()
    };
    let started = Instant::now();
    let err = execute_hyper_hop(
        &pool,
        HttpMethod::Get,
        &parsed,
        &[addr],
        "RustBrowser-Test/1.0",
        &BTreeMap::new(),
        None,
        &limits,
        None,
        None,
    )
    .await
    .err()
    .expect("unbounded 1xx stream must abort immediately");

    assert!(
        started.elapsed() < Duration::from_secs(3),
        "should fail closed before read_timeout, elapsed={:?}",
        started.elapsed()
    );
    match err {
        HttpFetchError::ProtocolError { reason, .. } => {
            assert!(
                reason.contains("interim 1xx"),
                "unexpected plain-language reason: {reason}"
            );
        }
        other => panic!("expected ProtocolError, got: {other:?}"),
    }
    server.abort();
}
