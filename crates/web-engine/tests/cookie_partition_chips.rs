//! Integration and unit tests for partition-keyed `CookieJar`, RFC 6265bis CHIPS (`Partitioned`),
//! bounded per-partition/global eviction, redacted `Debug` output, and `PureRustHttpFetcher`
//! partition & cross-site enforcement.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

use web_engine::EngineNavigationPolicy;
use web_engine::net::{
    CookieJar, CookiePartitionKey, DEFAULT_COOKIE_PARTITION_ID, HttpFetcher, HttpMethod,
    HttpRequest, PureRustHttpFetcher,
};

#[test]
fn chips_partitioned_requires_secure_and_isolates_by_top_level_site() {
    let jar = CookieJar::new();
    let site_a = CookiePartitionKey::new("tab-1")
        .with_top_level_site(Some("https://site-a.example/page".to_owned()));
    let site_b = CookiePartitionKey::new("tab-1")
        .with_top_level_site(Some("https://site-b.example/page".to_owned()));

    // Fail closed: `Partitioned` without `Secure` MUST be rejected even over HTTPS.
    jar.store_from_response_in_partition(
        "https://embed.thirdparty.example/widget",
        &["bad_chips=rejected; Path=/; Partitioned"],
        &site_a,
    );
    assert!(jar.is_empty());

    // Fail closed: `Partitioned` + `Secure` over plaintext HTTP MUST be rejected.
    jar.store_from_response_in_partition(
        "http://embed.thirdparty.example/widget",
        &["bad_http=rejected; Secure; Path=/; Partitioned"],
        &site_a,
    );
    assert!(jar.is_empty());

    // Valid CHIPS cookie over HTTPS with `Secure; SameSite=None; Partitioned`.
    jar.store_from_response_in_partition(
        "https://embed.thirdparty.example/widget",
        &["chips_id=alpha; Secure; Path=/; SameSite=None; Partitioned"],
        &site_a,
    );
    assert_eq!(jar.len(), 1);

    // Visible under site_a.
    let hdr_a = jar.cookie_header_for_partition(
        "https://embed.thirdparty.example/widget",
        HttpMethod::Get,
        true,
        &site_a,
    );
    assert_eq!(hdr_a.as_deref(), Some("chips_id=alpha"));

    let cookies_a =
        jar.cookies_for_url_in_partition("https://embed.thirdparty.example/widget", true, &site_a);
    assert_eq!(cookies_a.len(), 1);
    assert!(cookies_a[0].partitioned);
    assert_eq!(
        cookies_a[0].partition_key.top_level_site.as_deref(),
        Some("https://site-a.example")
    );

    // Isolated from site_b even within the same tab partition.
    let hdr_b = jar.cookie_header_for_partition(
        "https://embed.thirdparty.example/widget",
        HttpMethod::Get,
        true,
        &site_b,
    );
    assert!(hdr_b.is_none());

    // Isolated from another tab even under the same top-level site.
    let other_tab_site_a = CookiePartitionKey::new("tab-2")
        .with_top_level_site(Some("https://site-a.example".to_owned()));
    assert!(
        jar.cookie_header_for_partition(
            "https://embed.thirdparty.example/widget",
            HttpMethod::Get,
            true,
            &other_tab_site_a,
        )
        .is_none()
    );
}

#[test]
fn noisy_partition_cannot_evict_secure_cookies_from_another_partition() {
    let jar = CookieJar::new()
        .with_max_cookies(4)
        .with_max_cookies_per_partition(3);
    let human = CookiePartitionKey::new("session-1:tab-1");
    let noisy_agent = CookiePartitionKey::new("agent-oauth-tab-1");

    jar.store_from_response_in_partition(
        "https://bank.example/dashboard",
        &[
            "human_auth=val_one; Secure; HttpOnly; Path=/",
            "human_csrf=val_two; Secure; Path=/",
        ],
        &human,
    );
    assert_eq!(jar.partition_len("session-1:tab-1"), 2);

    // Noisy agent floods both HTTP non-Secure and HTTPS Secure cookies beyond global capacity.
    for idx in 0..10 {
        jar.store_from_response_in_partition(
            "http://noisy.example/",
            &[&format!("flood_http_{idx}=x; Path=/")],
            &noisy_agent,
        );
        jar.store_from_response_in_partition(
            "https://noisy.example/",
            &[&format!("flood_https_{idx}=y; Secure; Path=/")],
            &noisy_agent,
        );
    }

    // Both `Secure` human cookies MUST still be intact.
    let human_cookies =
        jar.cookies_for_url_in_partition("https://bank.example/dashboard", true, &human);
    assert_eq!(human_cookies.len(), 2);
    assert!(human_cookies.iter().any(|c| c.name == "human_auth"));
    assert!(human_cookies.iter().any(|c| c.name == "human_csrf"));
    assert!(jar.len() <= 4);
}

#[test]
fn debug_formatting_redacts_cookie_values_and_partition_ids() {
    let jar = CookieJar::new();
    let partition = CookiePartitionKey::new("internal-human-tab-42")
        .with_top_level_site(Some("https://app.example".to_owned()));
    jar.store_from_response_in_partition(
        "https://app.example/",
        &["sid=opaque_session_val_999; Secure; HttpOnly; Path=/; Partitioned"],
        &partition,
    );

    let key_dbg = format!("{partition:?}");
    assert!(!key_dbg.contains("internal-human-tab-42"));
    assert!(key_dbg.contains("[REDACTED]"));

    let cookies = jar.cookies_for_url_in_partition("https://app.example/", true, &partition);
    assert_eq!(cookies.len(), 1);
    let cookie_dbg = format!("{:?}", cookies[0]);
    assert!(!cookie_dbg.contains("opaque_session_val_999"));
    assert!(!cookie_dbg.contains("internal-human-tab-42"));

    let jar_dbg = format!("{jar:?}");
    assert!(!jar_dbg.contains("opaque_session_val_999"));
    assert!(!jar_dbg.contains("internal-human-tab-42"));

    let req = HttpRequest::get("https://app.example/").with_cookie_partition(partition);
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("internal-human-tab-42"));
}

#[test]
fn copy_cookie_and_clear_partition_and_default_delegation() {
    let jar = CookieJar::new();
    let human = CookiePartitionKey::new("sess:tab-1");
    let agent = CookiePartitionKey::new("agent-oauth-tab-1");

    // Legacy default partition delegation.
    jar.store_from_response("https://legacy.example/", &["legacy=1; Secure; Path=/"]);
    assert_eq!(
        jar.cookie_header_for_request("https://legacy.example/", HttpMethod::Get, false)
            .as_deref(),
        Some("legacy=1")
    );
    assert_eq!(jar.partition_len(DEFAULT_COOKIE_PARTITION_ID), 1);

    // Store two human cookies and copy only one to agent.
    jar.store_from_response_in_partition(
        "https://app.example/",
        &[
            "shared_hint=ok; Secure; Path=/",
            "private_sess=stay_private; Secure; HttpOnly; Path=/",
        ],
        &human,
    );
    let copied = jar.copy_cookie_between_partitions(
        "sess:tab-1",
        "agent-oauth-tab-1",
        "app.example",
        "shared_hint",
    );
    assert_eq!(copied, 1);

    let agent_hdr =
        jar.cookie_header_for_partition("https://app.example/", HttpMethod::Get, false, &agent);
    assert_eq!(agent_hdr.as_deref(), Some("shared_hint=ok"));

    // Clear human partition leaves agent and default untouched.
    assert_eq!(jar.clear_partition("sess:tab-1"), 2);
    assert_eq!(jar.partition_len("sess:tab-1"), 0);
    assert_eq!(jar.partition_len("agent-oauth-tab-1"), 1);
    assert_eq!(jar.partition_len(DEFAULT_COOKIE_PARTITION_ID), 1);
}

#[test]
fn live_http_fetcher_isolates_partitions_and_computes_cross_site_from_top_level_site() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    type ObservedCookies = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let observed_cookies: ObservedCookies = Arc::new(Mutex::new(Vec::new()));
    let observed_clone = Arc::clone(&observed_cookies);

    let server = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_text.lines().next().unwrap_or("");
            let path = first_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("/")
                .to_owned();
            let cookie_hdr = req_text.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("cookie")
                    .then(|| v.trim().to_owned())
            });
            observed_clone
                .lock()
                .expect("lock observed")
                .push((path.clone(), cookie_hdr));

            let response = if path == "/login" {
                "HTTP/1.1 200 OK\r\nSet-Cookie: sid=tab1_val; Path=/; SameSite=Strict\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            } else {
                "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let jar = Arc::new(CookieJar::new());
    let fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(EngineNavigationPolicy {
            block_private_networks: false,
            ..EngineNavigationPolicy::default()
        })
        .with_cookie_jar(Arc::clone(&jar));

    let base = format!("http://127.0.0.1:{}", addr.port());
    let part1 = CookiePartitionKey::new("tab-1");
    let part2 = CookiePartitionKey::new("tab-2");

    // 1. Tab 1 logs in and receives SameSite=Strict cookie.
    fetcher
        .fetch(&HttpRequest::get(format!("{base}/login")).with_cookie_partition(part1.clone()))
        .expect("tab1 login");

    // 2. Tab 1 same-site request sends the cookie.
    fetcher
        .fetch(&HttpRequest::get(format!("{base}/same")).with_cookie_partition(part1.clone()))
        .expect("tab1 same-site");

    // 3. Tab 2 request does NOT receive Tab 1's cookie.
    fetcher
        .fetch(&HttpRequest::get(format!("{base}/other-tab")).with_cookie_partition(part2))
        .expect("tab2 request");

    // 4. Tab 1 cross-site request (different top_level_site) withholds SameSite=Strict cookie.
    fetcher
        .fetch(
            &HttpRequest::get(format!("{base}/cross-site"))
                .with_cookie_partition(part1)
                .with_top_level_site("https://unrelated.example"),
        )
        .expect("tab1 cross-site");

    server.join().expect("server thread");

    let recorded = observed_cookies.lock().expect("lock recorded");
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0], ("/login".to_owned(), None));
    assert_eq!(
        recorded[1],
        ("/same".to_owned(), Some("sid=tab1_val".to_owned()))
    );
    assert_eq!(recorded[2], ("/other-tab".to_owned(), None));
    assert_eq!(recorded[3], ("/cross-site".to_owned(), None));
}
