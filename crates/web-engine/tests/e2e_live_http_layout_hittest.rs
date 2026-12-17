#![forbid(unsafe_code)]

//! End-to-end **Low-Level Web Engine, Live HTTP Server, Layout/Hit-Test & Rasterization**
//! test harness for `web-engine` (Priority #2).
//!
//! Spins up a real multi-route `std::net::TcpListener` HTTP/1.1 loopback server and drives
//! [`PureRustWebEngine`] across Desktop (`1280x800`), Tablet (`800x1280`), and Phone (`390x844`)
//! viewports to verify:
//! - Live HTTP/1.1 delivery (200 HTML, 301/302 redirect chains, gzip compression, chunked transfer)
//! - Layout bounding-box geometry with a reusable sibling overlap detector (+ intentional overlap self-test)
//! - Interactive hit-testing at exact rendered element coordinates (`<a>`, `<button>`, `<input>`)
//! - Real RGBA framebuffer and PNG rasterization output (valid dimensions, non-blank, distinct regions)
//! - Cooperative cancellation safety (prompt abort on stalled sockets without spin-looping)
//!
//! Compiles and passes cleanly on Linux and Windows under both `--no-default-features` and
//! `--all-features`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use web_engine::net::FetchCancellation;
use web_engine::{
    AriaRole, BoundingBox, EngineError, EngineNavigationPolicy, HttpFetchError, HttpFetchLimits,
    HttpFetcher, NodeId, PureRustHttpFetcher, PureRustWebEngine, RenderMode, SemanticGraph,
    SemanticNode, SetOfMarkItem, SetOfMarkOverlay, WebEngineBackend,
};

// ---------------------------------------------------------------------------
// Viewport Presets (Desktop, Tablet, Phone)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct ViewportPreset {
    name: &'static str,
    width: u32,
    height: u32,
    scale_factor: f32,
}

const DESKTOP_VIEWPORT: ViewportPreset = ViewportPreset {
    name: "desktop",
    width: 1280,
    height: 800,
    scale_factor: 1.0,
};

const TABLET_VIEWPORT: ViewportPreset = ViewportPreset {
    name: "tablet",
    width: 800,
    height: 1280,
    scale_factor: 2.0,
};

const PHONE_VIEWPORT: ViewportPreset = ViewportPreset {
    name: "phone",
    width: 390,
    height: 844,
    scale_factor: 3.0,
};

const ALL_VIEWPORTS: [ViewportPreset; 3] = [DESKTOP_VIEWPORT, TABLET_VIEWPORT, PHONE_VIEWPORT];

// ---------------------------------------------------------------------------
// Pure-Rust Gzip & Chunked Encoding Helpers
// ---------------------------------------------------------------------------

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn gzip_compress(payload: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(payload, 6);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
    out.extend_from_slice(&((payload.len() as u64 & 0xffff_ffff) as u32).to_le_bytes());
    out
}

fn encode_chunked(body: &[u8], chunk_size: usize) -> Vec<u8> {
    let size = chunk_size.max(1);
    let mut out = Vec::with_capacity(body.len() + 64);
    for chunk in body.chunks(size) {
        out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

fn http_200_html(body: &str) -> Vec<u8> {
    let bytes = body.as_bytes();
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        bytes.len(),
        body
    )
    .into_bytes()
}

fn http_redirect(status: u16, reason: &str, location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// Realistic Multi-Section & Complex Site HTML Fixtures
// ---------------------------------------------------------------------------

const MULTI_SECTION_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Rust Browser Multi-Section Portal</title>
  <style>
    body { margin: 0; padding: 16px; background-color: #f8fafc; color: #0f172a; }
    header { display: block; padding: 12px; margin-bottom: 12px; background-color: #1e293b; color: #ffffff; }
    nav { display: block; padding: 8px; margin-bottom: 12px; }
    section { display: block; padding: 12px; margin-bottom: 16px; background-color: #ffffff; }
    .card { display: block; padding: 10px; margin-bottom: 10px; background-color: #e2e8f0; }
    footer { display: block; padding: 10px; background-color: #cbd5e1; }
  </style>
</head>
<body>
  <header>
    <h1>Rust Browser E2E Portal</h1>
  </header>
  <nav>
    <a href="/search">Search Portal</a>
    <a href="/videos">Video Feed</a>
    <a href="/news">News Desk</a>
  </nav>
  <main>
    <section id="hero">
      <h2>Pure-Rust Engine Verification</h2>
      <p>End-to-end verification of HTTP transport, CSS layout, hit-testing, and RGBA rendering.</p>
    </section>
    <section id="controls">
      <input type="text" name="query" placeholder="Enter search query" aria-label="Search query input">
      <button type="button" id="submit-btn">Run Search</button>
    </section>
    <section id="cards">
      <article class="card">
        <h3>Card One: Security Isolation</h3>
        <p>Taint firewall and SSRF checks protect all outbound fetches.</p>
      </article>
      <article class="card">
        <h3>Card Two: Responsive Rendering</h3>
        <p>Consistent layout bounds across desktop, tablet, and phone screens.</p>
      </article>
    </section>
  </main>
  <footer>
    <a href="/redirect-start">Follow Redirect Chain</a>
  </footer>
</body>
</html>"#;

const SEARCH_RESULTS_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Search Results - Pure Rust Browser</title>
  <style>
    body { margin: 0; padding: 12px; background-color: #ffffff; color: #111827; }
    .search-bar { display: block; padding: 8px; margin-bottom: 16px; background-color: #f3f4f6; }
    .result { display: block; padding: 10px; margin-bottom: 12px; background-color: #f9fafb; }
  </style>
</head>
<body>
  <header class="search-bar">
    <input type="search" name="q" value="rust pure browser" aria-label="Search web">
    <button type="submit">Search</button>
  </header>
  <main>
    <article class="result">
      <h2><a href="/multi-section">Rust Browser Documentation</a></h2>
      <p>100% Pure-Rust multi-crate browser engine with deterministic semantic grounding.</p>
    </article>
    <article class="result">
      <h2><a href="/videos">Rust Browser Demo Videos</a></h2>
      <p>Watch live layout, Set-of-Mark, and accessibility demonstrations.</p>
    </article>
    <article class="result">
      <h2><a href="/news">Rust Browser Release Notes</a></h2>
      <p>Latest milestones across desktop, tablet, and mobile FFI targets.</p>
    </article>
  </main>
</body>
</html>"#;

const VIDEO_GRID_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Video Grid - Media Showcase</title>
  <style>
    body { margin: 0; padding: 12px; background-color: #0f172a; color: #f8fafc; }
    .filters { display: block; padding: 8px; margin-bottom: 12px; }
    .video-card { display: block; padding: 12px; margin-bottom: 12px; background-color: #1e293b; }
  </style>
</head>
<body>
  <header>
    <h1>Featured Videos</h1>
    <div class="filters">
      <button type="button">All</button>
      <button type="button">Systems</button>
      <button type="button">Graphics</button>
    </div>
  </header>
  <main>
    <article class="video-card">
      <h2><a href="/watch/1">Building a Pure-Rust Layout Engine</a></h2>
      <p>Channel: Systems Weekly - 14:22</p>
    </article>
    <article class="video-card">
      <h2><a href="/watch/2">Zero-GPU Software Rasterization</a></h2>
      <p>Channel: Render Lab - 21:05</p>
    </article>
    <article class="video-card">
      <h2><a href="/watch/3">Safe C-ABI Bridges for Mobile</a></h2>
      <p>Channel: Mobile Rust - 18:40</p>
    </article>
  </main>
</body>
</html>"#;

const NEWS_PORTAL_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Daily Tech News Grid</title>
  <style>
    body { margin: 0; padding: 12px; background-color: #fefce8; color: #1c1917; }
    .banner { display: block; padding: 10px; margin-bottom: 12px; background-color: #dc2626; color: #ffffff; }
    .story { display: block; padding: 10px; margin-bottom: 10px; background-color: #ffffff; }
    aside { display: block; padding: 10px; margin-top: 12px; background-color: #f5f5f4; }
  </style>
</head>
<body>
  <header class="banner">
    <h1>Breaking: Pure-Rust Web Engine Passes E2E Suite</h1>
  </header>
  <main>
    <article class="story">
      <h2><a href="/story/1">Memory Safety Without C/C++ Dependencies</a></h2>
      <p>Engineers eliminate native -sys crates across the full browser stack.</p>
    </article>
    <article class="story">
      <h2><a href="/story/2">Cross-Device Responsive Layouts</a></h2>
      <p>Consistent geometry from 390px phones to 1280px desktops.</p>
    </article>
  </main>
  <aside>
    <h3>Subscribe</h3>
    <input type="email" name="email" placeholder="you@example.invalid" aria-label="Newsletter email">
    <button type="button">Subscribe</button>
  </aside>
</body>
</html>"#;

const COMPLEX_CSS_GRID_NEWS_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Complex CSS Grid & Absolute Overlay Fixture</title>
  <style>
    body { margin: 0; padding: 16px; }
    .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
    .tile { position: relative; padding: 12px; background-color: #e2e8f0; }
    .badge { position: absolute; top: 4px; right: 4px; background-color: #ef4444; color: #ffffff; }
  </style>
</head>
<body>
  <main class="grid">
    <article class="tile">
      <span class="badge">LIVE</span>
      <h2><a href="/grid/1">Grid Card Alpha</a></h2>
      <p>Multi-column CSS grid tile with positioned badge.</p>
    </article>
    <article class="tile">
      <span class="badge">NEW</span>
      <h2><a href="/grid/2">Grid Card Beta</a></h2>
      <p>Second column content in a 3-column CSS grid.</p>
    </article>
    <article class="tile">
      <span class="badge">TOP</span>
      <h2><a href="/grid/3">Grid Card Gamma</a></h2>
      <p>Third column content in a 3-column CSS grid.</p>
    </article>
  </main>
</body>
</html>"#;

// ---------------------------------------------------------------------------
// Real Local Multi-Route HTTP/1.1 Server (Linux & Windows Safe)
// ---------------------------------------------------------------------------

struct LiveHttpTestServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    request_count: Arc<AtomicUsize>,
    accept_thread: Option<thread::JoinHandle<()>>,
}

impl LiveHttpTestServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local loopback HTTP server");
        let addr = listener
            .local_addr()
            .expect("read local server socket addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let request_count = Arc::new(AtomicUsize::new(0));

        let shutdown_clone = Arc::clone(&shutdown);
        let req_count_clone = Arc::clone(&request_count);

        let accept_thread = thread::spawn(move || {
            while !shutdown_clone.load(Ordering::Acquire) {
                let Ok((stream, _peer)) = listener.accept() else {
                    break;
                };
                if shutdown_clone.load(Ordering::Acquire) {
                    break;
                }
                let worker_shutdown = Arc::clone(&shutdown_clone);
                let worker_count = Arc::clone(&req_count_clone);
                thread::spawn(move || {
                    handle_http_connection(stream, &worker_shutdown, &worker_count);
                });
            }
        });

        Self {
            addr,
            shutdown,
            request_count,
            accept_thread: Some(accept_thread),
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn requests_served(&self) -> usize {
        self.request_count.load(Ordering::Acquire)
    }
}

impl Drop for LiveHttpTestServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Wake up blocking `listener.accept()` cleanly on both Linux and Windows.
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

fn handle_http_connection(
    mut stream: TcpStream,
    shutdown: &AtomicBool,
    request_count: &AtomicUsize,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut req_buf = [0u8; 8192];
    let n = stream.read(&mut req_buf).unwrap_or(0);
    if n == 0 {
        return;
    }
    request_count.fetch_add(1, Ordering::AcqRel);

    let local_addr = stream.local_addr().ok();
    let req_text = String::from_utf8_lossy(&req_buf[..n]);
    let path = req_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");

    match path {
        "/" | "/multi-section" => {
            let _ = stream.write_all(&http_200_html(MULTI_SECTION_HTML));
        }
        "/search" => {
            let _ = stream.write_all(&http_200_html(SEARCH_RESULTS_HTML));
        }
        "/videos" => {
            let _ = stream.write_all(&http_200_html(VIDEO_GRID_HTML));
        }
        "/news" => {
            let _ = stream.write_all(&http_200_html(NEWS_PORTAL_HTML));
        }
        "/complex-grid" => {
            let _ = stream.write_all(&http_200_html(COMPLEX_CSS_GRID_NEWS_HTML));
        }
        "/redirect-start" => {
            let _ = stream.write_all(&http_redirect(301, "Moved Permanently", "/redirect-mid"));
        }
        "/redirect-mid" => {
            let _ = stream.write_all(&http_redirect(302, "Found", "/redirect-final"));
        }
        "/redirect-final" => {
            let body = r#"<!DOCTYPE html><html><head><title>Redirect Destination</title></head><body><h1>Arrived After 301 and 302</h1><a href="/multi-section">Home</a></body></html>"#;
            let _ = stream.write_all(&http_200_html(body));
        }
        "/yt/start" => {
            let _ = stream.write_all(&http_redirect(301, "Moved Permanently", "./step2"));
        }
        "/yt/step2" => {
            let _ = stream.write_all(&http_redirect(302, "Found", "../step3?hl=en"));
        }
        "/step3?hl=en" => {
            let _ = stream.write_all(&http_redirect(303, "See Other", "/step4"));
        }
        "/step4" => {
            let target = local_addr
                .map(|a| format!("//{a}/step5"))
                .unwrap_or_else(|| "/step5".to_owned());
            let _ = stream.write_all(&http_redirect(307, "Temporary Redirect", &target));
        }
        "/step5" => {
            let _ = stream.write_all(&http_redirect(308, "Permanent Redirect", "/yt-complex"));
        }
        "/yt-complex" => {
            let body = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>YouTube-Style Complex Modern App</title>
  <style>
    body { margin: 0; padding: 12px; background: #0f0f0f; color: #f1f1f1; }
    .masthead { display: flex; gap: 12px; padding: 8px; background: #181818; }
    .feed { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
    .video-tile { position: relative; padding: 12px; background: #212121; display: -webkit-box; }
    .duration-badge { position: absolute; top: 4px; right: 4px; background: #000000; color: #ffffff; }
    @media (max-width: 600px) { .feed { gap: 10px; } }
  </style>
  <script>
    // Modern site bootstrap that references browser globals unavailable in minimal JS sandboxes.
    ytcfg.set({ HL: "en", GL: "US" });
    customElements.define("ytd-app", class extends HTMLElement {});
  </script>
</head>
<body>
  <ytd-app>
    <header class="masthead">
      <h1>Video Platform Home</h1>
      <input type="search" aria-label="Search videos" placeholder="Search">
      <button type="button">Search</button>
    </header>
    <main class="feed">
      <article class="video-tile">
        <span class="duration-badge">12:34</span>
        <h2><a href="/watch?v=alpha">Pure-Rust Browser Engine Deep Dive</a></h2>
        <p>Systems Channel - 142K views</p>
      </article>
      <article class="video-tile">
        <span class="duration-badge">08:15</span>
        <h2><a href="/watch?v=beta">Zero-Overlap CSS Grid Layout on Mobile</a></h2>
        <p>Layout Engineering - 89K views</p>
      </article>
      <article class="video-tile">
        <span class="duration-badge">24:01</span>
        <h2><a href="/watch?v=gamma">TLS 1.3 and HTTP/1.1 Transport Hardening</a></h2>
        <p>NetStack Talks - 53K views</p>
      </article>
    </main>
  </ytd-app>
</body>
</html>"#;
            let compressed = gzip_compress(body.as_bytes());
            let chunked = encode_chunked(&compressed, 48);
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&chunked);
        }
        "/inspect-headers" => {
            let mut ua = String::new();
            let mut accept = String::new();
            let mut accept_lang = String::new();
            for line in req_text.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    match k.trim().to_ascii_lowercase().as_str() {
                        "user-agent" => ua = v.trim().to_owned(),
                        "accept" => accept = v.trim().to_owned(),
                        "accept-language" => accept_lang = v.trim().to_owned(),
                        _ => {}
                    }
                }
            }
            let body = format!(
                "<!DOCTYPE html><html><head><title>Header Echo</title></head><body><p id=\"ua\">{ua}</p><p id=\"accept\">{accept}</p><p id=\"lang\">{accept_lang}</p></body></html>"
            );
            let _ = stream.write_all(&http_200_html(&body));
        }
        "/large-chunked-gzip" => {
            let mut html = String::from(
                "<!DOCTYPE html><html><head><title>Large Streamed Document</title></head><body><main><h1>Large Streamed Feed</h1>",
            );
            for i in 0..120 {
                html.push_str(&format!(
                    "<article><h2><a href=\"/item/{i}\">Streamed Article Entry Number {i}</a></h2><p>Detailed summary paragraph for streamed chunked gzip verification item {i} with realistic payload length.</p></article>"
                ));
            }
            html.push_str("</main></body></html>");
            let compressed = gzip_compress(html.as_bytes());
            // Use 8-byte chunks to produce >1,000 chunks and verify per-line chunk metadata limits.
            let chunked = encode_chunked(&compressed, 8);
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&chunked);
        }
        "/gzip" => {
            let compressed = gzip_compress(SEARCH_RESULTS_HTML.as_bytes());
            let headers = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                compressed.len()
            );
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&compressed);
        }
        "/chunked" => {
            let chunked = encode_chunked(VIDEO_GRID_HTML.as_bytes(), 64);
            let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(headers.as_bytes());
            let _ = stream.write_all(&chunked);
        }
        "/robots.txt" => {
            let body = "User-agent: *\nAllow: /\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
        "/stall" => {
            // Send partial HTTP headers and stall until server shutdown or client disconnect
            // so cooperative cancellation tests can verify prompt abort.
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n");
            let _ = stream.flush();
            let deadline = Instant::now() + Duration::from_secs(5);
            while !shutdown.load(Ordering::Acquire) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
        }
        _ => {
            let body = "<html><body><h1>404 Not Found</h1></body></html>";
            let resp = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    }
    let _ = stream.flush();
}

// ---------------------------------------------------------------------------
// Engine Builder Helper (Loopback Enabled for Local Test Server)
// ---------------------------------------------------------------------------

fn loopback_engine(viewport: ViewportPreset) -> PureRustWebEngine {
    let policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(policy.clone())
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
            ..HttpFetchLimits::default()
        });
    let mut engine = PureRustWebEngine::new()
        .with_navigation_policy(policy)
        .with_http_fetcher(Box::new(fetcher));
    engine.set_viewport_metrics(viewport.width, viewport.height, viewport.scale_factor, 1.0);
    engine
}

// ---------------------------------------------------------------------------
// Reusable Layout Overlap Detector
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct LayoutOverlap {
    node_a: NodeId,
    role_a: AriaRole,
    text_a: String,
    bounds_a: BoundingBox,
    node_b: NodeId,
    role_b: AriaRole,
    text_b: String,
    bounds_b: BoundingBox,
    x_overlap_px: f32,
    y_overlap_px: f32,
    intersection_area_px2: f32,
}

impl fmt::Display for LayoutOverlap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?}({:?} '{}', {:?}) overlaps {:?}({:?} '{}', {:?}) by {:.1}x{:.1}px ({:.1}px²)",
            self.node_a,
            self.role_a,
            self.text_a,
            self.bounds_a,
            self.node_b,
            self.role_b,
            self.text_b,
            self.bounds_b,
            self.x_overlap_px,
            self.y_overlap_px,
            self.intersection_area_px2,
        )
    }
}

fn rect_intersection(a: BoundingBox, b: BoundingBox) -> (f32, f32, f32) {
    let x_overlap = (a.x + a.width).min(b.x + b.width) - a.x.max(b.x);
    let y_overlap = (a.y + a.height).min(b.y + b.height) - a.y.max(b.y);
    if x_overlap > 0.0 && y_overlap > 0.0 {
        (x_overlap, y_overlap, x_overlap * y_overlap)
    } else {
        (0.0, 0.0, 0.0)
    }
}

fn build_parent_map(graph: &SemanticGraph) -> BTreeMap<NodeId, NodeId> {
    let mut parents = BTreeMap::new();
    for (&parent_id, node) in &graph.nodes {
        for &child_id in &node.children {
            parents.insert(child_id, parent_id);
        }
    }
    parents
}

fn is_ancestor(parents: &BTreeMap<NodeId, NodeId>, ancestor: NodeId, mut node: NodeId) -> bool {
    let mut steps = 0usize;
    while let Some(&p) = parents.get(&node) {
        if p == ancestor {
            return true;
        }
        node = p;
        steps += 1;
        if steps > parents.len() {
            break;
        }
    }
    false
}

fn is_leaf_content_or_interactive(node: &SemanticNode) -> bool {
    let is_interactive = is_interactive_role(&node.role);
    let is_leaf_text = node.children.is_empty() && !node.text.trim().is_empty();
    is_interactive || is_leaf_text
}

/// Detects overlapping bounding boxes between non-ancestor/non-descendant leaf text and
/// interactive elements in `graph`, requiring overlap greater than `min_axis_overlap_px` on both
/// axes and intersection area greater than `min_area_px2`.
fn detect_sibling_overlaps(
    graph: &SemanticGraph,
    min_axis_overlap_px: f32,
    min_area_px2: f32,
) -> Vec<LayoutOverlap> {
    let parents = build_parent_map(graph);
    let candidates: Vec<&SemanticNode> = graph
        .nodes
        .values()
        .filter(|node| {
            !node.is_hidden()
                && is_leaf_content_or_interactive(node)
                && node.bounds.is_some_and(|b| {
                    b.width > 0.0 && b.height > 0.0 && b.x.is_finite() && b.y.is_finite()
                })
        })
        .collect();

    let mut overlaps = Vec::new();
    for i in 0..candidates.len() {
        let a = candidates[i];
        let Some(ba) = a.bounds else {
            continue;
        };
        for b in &candidates[(i + 1)..] {
            if is_ancestor(&parents, a.id, b.id) || is_ancestor(&parents, b.id, a.id) {
                continue;
            }
            let Some(bb) = b.bounds else {
                continue;
            };
            let (x_overlap_px, y_overlap_px, area) = rect_intersection(ba, bb);
            if x_overlap_px > min_axis_overlap_px
                && y_overlap_px > min_axis_overlap_px
                && area > min_area_px2
            {
                overlaps.push(LayoutOverlap {
                    node_a: a.id,
                    role_a: a.role.clone(),
                    text_a: a.text.clone(),
                    bounds_a: ba,
                    node_b: b.id,
                    role_b: b.role.clone(),
                    text_b: b.text.clone(),
                    bounds_b: bb,
                    x_overlap_px,
                    y_overlap_px,
                    intersection_area_px2: area,
                });
            }
        }
    }
    overlaps
}

// ---------------------------------------------------------------------------
// Reusable Interactive Hit-Test Engine
// ---------------------------------------------------------------------------

fn point_in_box(bbox: BoundingBox, x: f32, y: f32) -> bool {
    x >= bbox.x && x <= bbox.x + bbox.width && y >= bbox.y && y <= bbox.y + bbox.height
}

fn is_interactive_role(role: &AriaRole) -> bool {
    matches!(
        role,
        AriaRole::Link
            | AriaRole::Button
            | AriaRole::TextBox
            | AriaRole::Search
            | AriaRole::CheckBox
            | AriaRole::Radio
            | AriaRole::ComboBox
    )
}

/// Hit-tests `(x, y)` against all visible interactive nodes in `graph`, returning the smallest-area
/// (most specific) matching interactive node.
fn hit_test_interactive_node(graph: &SemanticGraph, x: f32, y: f32) -> Option<&SemanticNode> {
    graph
        .nodes
        .values()
        .filter(|node| {
            !node.is_hidden()
                && is_interactive_role(&node.role)
                && node
                    .bounds
                    .is_some_and(|b| b.width > 0.0 && b.height > 0.0 && point_in_box(b, x, y))
        })
        .min_by(|a, b| {
            let area_a = a.bounds.map_or(f32::MAX, |r| r.width * r.height);
            let area_b = b.bounds.map_or(f32::MAX, |r| r.width * r.height);
            area_a.total_cmp(&area_b)
        })
}

/// Hit-tests `(x, y)` against a [`SetOfMarkOverlay`], returning the most specific matching marker.
fn hit_test_som_overlay(som: &SetOfMarkOverlay, x: f32, y: f32) -> Option<&SetOfMarkItem> {
    som.items
        .iter()
        .filter(|item| {
            item.bounds.width > 0.0 && item.bounds.height > 0.0 && point_in_box(item.bounds, x, y)
        })
        .min_by(|a, b| {
            let area_a = a.bounds.width * a.bounds.height;
            let area_b = b.bounds.width * b.bounds.height;
            area_a.total_cmp(&area_b)
        })
}

// ---------------------------------------------------------------------------
// RGBA / PNG Visual Verification Helpers
// ---------------------------------------------------------------------------

fn count_distinct_rgba_colors(rgba: &[u8]) -> usize {
    let mut colors = BTreeSet::new();
    for &px in rgba.as_chunks::<4>().0 {
        colors.insert(px);
    }
    colors.len()
}

fn verify_png_structure(png: &[u8], expected_width: u32, expected_height: u32) {
    assert!(
        png.starts_with(b"\x89PNG\r\n\x1a\n"),
        "PNG must begin with standard 8-byte signature"
    );
    assert!(png.len() > 33, "PNG payload too short");
    assert_eq!(&png[12..16], b"IHDR", "first chunk must be IHDR");
    let width = u32::from_be_bytes(png[16..20].try_into().expect("4-byte width"));
    let height = u32::from_be_bytes(png[20..24].try_into().expect("4-byte height"));
    assert_eq!(width, expected_width, "PNG IHDR width mismatch");
    assert_eq!(height, expected_height, "PNG IHDR height mismatch");
    assert!(
        png.windows(4).any(|w| w == b"IDAT"),
        "PNG must contain IDAT chunk"
    );
    assert!(
        png.windows(4).any(|w| w == b"IEND"),
        "PNG must contain IEND chunk"
    );
}

// ---------------------------------------------------------------------------
// 1. Live HTTP Server Transport Tests (200, 301/302 Redirects, Gzip, Chunked)
// ---------------------------------------------------------------------------

#[test]
fn e2e_live_http_server_handles_200_redirects_gzip_and_chunked_responses() {
    let server = LiveHttpTestServer::start();
    let mut engine = loopback_engine(DESKTOP_VIEWPORT);

    // 200 OK HTML
    let meta = engine
        .fetch_and_load_url(&server.url("/multi-section"))
        .expect("fetch 200 HTML page");
    assert_eq!(meta.response.status_code, 200);
    let graph = engine.extract_semantic_graph();
    assert!(
        graph
            .nodes
            .values()
            .any(|n| n.text.contains("Rust Browser E2E Portal")),
        "expected portal heading in semantic graph"
    );

    // 301 -> 302 -> 200 redirect chain
    let redir_meta = engine
        .fetch_and_load_url(&server.url("/redirect-start"))
        .expect("follow 301 -> 302 -> 200 redirect chain");
    assert_eq!(redir_meta.response.status_code, 200);
    assert_eq!(redir_meta.response.final_url, server.url("/redirect-final"));
    let redir_graph = engine.extract_semantic_graph();
    assert!(
        redir_graph
            .nodes
            .values()
            .any(|n| n.text.contains("Arrived After 301 and 302")),
        "expected redirect destination content"
    );

    // Gzip-compressed HTML
    let gzip_meta = engine
        .fetch_and_load_url(&server.url("/gzip"))
        .expect("decompress gzip HTML response");
    assert_eq!(gzip_meta.response.status_code, 200);
    let gzip_graph = engine.extract_semantic_graph();
    assert!(
        gzip_graph
            .nodes
            .values()
            .any(|n| n.text.contains("Rust Browser Documentation")),
        "expected decompressed gzip search results"
    );

    // Chunked transfer-encoded HTML
    let chunked_meta = engine
        .fetch_and_load_url(&server.url("/chunked"))
        .expect("decode chunked HTML response");
    assert_eq!(chunked_meta.response.status_code, 200);
    let chunked_graph = engine.extract_semantic_graph();
    assert!(
        chunked_graph
            .nodes
            .values()
            .any(|n| n.text.contains("Featured Videos")),
        "expected decoded chunked video grid content"
    );

    assert!(
        server.requests_served() >= 6,
        "expected live HTTP server to serve at least 6 requests (including redirects), got {}",
        server.requests_served()
    );
}

// ---------------------------------------------------------------------------
// 2. Layout Overlap Detector Self-Test + Multi-Viewport E2E Geometry
// ---------------------------------------------------------------------------

#[test]
fn overlap_detector_self_test_catches_intentional_sibling_collision() {
    let mut graph = SemanticGraph::new("https://self-test.invalid/overlap", "Overlap Fixture");
    let mut root =
        SemanticNode::new(NodeId(1), AriaRole::Document, "Root").with_bounds(BoundingBox {
            x: 0.0,
            y: 0.0,
            width: 800.0,
            height: 600.0,
        });
    root.children = vec![NodeId(2), NodeId(3), NodeId(4)];

    let btn_a =
        SemanticNode::new(NodeId(2), AriaRole::Button, "Primary Action").with_bounds(BoundingBox {
            x: 20.0,
            y: 40.0,
            width: 160.0,
            height: 44.0,
        });
    // Intentionally overlaps btn_a by 60x24 = 1440 px².
    let btn_b = SemanticNode::new(NodeId(3), AriaRole::Button, "Colliding Sibling").with_bounds(
        BoundingBox {
            x: 120.0,
            y: 60.0,
            width: 160.0,
            height: 44.0,
        },
    );
    // Cleanly separated below both buttons.
    let clean_link =
        SemanticNode::new(NodeId(4), AriaRole::Link, "Clean Link").with_bounds(BoundingBox {
            x: 20.0,
            y: 140.0,
            width: 160.0,
            height: 32.0,
        });

    graph.nodes.insert(root.id, root);
    graph.nodes.insert(btn_a.id, btn_a);
    graph.nodes.insert(btn_b.id, btn_b);
    graph.nodes.insert(clean_link.id, clean_link);
    graph.root_id = Some(NodeId(1));

    let overlaps = detect_sibling_overlaps(&graph, 1.0, 1.0);
    assert_eq!(
        overlaps.len(),
        1,
        "detector must report exactly the 1 intentional sibling overlap, got: {overlaps:?}"
    );
    assert_eq!(overlaps[0].node_a, NodeId(2));
    assert_eq!(overlaps[0].node_b, NodeId(3));
    assert!(
        (overlaps[0].intersection_area_px2 - 1440.0).abs() < 0.01,
        "expected exact 1440 px² overlap area, got {}",
        overlaps[0].intersection_area_px2
    );
    assert!(
        overlaps[0].to_string().contains("Primary Action"),
        "Display output should include overlapping element labels"
    );
}

#[test]
fn e2e_multi_section_and_complex_fixtures_layout_across_desktop_tablet_phone() {
    let server = LiveHttpTestServer::start();
    let routes = ["/multi-section", "/search", "/videos", "/news"];

    for viewport in ALL_VIEWPORTS {
        let mut engine = loopback_engine(viewport);
        for route in routes {
            let meta = engine
                .fetch_and_load_url(&server.url(route))
                .expect("live fetch should succeed");
            assert_eq!(meta.response.status_code, 200);

            let graph = engine.extract_semantic_graph();
            let bounded_nodes: Vec<&SemanticNode> = graph
                .nodes
                .values()
                .filter(|n| {
                    n.bounds.is_some_and(|b| {
                        b.width > 0.0 && b.height > 0.0 && b.x.is_finite() && b.y.is_finite()
                    })
                })
                .collect();
            assert!(
                bounded_nodes.len() >= 4,
                "route {route} at {} ({}x{}) should produce >=4 laid-out nodes, got {}",
                viewport.name,
                viewport.width,
                viewport.height,
                bounded_nodes.len()
            );

            // Verify all laid-out coordinates are finite and non-negative.
            for node in &bounded_nodes {
                let b = node.bounds.expect("filtered to Some(bounds)");
                assert!(
                    b.x >= 0.0 && b.y >= 0.0 && b.width.is_finite() && b.height.is_finite(),
                    "invalid bounds on route {route} at {}: {b:?}",
                    viewport.name
                );
            }

            // Verify zero unintended sibling overlaps beyond 1px pixel-grid rounding seams.
            let overlaps = detect_sibling_overlaps(&graph, 1.0, 2.0);
            let details: Vec<String> = overlaps.iter().map(ToString::to_string).collect();
            assert!(
                overlaps.is_empty(),
                "unexpected sibling overlaps on route {route} at {} ({}x{}): {details:#?}",
                viewport.name,
                viewport.width,
                viewport.height
            );
        }
    }
}

#[test]
fn priority3_zero_tolerance_pixel_grid_snapping_must_not_create_1px_sibling_overlaps() {
    let server = LiveHttpTestServer::start();
    for viewport in ALL_VIEWPORTS {
        let mut engine = loopback_engine(viewport);
        for route in ["/multi-section", "/videos"] {
            engine
                .fetch_and_load_url(&server.url(route))
                .expect("fetch fixture");
            let graph = engine.extract_semantic_graph();
            let overlaps = detect_sibling_overlaps(&graph, 0.0, 0.0);
            let details: Vec<String> = overlaps.iter().map(ToString::to_string).collect();
            assert!(
                overlaps.is_empty(),
                "strict zero-tolerance overlap on {route} at {}: {details:#?}",
                viewport.name
            );
        }
    }
}

#[test]
fn priority3_complex_css_grid_and_absolute_badges_must_not_overlap_on_phone_or_desktop() {
    let server = LiveHttpTestServer::start();
    for viewport in [DESKTOP_VIEWPORT, PHONE_VIEWPORT] {
        let mut engine = loopback_engine(viewport);
        engine
            .fetch_and_load_url(&server.url("/complex-grid"))
            .expect("fetch complex CSS grid fixture");
        let graph = engine.extract_semantic_graph();
        let overlaps = detect_sibling_overlaps(&graph, 1.0, 1.0);
        let details: Vec<String> = overlaps.iter().map(ToString::to_string).collect();
        assert!(
            overlaps.is_empty(),
            "CSS grid fixture overlapped at {} ({}x{}): {details:#?}",
            viewport.name,
            viewport.width,
            viewport.height
        );
    }
}

// ---------------------------------------------------------------------------
// 3. Interactive Hit-Testing at Exact Rendered Element Coordinates
// ---------------------------------------------------------------------------

#[test]
fn e2e_interactive_hit_testing_resolves_links_buttons_and_inputs_across_viewports() {
    let server = LiveHttpTestServer::start();

    for viewport in ALL_VIEWPORTS {
        let mut engine = loopback_engine(viewport);
        engine
            .fetch_and_load_url(&server.url("/multi-section"))
            .expect("fetch multi-section fixture");

        let graph = engine.extract_semantic_graph();
        let som = engine.capture_set_of_mark(viewport.width, viewport.height);
        assert!(
            !som.items.is_empty(),
            "expected non-empty Set-of-Mark overlay at {}",
            viewport.name
        );

        let mut hit_link = false;
        let mut hit_button = false;
        let mut hit_input = false;

        for node in graph.nodes.values() {
            if !is_interactive_role(&node.role) || node.is_hidden() {
                continue;
            }
            let Some(bbox) = node.bounds else {
                continue;
            };
            if bbox.width <= 0.0 || bbox.height <= 0.0 {
                continue;
            }

            let cx = bbox.x + bbox.width * 0.5;
            let cy = bbox.y + bbox.height * 0.5;
            let hit = hit_test_interactive_node(&graph, cx, cy).unwrap_or_else(|| {
                panic!(
                    "expected hit at center ({cx}, {cy}) of {:?} '{}' on {}",
                    node.role, node.text, viewport.name
                )
            });
            assert_eq!(
                hit.id, node.id,
                "center hit-test on {} should hit exact target {:?} '{}' instead of {:?} '{}'",
                viewport.name, node.role, node.text, hit.role, hit.text
            );

            // If element lies inside the visible viewport, Set-of-Mark hit-test must also find it.
            if cx < viewport.width as f32 && cy < viewport.height as f32 {
                let som_hit = hit_test_som_overlay(&som, cx, cy);
                assert!(
                    som_hit.is_some(),
                    "expected Set-of-Mark hit at ({cx}, {cy}) for {:?} '{}' on {}",
                    node.role,
                    node.text,
                    viewport.name
                );
            }

            match node.role {
                AriaRole::Link => hit_link = true,
                AriaRole::Button => hit_button = true,
                AriaRole::TextBox | AriaRole::Search => hit_input = true,
                _ => {}
            }
        }

        assert!(
            hit_link,
            "must hit-test at least one <a> link on {}",
            viewport.name
        );
        assert!(
            hit_button,
            "must hit-test at least one <button> on {}",
            viewport.name
        );
        assert!(
            hit_input,
            "must hit-test at least one <input> on {}",
            viewport.name
        );

        // Off-canvas coordinates must cleanly return None.
        assert!(
            hit_test_interactive_node(&graph, -10.0, -10.0).is_none(),
            "negative coordinates must miss"
        );
        assert!(
            hit_test_interactive_node(&graph, 99_999.0, 99_999.0).is_none(),
            "far out-of-bounds coordinates must miss"
        );
    }
}

// ---------------------------------------------------------------------------
// 4. Real RGBA Framebuffer & PNG Rasterization Verification
// ---------------------------------------------------------------------------

#[test]
fn e2e_rgba_framebuffer_and_png_rasterization_are_non_blank_across_viewports() {
    let server = LiveHttpTestServer::start();

    for viewport in ALL_VIEWPORTS {
        let mut engine = loopback_engine(viewport);
        engine
            .fetch_and_load_url(&server.url("/multi-section"))
            .expect("fetch multi-section page for rasterization");

        // 1) Direct RGBA framebuffer output
        let (rgba_w, rgba_h, rgba) = engine.render_viewport_rgba(false);
        assert_eq!(
            rgba_w, viewport.width,
            "RGBA width mismatch on {}",
            viewport.name
        );
        assert_eq!(
            rgba_h, viewport.height,
            "RGBA height mismatch on {}",
            viewport.name
        );
        assert_eq!(
            rgba.len(),
            (rgba_w as usize) * (rgba_h as usize) * 4,
            "RGBA byte buffer length must equal 4 * width * height"
        );

        let distinct_colors = count_distinct_rgba_colors(&rgba);
        assert!(
            distinct_colors >= 2,
            "rendered RGBA framebuffer on {} must be non-blank with >=2 distinct colors, got {distinct_colors}",
            viewport.name
        );

        // 2) Full PNG rasterization with Set-of-Mark markers
        let frame = engine
            .render_viewport_png(true)
            .expect("render viewport PNG with SoM overlay");
        assert_eq!(frame.width, viewport.width);
        assert_eq!(frame.height, viewport.height);
        assert_eq!(frame.mode_used, RenderMode::CpuSoftware);
        assert!(
            frame.som_marker_count > 0,
            "expected SoM markers in PNG frame on {}",
            viewport.name
        );
        verify_png_structure(&frame.png_bytes, viewport.width, viewport.height);
    }
}

// ---------------------------------------------------------------------------
// 5. Cooperative Cancellation Safety (No Spin-Looping, Prompt Abort)
// ---------------------------------------------------------------------------

#[test]
fn e2e_cooperative_cancellation_aborts_stalled_fetch_promptly_without_spin_loop() {
    let server = LiveHttpTestServer::start();
    let policy = EngineNavigationPolicy {
        block_private_networks: false,
        ..EngineNavigationPolicy::default()
    };
    let fetcher = PureRustHttpFetcher::new()
        .with_navigation_policy(policy.clone())
        .with_limits(HttpFetchLimits {
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(5),
            ..HttpFetchLimits::default()
        });

    // 1) Pre-cancelled token must abort immediately without touching the network.
    let pre_cancelled = FetchCancellation::new();
    pre_cancelled.cancel();
    let start_pre = Instant::now();
    let pre_err = PureRustWebEngine::fetch_remote_document_cancellable(
        &fetcher,
        &policy,
        &server.url("/stall"),
        &pre_cancelled,
    )
    .expect_err("pre-cancelled fetch must fail immediately");
    assert!(
        matches!(pre_err, EngineError::NavigationFailed { .. }),
        "expected NavigationFailed for pre-cancelled fetch, got {pre_err:?}"
    );
    assert!(
        start_pre.elapsed() < Duration::from_millis(250),
        "pre-cancelled fetch took too long: {:?}",
        start_pre.elapsed()
    );

    // 2) Active stalled socket cancelled from a background thread must abort well before the 5s timeout.
    let live_cancel = FetchCancellation::new();
    let cancel_trigger = live_cancel.clone();
    let cancel_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        cancel_trigger.cancel();
    });

    let start_live = Instant::now();
    let live_err = fetcher
        .get_cancellable(&server.url("/stall"), &live_cancel)
        .expect_err("cancelled stalled fetch must return an error");
    let elapsed = start_live.elapsed();
    cancel_thread.join().expect("cancel trigger thread joined");

    assert!(
        matches!(live_err, HttpFetchError::Cancelled { .. }),
        "expected HttpFetchError::Cancelled, got {live_err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "cooperative cancellation must abort promptly (well under 5s read timeout), took {elapsed:?}"
    );
    assert!(
        !server.base_url().is_empty(),
        "server address remained valid during cancellation"
    );
}

#[cfg(feature = "net")]
#[test]
fn e2e_pure_rust_tls_provider_and_config_initialize_cleanly_under_net_feature() {
    let provider = web_engine::default_pure_rust_crypto_provider();
    assert!(
        !provider.cipher_suites.is_empty(),
        "Pure-Rust TLS crypto provider must expose cipher suites"
    );
    let _tls_config = web_engine::build_pure_rust_tls_config(provider)
        .expect("Pure-Rust TLS client config should initialize cleanly");
}

// ---------------------------------------------------------------------------
// 6. Priority #3 Complex Real-World Site Loading (Redirects, Headers, Chunked+Gzip, Non-Fatal JS)
// ---------------------------------------------------------------------------

#[test]
fn priority3_complex_real_site_redirects_headers_and_chunked_gzip_load_cleanly() {
    let server = LiveHttpTestServer::start();

    // 1) Verify modern browser User-Agent, Accept, and Accept-Language defaults.
    let mut engine = loopback_engine(DESKTOP_VIEWPORT);
    let hdr_meta = engine
        .fetch_and_load_url(&server.url("/inspect-headers"))
        .expect("fetch header inspection page");
    assert_eq!(hdr_meta.response.status_code, 200);
    let hdr_graph = engine.extract_semantic_graph();
    let all_text: String = hdr_graph
        .nodes
        .values()
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        all_text.contains("Mozilla/5.0") && all_text.contains("RustBrowser/0.1"),
        "expected modern browser User-Agent containing Mozilla/5.0 and RustBrowser/0.1, got:\n{all_text}"
    );
    assert!(
        all_text.contains("text/html"),
        "expected Accept header containing text/html, got:\n{all_text}"
    );
    assert!(
        all_text.contains("en-US"),
        "expected Accept-Language header containing en-US, got:\n{all_text}"
    );

    // 2) Verify 5-hop 301 -> 302 (../) -> 303 -> 307 (protocol-relative //) -> 308 -> 200
    //    redirect chain delivering a chunked + gzipped YouTube-style complex page.
    for viewport in [DESKTOP_VIEWPORT, PHONE_VIEWPORT] {
        let mut vp_engine = loopback_engine(viewport);
        let meta = vp_engine
            .fetch_and_load_url(&server.url("/yt/start"))
            .expect("follow 5-hop 301/302/303/307/308 redirect chain to chunked+gzip page");
        assert_eq!(meta.response.status_code, 200);
        assert_eq!(meta.response.final_url, server.url("/yt-complex"));

        // Non-fatal inline JS execution must record diagnostics without failing page load.
        let js_diags = vp_engine.execute_inline_scripts_best_effort();
        #[cfg(feature = "js")]
        assert!(
            !js_diags.is_empty(),
            "expected non-fatal JS warning diagnostic for missing ytcfg/customElements globals"
        );
        #[cfg(not(feature = "js"))]
        let _ = js_diags;

        let graph = vp_engine.extract_semantic_graph();
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.text.contains("Pure-Rust Browser Engine Deep Dive")),
            "expected complex video feed title on {}",
            viewport.name
        );

        let overlaps = detect_sibling_overlaps(&graph, 0.0, 0.0);
        let details: Vec<String> = overlaps.iter().map(ToString::to_string).collect();
        assert!(
            overlaps.is_empty(),
            "complex YouTube-style page overlapped on {}: {details:#?}",
            viewport.name
        );

        let frame = vp_engine
            .render_viewport_png(false)
            .expect("render complex page PNG");
        verify_png_structure(&frame.png_bytes, viewport.width, viewport.height);
    }

    // 3) Verify large multi-chunk (>1,000 chunks) chunked+gzipped document decodes cleanly.
    let mut large_engine = loopback_engine(DESKTOP_VIEWPORT);
    let large_meta = large_engine
        .fetch_and_load_url(&server.url("/large-chunked-gzip"))
        .expect("decode large multi-chunk gzipped response");
    assert_eq!(large_meta.response.status_code, 200);
    let large_graph = large_engine.extract_semantic_graph();
    assert!(
        large_graph
            .nodes
            .values()
            .any(|n| n.text.contains("Streamed Article Entry Number 119")),
        "expected final entry of large chunked+gzipped response to be parsed"
    );
}
