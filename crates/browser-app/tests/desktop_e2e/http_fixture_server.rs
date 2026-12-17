//! Real local `std::net::TcpListener` HTTP/1.1 fixture server for desktop E2E tests.
//!
//! Serves realistic multi-element HTML/CSS documents (navigation bars, search forms,
//! clickable links/buttons, multi-column flex/grid cards, high-density text/badges,
//! tall scrollable pages, HTTP redirects, and synthetic overlap fixtures) over real
//! loopback TCP on `127.0.0.1:0` with zero mocks.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Live loopback HTTP/1.1 server bound to `127.0.0.1:0` that records every request path
/// and shuts down cleanly on [`Drop`].
pub struct LocalHttpFixtureServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    worker: Option<JoinHandle<()>>,
}

impl LocalHttpFixtureServer {
    /// Starts a live `TcpListener` HTTP/1.1 fixture server on an ephemeral loopback port.
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback E2E HTTP listener");
        let addr = listener
            .local_addr()
            .expect("resolve bound loopback HTTP address");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let stop_flag = Arc::clone(&stop);
        let req_log = Arc::clone(&requests);
        let worker = thread::Builder::new()
            .name("e2e-http-fixture-server".to_owned())
            .spawn(move || serve_loop(listener, addr, stop_flag, req_log))
            .expect("spawn E2E HTTP fixture server thread");

        Self {
            addr,
            stop,
            requests,
            worker: Some(worker),
        }
    }

    /// Returns the `http://127.0.0.1:<port>` base origin of this fixture server.
    #[allow(dead_code)]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Builds a full `http://127.0.0.1:<port><path>` URL for a fixture route.
    pub fn url(&self, path: &str) -> String {
        if path.starts_with('/') {
            format!("http://{}{}", self.addr, path)
        } else {
            format!("http://{}/{}", self.addr, path)
        }
    }

    /// Returns a snapshot of all HTTP request targets received by the live server.
    pub fn recorded_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }
}

impl Drop for LocalHttpFixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Unblock `listener.accept()` cleanly on both Linux and Windows.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

fn serve_loop(
    listener: TcpListener,
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
) {
    for stream in listener.incoming() {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        handle_connection(&mut stream, addr, &requests);
    }
}

fn handle_connection(stream: &mut TcpStream, addr: SocketAddr, requests: &Arc<Mutex<Vec<String>>>) {
    let mut buf = [0u8; 8192];
    let Ok(read_len) = stream.read(&mut buf) else {
        return;
    };
    if read_len == 0 {
        return;
    }
    let request_text = String::from_utf8_lossy(&buf[..read_len]);
    let first_line = request_text.lines().next().unwrap_or("");
    let target = first_line.split_whitespace().nth(1).unwrap_or("/");

    if let Ok(mut guard) = requests.lock() {
        guard.push(target.to_owned());
    }

    let base = format!("http://{addr}");
    let (status_line, extra_headers, body) = route_fixture(target, &base);
    let response = format!(
        "HTTP/1.1 {status_line}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         {extra_headers}\r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn escape_html_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars().take(128) {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn route_fixture(target: &str, base: &str) -> (&'static str, String, String) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/" => ("200 OK", String::new(), portal_home_html(base)),
        "/articles" => ("200 OK", String::new(), articles_high_density_html(base)),
        "/dashboard" => ("200 OK", String::new(), dashboard_complex_grid_html(base)),
        "/search" => ("200 OK", String::new(), search_results_html(base, query)),
        "/about" => ("200 OK", String::new(), clean_about_html(base)),
        "/synthetic-overlap" => ("200 OK", String::new(), synthetic_overlap_html()),
        "/redirect" => (
            "302 Found",
            format!("Location: {base}/articles\r\n"),
            "<html><body>Redirecting to articles...</body></html>".to_owned(),
        ),
        _ => (
            "404 Not Found",
            String::new(),
            format!(
                "<!doctype html><html><head><title>Not Found</title></head>\
                 <body><main><h1>404 Not Found</h1><a href=\"{base}/\">Return Home</a></main></body></html>"
            ),
        ),
    }
}

fn portal_home_html(base: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Rust Browser Desktop E2E Portal</title>
  <style>
    body {{ margin: 0; font-family: sans-serif; background: #f8fafc; color: #0f172a; }}
    header {{ display: flex; align-items: center; justify-content: space-between; padding: 14px 24px; background: #1e293b; color: #f8fafc; }}
    nav {{ display: flex; gap: 16px; }}
    nav a {{ color: #93c5fd; padding: 6px 10px; }}
    .hero {{ padding: 28px 24px; background: #e2e8f0; }}
    .search-form {{ display: flex; gap: 12px; margin-top: 14px; }}
    .search-input {{ width: 380px; height: 36px; padding: 6px 10px; }}
    .search-btn {{ width: 120px; height: 36px; background: #2563eb; color: #ffffff; }}
    .cards {{ display: flex; gap: 18px; padding: 24px; }}
    .card {{ flex: 1; padding: 16px; background: #ffffff; border: 1px solid #cbd5e1; }}
    .badge {{ display: inline-block; padding: 4px 8px; background: #dbeafe; color: #1e40af; }}
    footer {{ padding: 16px 24px; background: #0f172a; color: #cbd5e1; }}
  </style>
</head>
<body>
  <header>
    <h1>Rust-Browser Portal</h1>
    <nav aria-label="Primary Navigation">
      <a href="{base}/articles">Articles</a>
      <a href="{base}/dashboard">Dashboard</a>
      <a href="/articles">Relative Articles Link</a>
      <a href="{base}/about">About</a>
    </nav>
  </header>
  <main>
    <section class="hero">
      <h2>Pure-Rust Desktop Rendering &amp; Navigation</h2>
      <p>End-to-end verification fixture exercising real HTTP, DOM, CSS flex/grid, and CPU vector rasterization.</p>
      <form class="search-form" action="{base}/search" method="get">
        <input class="search-input" type="search" name="q" aria-label="Search portal" placeholder="Search documentation and benchmarks">
        <button class="search-btn" type="submit" aria-pressed="false">Search</button>
      </form>
    </section>
    <section class="cards">
      <article class="card">
        <span class="badge">Engine</span>
        <h3>Layout &amp; Cascade</h3>
        <p>Taffy flexbox and CSS grid computation with computed bounding boxes.</p>
        <a href="{base}/articles">Read Engine Notes</a>
      </article>
      <article class="card">
        <span class="badge">Rasterizer</span>
        <h3>Vector Pixel Pipeline</h3>
        <p>Anti-aliased vector shapes and shaped text via vello_cpu and parley.</p>
        <a href="{base}/dashboard">Inspect Metrics</a>
      </article>
      <article class="card">
        <span class="badge">Security</span>
        <h3>Zero-Token Sleep</h3>
        <p>Fail-closed taint firewall and human-in-the-loop safety prompts.</p>
        <button type="button" aria-pressed="false">Toggle Guard</button>
      </article>
    </section>
  </main>
  <footer>
    <p>Desktop E2E Fixture Footer — Pure Rust 2024</p>
  </footer>
</body>
</html>"#
    )
}

fn articles_high_density_html(base: &str) -> String {
    let mut sections = String::new();
    for idx in 1..=14 {
        sections.push_str(&format!(
            r#"<article class="entry" style="padding: 16px; margin-bottom: 16px; background: #ffffff; border: 1px solid #cbd5e1;">
              <h2>Section {idx}: High-Density Web Layout Verification</h2>
              <div class="badges" style="display: flex; gap: 8px; margin-bottom: 8px;">
                <span style="padding: 3px 8px; background: #dcfce7; color: #166534;">Verified</span>
                <span style="padding: 3px 8px; background: #fef3c7; color: #92400e;">Layout-{idx}</span>
                <span style="padding: 3px 8px; background: #e0e7ff; color: #3730a3;">Desktop</span>
              </div>
              <p>Paragraph {idx} verifies tall scrollable content, badge separation, and non-blank pixel rendering across desktop viewports.</p>
              <a href="{base}/dashboard">Open Dashboard from Section {idx}</a>
            </article>"#
        ));
    }
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>High-Density Articles Fixture</title>
  <style>
    body {{ margin: 0; padding: 20px; background: #f1f5f9; color: #0f172a; }}
    nav {{ display: flex; gap: 14px; margin-bottom: 20px; }}
  </style>
</head>
<body>
  <nav>
    <a href="{base}/">Home</a>
    <a href="{base}/dashboard">Dashboard</a>
    <a href="{base}/about">About</a>
  </nav>
  <main>
    <h1>Engineering Articles &amp; Release Notes</h1>
    {sections}
  </main>
</body>
</html>"#
    )
}

fn dashboard_complex_grid_html(base: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Desktop Telemetry Dashboard</title>
  <style>
    body {{ margin: 0; background: #0f172a; color: #f8fafc; }}
    .shell {{ display: flex; gap: 20px; padding: 20px; }}
    .sidebar {{ width: 220px; background: #1e293b; padding: 16px; }}
    .content {{ flex: 1; }}
    .kpis {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; margin-bottom: 20px; }}
    .kpi {{ background: #1e293b; padding: 16px; border: 1px solid #334155; }}
    .controls {{ display: flex; gap: 12px; margin-bottom: 20px; }}
  </style>
</head>
<body>
  <div class="shell">
    <aside class="sidebar">
      <h2>Navigation</h2>
      <a href="{base}/">Portal Home</a>
      <a href="{base}/articles">Articles</a>
      <a href="{base}/about">About</a>
    </aside>
    <main class="content">
      <h1>Browser Engine Telemetry</h1>
      <section class="kpis">
        <div class="kpi"><h3>Frame Budget</h3><p>16.6 ms target</p></div>
        <div class="kpi"><h3>Memory</h3><p>128 MiB RSS</p></div>
        <div class="kpi"><h3>Tabs</h3><p>Isolated contexts</p></div>
      </section>
      <section class="controls">
        <button type="button" aria-pressed="false">Pin Metrics</button>
        <button type="button" aria-expanded="false">Expand Diagnostics</button>
        <input type="checkbox" aria-label="Enable live refresh" aria-checked="false">
      </section>
      <section>
        <h2>Recent Benchmarks</h2>
        <p>First contentful paint, layout stability, and Set-of-Mark grounding latency.</p>
      </section>
    </main>
  </div>
</body>
</html>"#
    )
}

fn search_results_html(base: &str, query: &str) -> String {
    let safe_query = escape_html_query(query);
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Search Results</title>
</head>
<body>
  <main style="padding: 24px;">
    <h1>Search Results</h1>
    <p>Query: {safe_query}</p>
    <ul>
      <li><a href="{base}/articles">Result 1: High-Density Articles</a></li>
      <li><a href="{base}/dashboard">Result 2: Telemetry Dashboard</a></li>
      <li><a href="{base}/">Back to Portal Home</a></li>
    </ul>
  </main>
</body>
</html>"#
    )
}

fn clean_about_html(base: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>About Rust-Browser</title>
</head>
<body>
  <main style="padding: 24px;">
    <h1 style="height: 44px; margin-bottom: 16px;">About Rust-Browser</h1>
    <p style="height: 36px; margin-bottom: 16px;">A 100% Pure-Rust desktop and mobile hybrid browser.</p>
    <a style="display: block; width: 160px; height: 32px;" href="{base}/">Return Home</a>
  </main>
</body>
</html>"#
    )
}

fn synthetic_overlap_html() -> String {
    r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Synthetic Overlap Fixture</title>
</head>
<body>
  <div style="width: 300px; height: 80px; background: #ef4444;">Primary Banner</div>
  <div style="width: 300px; height: 80px; margin-top: -50px; background: #3b82f6;">Colliding Banner</div>
</body>
</html>"#
        .to_owned()
}
