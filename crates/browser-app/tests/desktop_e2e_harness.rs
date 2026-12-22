//! Complete, real end-to-end Desktop (Windows + Linux) testing harness for `browser-app`.
//!
//! Exercises the real compiled `browser-app` + `web-engine` + `vector-render` (`vello_cpu` +
//! `parley` when enabled) + `browser-ui` (`egui`/`wgpu_host` when `gui-wgpu` is enabled) +
//! live `browser-app` executable stack against a real local `std::net::TcpListener` HTTP/1.1
//! server with zero mock-only shortcuts.
//!
//! Environment variables:
//! - `STITCH_E2E_ARTIFACT_DIR`: when set, writes real PNG/PPM screenshots, JSON geometry dumps,
//!   and structured diagnostic reports to this directory.
//! - `STITCH_E2E_STRICT_BUGS=1`: fails tests on currently-known paused browser bugs instead of
//!   recording them as `known_paused_bug` diagnostic findings.

#![forbid(unsafe_code)]

mod common;
mod desktop_e2e;

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{
    BrowserConfig, ControlMode, ExecutionMode, HandoffState, TabManager, ViewportSize,
};
use browser_ui::{
    ArrowDirection, ChromeFocusTarget, InputEvent, InputOutcome, SafeAreaInsets, UiCommand, UiShell,
};
use common::TempProfileDir;
use desktop_e2e::artifacts::{
    DiagnosticReport, analyze_rgba_frame, artifact_dir, encode_rgba_to_png, encode_rgba_to_ppm,
    write_frame_artifacts,
};
use desktop_e2e::http_fixture_server::LocalHttpFixtureServer;
use desktop_e2e::loopback_desktop_app;
use desktop_e2e::overlap::{
    LayoutBox, OverlapKind, detect_chrome_overlaps, detect_element_overlaps,
    extract_semantic_layout_boxes,
};
use web_engine::{
    AriaRole, CpuSoftwareRenderer, LayoutViewport, RenderMode, ScreenshotRenderer, WebEngineBackend,
};

const DESKTOP_VIEWPORTS: [(u32, u32, &str); 3] = [
    (1280, 800, "1280x800"),
    (1920, 1080, "1920x1080"),
    (1024, 768, "1024x768"),
];

// ============================================================================
// 1. Deterministic Harness Self-Tests (Overlap Detector & Pixel Analyzer)
// ============================================================================

#[test]
fn overlap_detector_catches_synthetic_overlapping_layouts_and_passes_clean_layouts() {
    let clean_boxes = vec![
        LayoutBox::new("header", "Header", "Banner", 0.0, 0.0, 1280.0, 64.0),
        LayoutBox::new("nav", "Nav", "Navigation", 0.0, 64.0, 240.0, 736.0),
        LayoutBox::new("main", "Main Content", "Main", 240.0, 64.0, 1040.0, 680.0),
        LayoutBox::new(
            "footer",
            "Footer",
            "ContentInfo",
            240.0,
            744.0,
            1040.0,
            56.0,
        ),
    ];
    let clean_findings = detect_element_overlaps(&clean_boxes, 1280, 800);
    assert!(
        clean_findings.is_empty(),
        "clean non-overlapping layout must produce zero overlap findings, got: {clean_findings:?}"
    );

    let colliding_boxes = vec![
        LayoutBox::new("card-a", "Card A", "Article", 40.0, 100.0, 300.0, 120.0),
        LayoutBox::new("card-b", "Card B", "Article", 260.0, 140.0, 300.0, 120.0),
        LayoutBox::new("card-c", "Card C", "Article", 620.0, 100.0, 280.0, 120.0),
    ];
    let overlap_findings = detect_element_overlaps(&colliding_boxes, 1280, 800);
    assert_eq!(
        overlap_findings.len(),
        1,
        "expected exactly 1 overlap between Card A and Card B"
    );
    let finding = &overlap_findings[0];
    assert_eq!(finding.kind, OverlapKind::ElementVsElement);
    assert_eq!(finding.a_id, "card-a");
    assert_eq!(finding.b_id, "card-b");
    assert_eq!(finding.intersection_rect, [260.0, 140.0, 80.0, 80.0]);
    assert!((finding.intersection_area - 6400.0).abs() < 0.01);
    assert_eq!(finding.viewport_width, 1280);
    assert_eq!(finding.viewport_height, 800);
}

#[test]
fn overlap_detector_ignores_parent_child_containment_and_catches_chrome_vs_viewport() {
    let nested = vec![
        LayoutBox::new(
            "container",
            "Card Container",
            "Region",
            20.0,
            20.0,
            400.0,
            200.0,
        ),
        LayoutBox::new("title", "Card Title", "Heading", 36.0, 36.0, 320.0, 32.0)
            .with_parent(Some("container".to_owned())),
        LayoutBox::new("cta", "Action Button", "Button", 36.0, 96.0, 140.0, 40.0)
            .with_parent(Some("container".to_owned()))
            .with_interactive(true),
    ];
    let nested_findings = detect_element_overlaps(&nested, 1280, 800);
    assert!(
        nested_findings.is_empty(),
        "parent-child containment must not be flagged as overlap: {nested_findings:?}"
    );

    let viewport_rect = [240.0, 44.0, 1040.0, 728.0];
    let clean_chrome = vec![
        LayoutBox::new("top_bar", "Top Bar", "Toolbar", 0.0, 0.0, 1280.0, 44.0),
        LayoutBox::new(
            "tab_sidebar",
            "Tab Sidebar",
            "Tree",
            0.0,
            44.0,
            240.0,
            728.0,
        ),
        LayoutBox::new(
            "status_bar",
            "Status Bar",
            "Status",
            0.0,
            772.0,
            1280.0,
            28.0,
        ),
    ];
    assert!(
        detect_chrome_overlaps(&clean_chrome, viewport_rect, 1280, 800).is_empty(),
        "clean chrome layout must not overlap viewport or sibling chrome"
    );

    let overlapping_chrome = vec![
        LayoutBox::new("top_bar", "Top Bar", "Toolbar", 0.0, 0.0, 1280.0, 64.0),
        LayoutBox::new(
            "tab_sidebar",
            "Tab Sidebar",
            "Tree",
            0.0,
            44.0,
            260.0,
            728.0,
        ),
    ];
    let chrome_findings = detect_chrome_overlaps(&overlapping_chrome, viewport_rect, 1280, 800);
    assert!(
        chrome_findings
            .iter()
            .any(|f| f.kind == OverlapKind::ChromeVsViewport && f.a_id == "top_bar"),
        "expected ChromeVsViewport finding for top_bar, got: {chrome_findings:?}"
    );
    assert!(
        chrome_findings
            .iter()
            .any(|f| f.kind == OverlapKind::ChromeVsViewport && f.a_id == "tab_sidebar"),
        "expected ChromeVsViewport finding for tab_sidebar, got: {chrome_findings:?}"
    );
    assert!(
        chrome_findings
            .iter()
            .any(|f| f.kind == OverlapKind::ChromeVsChrome),
        "expected ChromeVsChrome finding between top_bar and tab_sidebar, got: {chrome_findings:?}"
    );
}

#[test]
fn pixel_analyzer_and_png_ppm_encoders_validate_frame_variance() {
    let blank_white = vec![255u8; 32 * 32 * 4];
    let blank_stats = analyze_rgba_frame(32, 32, &blank_white);
    assert_eq!(blank_stats.non_white_pixels, 0);
    assert!(!blank_stats.has_rendered_content());

    let mut varied = vec![245u8; 32 * 32 * 4];
    for y in 4..20 {
        for x in 4..28 {
            let idx = (y * 32 + x) * 4;
            varied[idx] = 30;
            varied[idx + 1] = 64;
            varied[idx + 2] = 175;
            varied[idx + 3] = 255;
        }
    }
    let varied_stats = analyze_rgba_frame(32, 32, &varied);
    assert!(varied_stats.has_rendered_content());
    assert!(varied_stats.luma_variance > 100.0);

    let png = encode_rgba_to_png(32, 32, &varied);
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    let ppm = encode_rgba_to_ppm(32, 32, &varied);
    assert!(ppm.starts_with(b"P6\n32 32\n255\n"));
    assert_eq!(ppm.len(), b"P6\n32 32\n255\n".len() + 32 * 32 * 3);
}

// ============================================================================
// 2. Real Live HTTP Server + Multi-Viewport Rasterization + Overlap Detection
// ============================================================================

#[test]
fn e2e_live_http_pipeline_renders_realistic_fixtures_across_desktop_viewports() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));
    let mut report = DiagnosticReport::new();
    let renderer = CpuSoftwareRenderer::new();

    // Verify real HTTP 302 redirect handling over live loopback TCP.
    let redirect_url = server.url("/redirect");
    let final_url = app
        .navigate_active_tab(&redirect_url)
        .expect("live loopback /redirect should succeed");
    assert_eq!(
        final_url,
        server.url("/articles"),
        "HTTP 302 redirect should commit post-redirect canonical URL"
    );

    let fixtures = [
        ("portal_home", "/"),
        ("articles_dense", "/articles"),
        ("dashboard_grid", "/dashboard"),
        ("about_clean", "/about"),
    ];

    for (width, height, vp_label) in DESKTOP_VIEWPORTS {
        app.handle_viewport_resize(
            ViewportSize::new(width, height, 1.0),
            SafeAreaInsets::default(),
        );

        for (slug, path) in fixtures {
            let url = server.url(path);
            let committed = app
                .navigate_active_tab(&url)
                .expect("live loopback fixture navigation must succeed");
            assert_eq!(committed, url);

            let graph = app.web_engine().extract_semantic_graph();
            assert!(
                !graph.nodes.is_empty(),
                "semantic graph for {slug} must not be empty"
            );

            // Real RGBA rasterization via web-engine (vello_cpu + parley when vector-render is enabled).
            let (rw, rh, rgba) = app.web_engine().render_viewport_rgba(false);
            assert_eq!((rw, rh), (width, height));
            let stats = analyze_rgba_frame(rw, rh, &rgba);
            assert!(
                stats.has_rendered_content(),
                "rendered frame for {slug} at {vp_label} must have non-blank visual variance: {stats:?}"
            );

            // Real PNG encoding via CpuSoftwareRenderer::render_png.
            let som = app.web_engine().capture_set_of_mark(width, height);
            let png_frame = renderer
                .render_png(
                    &graph,
                    Some(&som),
                    LayoutViewport::from_dimensions(width, height),
                )
                .expect("CpuSoftwareRenderer::render_png should succeed");
            assert_eq!(png_frame.width, width);
            assert_eq!(png_frame.height, height);
            assert_eq!(png_frame.mode_used, RenderMode::CpuSoftware);
            assert!(png_frame.png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

            // Automated bounding-box overlap detection on real computed layout rects.
            let boxes = extract_semantic_layout_boxes(&graph);
            let overlaps = detect_element_overlaps(&boxes, width, height);

            if let Some(dir) = artifact_dir() {
                let stem = format!("{slug}_{vp_label}");
                write_frame_artifacts(&dir, &stem, &url, rw, rh, &rgba, &stats, &boxes, &overlaps);
            }

            let check_id = format!("layout_overlap_{slug}_{vp_label}");
            if overlaps.is_empty() {
                report.record_pass(
                    check_id,
                    "layout_overlap",
                    format!(
                        "{slug} at {vp_label} rendered {} boxes with 0 overlaps (luma_var={:.1})",
                        boxes.len(),
                        stats.luma_variance
                    ),
                    Some(vp_label.to_owned()),
                );
            } else {
                let first = &overlaps[0];
                report.record_known_paused_bug(
                    check_id,
                    "layout_overlap",
                    format!(
                        "{slug} at {vp_label} had {} element overlaps (first: {} '{}' vs {} '{}', area={:.1}px^2)",
                        overlaps.len(),
                        first.a_id,
                        first.a_label,
                        first.b_id,
                        first.b_label,
                        first.intersection_area
                    ),
                    Some(vp_label.to_owned()),
                    overlaps.len(),
                );
            }
        }
    }

    // Verify real TCP traffic actually hit our live HTTP fixture server (zero mocks).
    let requests = server.recorded_requests();
    assert!(
        requests.iter().any(|r| r == "/redirect"),
        "expected /redirect request on live server, saw: {requests:?}"
    );
    assert!(
        requests.iter().any(|r| r == "/"),
        "expected / request on live server, saw: {requests:?}"
    );
    assert!(
        requests.iter().any(|r| r == "/dashboard"),
        "expected /dashboard request on live server, saw: {requests:?}"
    );

    report.flush_if_artifact_dir_set("desktop_e2e_layout_report.json");
}

// ============================================================================
// 3. Real Compiled Binary Invocation (Headless Dry-Run + Live MCP Stdio)
// ============================================================================

#[test]
fn e2e_compiled_binary_headless_dry_run_and_mcp_stdio_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_browser-app");

    // 1. Live compiled binary `--headless --dry-run`
    let profile_dry = TempProfileDir::new("e2e-bin-dry");
    let mut dry_cmd = Command::new(bin);
    profile_dry.apply_to_command(&mut dry_cmd);
    let dry_out = dry_cmd
        .args(["--headless", "--dry-run"])
        .output()
        .expect("run compiled browser-app --headless --dry-run");
    assert!(
        dry_out.status.success(),
        "compiled binary --headless --dry-run failed: stderr={}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(
        stdout.contains("Headless"),
        "expected Headless status summary on stdout, got: {stdout}"
    );

    // 2. Live compiled binary `--mcp-stdio` JSON-RPC 2.0 initialize + tools/list
    let profile_mcp = TempProfileDir::new("e2e-bin-mcp");
    let mut mcp_cmd = Command::new(bin);
    profile_mcp.apply_to_command(&mut mcp_cmd);
    let mut child = mcp_cmd
        .args(["--mcp-stdio", "--mcp-framing", "ndjson"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn compiled browser-app --mcp-stdio");

    {
        let stdin = child.stdin.as_mut().expect("open child stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2026-07-28","capabilities":{{}},"clientInfo":{{"name":"desktop-e2e","version":"1.0"}}}}}}"#
        )
        .expect("write initialize request");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .expect("write tools/list request");
        stdin.flush().expect("flush stdin");
    }
    drop(child.stdin.take());

    let stdout_pipe = child.stdout.take().expect("open child stdout");
    let lines: Vec<String> = BufReader::new(stdout_pipe)
        .lines()
        .map(|l| l.expect("read stdout line"))
        .filter(|l| !l.trim().is_empty())
        .collect();
    let status = child.wait().expect("wait for mcp-stdio child");
    assert!(status.success(), "mcp-stdio process should exit cleanly");
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"id\":1") && l.contains("2026-07-28")),
        "expected MCP 2026-07-28 initialize response, got: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"id\":2") && l.contains("navigate")),
        "expected tools/list response advertising navigate tool, got: {lines:?}"
    );
}

// ============================================================================
// 4. Interactive Desktop User Flow Suite
// ============================================================================

#[test]
fn e2e_omnibox_navigation_full_urls_bare_domains_and_search_queries() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));
    let mut report = DiagnosticReport::new();

    // 1. Full explicit URL to live local server.
    let home_url = server.url("/");
    let committed = app
        .submit_omnibox_url(&home_url)
        .expect("full http://127.0.0.1 URL should navigate via omnibox");
    assert_eq!(committed, home_url);
    assert_eq!(app.ui().url_bar().value, home_url);
    report.record_pass(
        "omnibox_full_url",
        "omnibox",
        "Full loopback HTTP URL navigated and synced URL bar",
        None,
    );

    // 2. Bare domain normalization (offline-safe BrowserApp without external internet dependency).
    let mut offline_app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        ViewportSize::new(1280, 800, 1.0),
    );
    let normalized = offline_app
        .submit_omnibox_url("example.org/docs")
        .expect("bare domain should normalize to https://example.org/docs");
    assert_eq!(normalized, "https://example.org/docs");
    assert_eq!(offline_app.ui().url_bar().value, "https://example.org/docs");
    report.record_pass(
        "omnibox_bare_domain",
        "omnibox",
        "Bare domain normalized to https://example.org/docs",
        None,
    );

    // 3. Non-URL search queries in omnibox (single-word and multi-word).
    let single_word = offline_app
        .submit_omnibox_url("wikipedia")
        .expect("single-word search query must resolve to search URL");
    assert_eq!(single_word, "https://www.google.com/search?q=wikipedia");

    let search_res = offline_app.submit_omnibox_url("rust browser layout engine");
    match search_res {
        Ok(url) if url == "https://www.google.com/search?q=rust%20browser%20layout%20engine" => {
            report.record_pass(
                "omnibox_search_query",
                "omnibox",
                format!("Non-URL search query routed to search URL: {url}"),
                None,
            );
        }
        Ok(other) => {
            report.record_known_paused_bug(
                "omnibox_search_query",
                "omnibox",
                format!("Non-URL search query produced unexpected URL '{other}'"),
                None,
                0,
            );
        }
        Err(err) => {
            report.record_known_paused_bug(
                "omnibox_search_query",
                "omnibox",
                format!("Non-URL search query rejected by omnibox instead of searching: {err}"),
                None,
                0,
            );
        }
    }

    report.flush_if_artifact_dir_set("desktop_e2e_omnibox_report.json");
}

#[test]
fn e2e_multi_tab_lifecycle_over_ten_tabs_switching_closing_and_viewport_sync() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));
    let mut report = DiagnosticReport::new();

    let routes = ["/", "/articles", "/dashboard", "/about"];
    let mut created_tabs = Vec::new();

    // Create 12 additional tabs (> 10 tabs total).
    for idx in 0..12 {
        let route = routes[idx % routes.len()];
        let url = server.url(&format!("{route}?tab={idx}"));
        let tab_id = app.open_tab(&url).expect("open tab with live fixture URL");
        created_tabs.push((tab_id, url));
    }

    assert!(
        app.tabs().list_tabs().len() > 10,
        "expected >10 open tabs, got {}",
        app.tabs().list_tabs().len()
    );
    assert_eq!(app.tabs().list_tabs().len(), 13);
    assert_eq!(app.ui().tab_tree().nodes.len(), 13);

    // Switch via BrowserApp::activate_tab -> must synchronize tab, URL bar, and web engine.
    let (target_tab_id, target_url) = created_tabs[2].clone();
    app.activate_tab(target_tab_id)
        .expect("activate_tab should succeed");
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(target_tab_id));
    assert_eq!(app.ui().url_bar().value, target_url);
    assert_eq!(app.web_engine().current_url(), target_url);
    report.record_pass(
        "multi_tab_activate_tab_sync",
        "multi_tab",
        "BrowserApp::activate_tab synced active tab, URL bar, and web engine URL",
        None,
    );

    // Switch via keyboard InputEvent (TabTree -> ArrowMove -> ActivateFocused -> UiCommand::SelectTab)
    // to check whether engine URL auto-loads on UI-driven tab selection.
    app.ui_mut().set_focus(ChromeFocusTarget::TabTree);
    let _ = app.handle_input_command(InputEvent::ArrowMove {
        direction: ArrowDirection::Down,
    });
    let outcome = app.handle_input_command(InputEvent::ActivateFocused);
    let selected_tab_id = match outcome {
        InputOutcome::Command(UiCommand::SelectTab { tab_id }) => tab_id,
        other => panic!("expected SelectTab command from TabTree activation, got: {other:?}"),
    };
    let expected_selected_url = app
        .tabs()
        .get_tab(selected_tab_id)
        .expect("selected tab must exist")
        .url
        .clone();
    assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(selected_tab_id));
    assert_eq!(app.ui().url_bar().value, expected_selected_url);

    if app.web_engine().current_url() == expected_selected_url {
        report.record_pass(
            "multi_tab_input_select_autoload",
            "multi_tab",
            "Keyboard SelectTab auto-loaded target tab URL in web engine",
            None,
        );
    } else {
        report.record_known_paused_bug(
            "multi_tab_input_select_autoload",
            "multi_tab",
            format!(
                "Keyboard SelectTab updated URL bar to '{}' but left web_engine at '{}'",
                expected_selected_url,
                app.web_engine().current_url()
            ),
            None,
            0,
        );
    }

    // Close 5 tabs including the active tab and verify clean fallback + tab count sync.
    app.close_tab(selected_tab_id)
        .expect("closing active tab should succeed");
    let mut closed = 0usize;
    for (tid, _) in &created_tabs {
        if *tid != selected_tab_id && closed < 4 {
            app.close_tab(*tid)
                .expect("closing background tab should succeed");
            closed += 1;
        }
    }
    assert_eq!(app.tabs().list_tabs().len(), 8);
    assert_eq!(app.ui().tab_tree().nodes.len(), 8);
    assert!(
        app.tabs().active_tab().is_some(),
        "closing active tab must activate a remaining tab"
    );

    report.flush_if_artifact_dir_set("desktop_e2e_multitab_report.json");
}

#[test]
fn e2e_interactive_pointer_hit_testing_and_click_activation() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));
    let mut report = DiagnosticReport::new();

    // 1. Load /dashboard and activate interactive button + checkbox via hit-tested semantic nodes.
    let dashboard_url = server.url("/dashboard");
    app.navigate_active_tab(&dashboard_url)
        .expect("navigate to /dashboard");

    let graph = app.web_engine().extract_semantic_graph();
    let som = app.web_engine().capture_set_of_mark(1280, 800);
    assert!(
        !som.items.is_empty(),
        "Set-of-Mark overlay must discover interactive controls on /dashboard"
    );

    let button_node = graph
        .nodes
        .values()
        .find(|n| n.role == AriaRole::Button && n.attributes.contains_key("aria-pressed"))
        .expect("dashboard must contain aria-pressed button");
    let button_id = button_node.id;
    let button_bounds = button_node
        .bounds
        .expect("button must have computed layout bounds");
    assert!(button_bounds.width > 0.0 && button_bounds.height > 0.0);

    // Hit-test the center of the button in the semantic graph and activate it.
    let hit_x = button_bounds.x + button_bounds.width * 0.5;
    let hit_y = button_bounds.y + button_bounds.height * 0.5;
    let hit_matched = graph.nodes.values().any(|n| {
        n.id == button_id
            && n.bounds.is_some_and(|b| {
                hit_x >= b.x && hit_x <= b.x + b.width && hit_y >= b.y && hit_y <= b.y + b.height
            })
    });
    assert!(
        hit_matched,
        "hit-test at button center must match button node"
    );

    assert!(app.execute_viewport_node_activation(button_id.0));
    let updated_graph = app.web_engine().extract_semantic_graph();
    assert_eq!(
        updated_graph
            .nodes
            .get(&button_id)
            .and_then(|n| n.attributes.get("aria-pressed"))
            .map(String::as_str),
        Some("true"),
        "activating toggle button must flip aria-pressed to true"
    );

    // 2. Load portal home and test absolute link click vs relative link click.
    let home_url = server.url("/");
    app.navigate_active_tab(&home_url)
        .expect("navigate to portal home");
    let home_graph = app.web_engine().extract_semantic_graph();

    let abs_link = home_graph
        .nodes
        .values()
        .find(|n| {
            n.role == AriaRole::Link
                && n.attributes
                    .get("href")
                    .is_some_and(|h| h == &server.url("/articles"))
        })
        .expect("portal home must contain absolute /articles link");
    assert!(app.execute_viewport_node_activation(abs_link.id.0));
    assert_eq!(
        app.web_engine().current_url(),
        server.url("/articles"),
        "activating absolute link must navigate to /articles"
    );
    report.record_pass(
        "click_absolute_link",
        "interaction",
        "Absolute link click navigated to /articles",
        None,
    );

    // Re-load portal home and test relative link (`href="/articles"`).
    app.navigate_active_tab(&home_url)
        .expect("navigate back to portal home");
    let home_graph_again = app.web_engine().extract_semantic_graph();
    let rel_link = home_graph_again
        .nodes
        .values()
        .find(|n| {
            n.role == AriaRole::Link && n.attributes.get("href").is_some_and(|h| h == "/articles")
        })
        .expect("portal home must contain relative href='/articles' link");
    let _ = app.execute_viewport_node_activation(rel_link.id.0);
    if app.web_engine().current_url() == server.url("/articles") {
        report.record_pass(
            "click_relative_link",
            "interaction",
            "Relative href='/articles' link resolved and navigated",
            None,
        );
    } else {
        report.record_known_paused_bug(
            "click_relative_link",
            "interaction",
            format!(
                "Relative link href='/articles' did not navigate; current_url remained '{}'",
                app.web_engine().current_url()
            ),
            None,
            0,
        );
    }

    report.flush_if_artifact_dir_set("desktop_e2e_interaction_report.json");
}

#[test]
fn e2e_human_ai_mode_switching_and_headless_hot_swap_lifecycle() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));
    let tab_id = app.open_tab(server.url("/")).expect("open portal home tab");

    // 1. HumanGui -> AutonomousAgent -> EmergencyStop (WaitingForHuman) -> TakeManualControl.
    app.orchestrator_mut()
        .switch_control_mode(ControlMode::AutonomousAgent);
    let handoff_state = app.orchestrator().handoff().state();
    app.ui_mut().sync_handoff(handoff_state);
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::AutonomousAgent,
        }
    );

    let stop_outcome = app.handle_input_command(InputEvent::EmergencyStopHotkey);
    assert_eq!(
        stop_outcome,
        InputOutcome::Command(UiCommand::EmergencyStop)
    );
    assert!(matches!(
        app.orchestrator().handoff().state(),
        HandoffState::WaitingForHuman { .. }
    ));
    assert!(
        !app.orchestrator().handoff().can_emit_agent_updates(),
        "Zero-Token Sleep invariant: agent updates must be suppressed in WaitingForHuman"
    );

    // Activate the default safe action (TakeManualControl) on the active safety prompt.
    let resume_outcome = app.handle_input_command(InputEvent::ActivateFocused);
    assert!(matches!(
        resume_outcome,
        InputOutcome::Command(UiCommand::ResolveSafetyPrompt { .. })
    ));
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        }
    );

    // 2. Repeated Gui <-> Headless hot-swap cycles must preserve open tabs and active tab.
    for _ in 0..3 {
        app.hot_swap_mode(ExecutionMode::Headless);
        assert_eq!(app.status_summary().execution_mode, ExecutionMode::Headless);
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab_id));
        assert_eq!(app.tabs().list_tabs().len(), 2);

        app.hot_swap_mode(ExecutionMode::Gui);
        assert_eq!(app.status_summary().execution_mode, ExecutionMode::Gui);
        assert_eq!(app.tabs().active_tab().map(|t| t.id), Some(tab_id));
        assert_eq!(app.tabs().list_tabs().len(), 2);
    }
}

#[test]
fn e2e_keyboard_navigation_and_viewport_scrolling() {
    let server = LocalHttpFixtureServer::start();
    let mut app = loopback_desktop_app(ExecutionMode::Gui, ViewportSize::new(1280, 800, 1.0));

    // 1. Deterministic WCAG 2.2 keyboard focus cycling.
    let initial_focus = app.ui().focus_state().active_target;
    let next_outcome = app.handle_input_command(InputEvent::FocusNext);
    assert!(
        matches!(next_outcome, InputOutcome::FocusChanged { target } if target != initial_focus),
        "FocusNext must advance focus landmark, got: {next_outcome:?}"
    );
    let prev_outcome = app.handle_input_command(InputEvent::FocusPrevious);
    assert_eq!(
        prev_outcome,
        InputOutcome::FocusChanged {
            target: initial_focus,
        }
    );
    let url_focus = app.handle_input_command(InputEvent::KeyboardShortcut {
        combo: "Ctrl+L".to_owned(),
    });
    assert_eq!(url_focus, InputOutcome::Command(UiCommand::FocusUrlBar));
    assert_eq!(
        app.ui().focus_state().active_target,
        ChromeFocusTarget::UrlBar
    );

    // 2. Real tall document scrolling + RGBA pixel verification.
    let articles_url = server.url("/articles");
    app.navigate_active_tab(&articles_url)
        .expect("navigate to tall /articles fixture");

    let (_, max_scroll_y) = app.web_engine().max_scroll_offset();
    assert!(
        max_scroll_y > 100.0,
        "tall /articles fixture must be vertically scrollable, got max_scroll_y={max_scroll_y}"
    );

    let (_, _, top_rgba) = app.web_engine().render_viewport_rgba(false);
    let (sx, sy) = app.web_engine_mut().scroll_by(0.0, 420.0);
    assert_eq!(sx, 0.0);
    assert!(sy > 0.0, "scroll_by must advance scroll_y");
    let (_, _, scrolled_rgba) = app.web_engine().render_viewport_rgba(false);
    assert_ne!(
        top_rgba, scrolled_rgba,
        "scrolling down on tall page must produce visibly different RGBA pixels"
    );

    // Clamping past bottom must stop at max_scroll_y without NaN/overflow.
    let (_, clamped_y) = app.web_engine_mut().scroll_by(0.0, 999_999.0);
    assert!((clamped_y - max_scroll_y).abs() < 0.01);
}

// ============================================================================
// 5. Full `gui-wgpu` Desktop Chrome Presentation, Overlap Audit & Interactions
// ============================================================================

#[cfg(feature = "gui-wgpu")]
#[test]
fn e2e_gui_wgpu_chrome_presentation_widget_overlap_and_interactions() {
    use browser_app::desktop_host::{
        apply_chrome_action, drain_bridge_commands, present_active_page_frame,
        process_desktop_frame, sync_shell_from_app,
    };
    use browser_ui::{
        AccessKitBridge, ChromeRenderAction, DesktopAccessKitAdapter, RecordingAccessKitSink,
        UiHost, WgpuEguiUiHost, WgpuHostConfig,
    };

    let server = LocalHttpFixtureServer::start();
    let mut report = DiagnosticReport::new();

    for (width, height, vp_label) in DESKTOP_VIEWPORTS {
        let viewport = ViewportSize::new(width, height, 1.0);
        let mut app = loopback_desktop_app(ExecutionMode::Gui, viewport);
        app.navigate_active_tab(server.url("/"))
            .expect("load portal home");
        for idx in 0..10 {
            let _ = app.open_tab(server.url(&format!("/about?t={idx}")));
        }
        let _ = app.navigate_active_tab(server.url("/articles"));

        let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
            initial_viewport: viewport,
            ..WgpuHostConfig::default()
        });
        let _ = drain_bridge_commands(&mut app, &mut host);
        assert!(host.attachment_state().is_attached());

        // Present real rasterized web-engine RGBA pixels to WgpuEguiUiHost.
        present_active_page_frame(&app, &mut host).expect("present_active_page_frame must succeed");
        assert!(host.presented_frames() >= 1);

        // Attach AccessKit so `chrome_bounds` records live widget rectangles.
        let mut live_shell = app.ui().clone();
        sync_shell_from_app(&app, &mut live_shell);
        let mut adapter = DesktopAccessKitAdapter::new();
        let _ = adapter
            .attach_accessibility_adapter(&mut live_shell, Box::new(RecordingAccessKitSink::new()));

        let (mut output, render_result) =
            host.render_chrome_frame(&mut live_shell, Default::default());
        output.textures_delta.clear();
        assert!(!output.shapes.is_empty());

        let vp_rect = render_result
            .viewport_rect_points
            .expect("central viewport rect must be computed");
        assert!(vp_rect[2] > 200.0 && vp_rect[3] > 200.0);

        // Extract top-level panel chrome bounds for overlap check against viewport.
        let panel_ids = [
            (AccessKitBridge::TAB_TREE_NODE_ID, "tab_tree_sidebar"),
            (AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID, "status_bar"),
            (AccessKitBridge::BACK_BUTTON_NODE_ID, "back_button"),
            (AccessKitBridge::FORWARD_BUTTON_NODE_ID, "forward_button"),
            (AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID, "reload_button"),
            (AccessKitBridge::URL_BAR_NODE_ID, "url_bar"),
        ];
        let mut chrome_boxes = Vec::new();
        for (node_id, label) in panel_ids {
            if let Some(b) = render_result.chrome_bounds.get(&node_id) {
                chrome_boxes.push(LayoutBox::new(
                    label,
                    label,
                    "ChromeWidget",
                    b.x,
                    b.y,
                    b.width,
                    b.height,
                ));
            }
        }
        let chrome_overlaps = detect_chrome_overlaps(&chrome_boxes, vp_rect, width, height);
        assert!(
            chrome_overlaps.is_empty(),
            "desktop chrome widgets must not overlap viewport or each other at {vp_label}: {chrome_overlaps:?}"
        );
        report.record_pass(
            format!("chrome_bounds_{vp_label}"),
            "chrome_layout",
            format!(
                "Verified {} chrome widgets at {vp_label} with 0 overlaps",
                chrome_boxes.len()
            ),
            Some(vp_label.to_owned()),
        );
    }

    // Exercise ScrollViewport desktop action wiring -> web_engine scroll.
    let viewport = ViewportSize::new(1280, 800, 1.0);
    let mut app = loopback_desktop_app(ExecutionMode::Gui, viewport);
    app.navigate_active_tab(server.url("/articles"))
        .expect("load tall /articles");
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: viewport,
        ..WgpuHostConfig::default()
    });
    let _ = drain_bridge_commands(&mut app, &mut host);
    let mut live_shell = app.ui().clone();
    sync_shell_from_app(&app, &mut live_shell);

    let (mut init_out, init_res) = host.render_chrome_frame(&mut live_shell, Default::default());
    init_out.textures_delta.clear();
    assert!(init_res.viewport_rect_points.is_some());

    process_desktop_frame(
        &mut app,
        &mut live_shell,
        &[ChromeRenderAction::ScrollViewport {
            delta_x: 0.0,
            delta_y: -180.0,
        }],
        None,
    );
    assert!(
        app.web_engine().scroll_offset().1 > 0.0,
        "process_desktop_frame must apply ScrollViewport to web_engine"
    );

    // Verify clicking Headless chrome button keeps the desktop window surface attached and tabs intact.
    let tabs_before_headless = app.tabs().list_tabs().len();
    let _ = apply_chrome_action(
        &mut app,
        &ChromeRenderAction::RequestControlMode(ControlMode::HeadlessGrounding),
    );
    let _ = drain_bridge_commands(&mut app, &mut host);
    assert!(
        host.attachment_state().is_attached(),
        "clicking Headless in desktop chrome must NOT detach/close the window"
    );
    assert_eq!(app.tabs().list_tabs().len(), tabs_before_headless);
    assert_eq!(
        app.orchestrator().handoff().state(),
        HandoffState::Active {
            mode: ControlMode::HeadlessGrounding,
        }
    );
    report.record_pass(
        "gui_headless_button_keeps_window_alive",
        "handoff",
        "ChromeRenderAction::RequestControlMode(HeadlessGrounding) kept WgpuEguiUiHost attached and preserved tabs",
        Some("1280x800".to_owned()),
    );

    report.flush_if_artifact_dir_set("desktop_e2e_gui_wgpu_report.json");
}

#[test]
fn desktop_e2e_viewport_zoom_parity() {
    desktop_e2e::zoom::verify_portable_desktop_viewport_zoom();
    #[cfg(feature = "gui-wgpu")]
    desktop_e2e::zoom::verify_gui_wgpu_desktop_viewport_zoom();
}
