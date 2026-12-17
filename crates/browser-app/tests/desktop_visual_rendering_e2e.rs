#![forbid(unsafe_code)]

//! End-to-end Desktop Visual Rendering, Screenshot & Bounding-Box Overlap Harness
//! driving real [`PureRustWebEngine`] + real [`BrowserApp`] + real `browser-ui`
//! (zero mock engines).
//!
//! - Exercises rich multi-section real-world HTML/CSS fixtures:
//!   1. Search homepage
//!   2. News / article grid
//!   3. Video / card grid
//!   4. Dense navbar
//!   5. Interactive form
//! - Exercises real local `std::net::TcpListener` HTTP fixtures when `#[cfg(feature = "net")]`
//!   is enabled (100% Pure Rust, Linux + Windows compatible).
//! - Extracts real rendered bounding boxes from `PureRustWebEngine::extract_semantic_graph()`
//!   and `BrowserApp::sync_viewport_accessibility()`, real RGBA8 framebuffers from
//!   `PureRustWebEngine::render_viewport_rgba(false)`, and real PNG screenshots from
//!   `WebEngineBackend::render_viewport_png(false)` across desktop (`1280x800`, `1440x900`)
//!   and compact/narrow (`800x600`, `480x800`) viewports.
//! - Optionally writes PNG screenshots to `RUST_BROWSER_E2E_SCREENSHOT_DIR` when set in the
//!   environment for visual review without touching the filesystem during normal CI runs.

use std::collections::HashSet;

use browser_app::{AppHostTarget, BrowserApp, WebEngineBackend};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::SafeAreaInsets;
use web_engine::{AriaRole, BoundingBox, SemanticGraph};

// ============================================================================
// 1. Reusable LayoutOverlapDetector & ScreenshotVerifier
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq)]
struct LayoutBox {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
}

impl LayoutBox {
    const fn new(x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    const fn from_engine_bbox(bbox: BoundingBox) -> Self {
        Self {
            x: bbox.x,
            y: bbox.y,
            width: bbox.width,
            height: bbox.height,
        }
    }

    fn right(self) -> f32 {
        self.x + self.width
    }

    fn bottom(self) -> f32 {
        self.y + self.height
    }

    fn area(self) -> f32 {
        if self.width <= 0.0 || self.height <= 0.0 {
            0.0
        } else {
            self.width * self.height
        }
    }

    fn is_valid(self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0
    }

    fn intersection_area(self, other: Self) -> f32 {
        if !self.is_valid() || !other.is_valid() {
            return 0.0;
        }
        let ix0 = self.x.max(other.x);
        let iy0 = self.y.max(other.y);
        let ix1 = self.right().min(other.right());
        let iy1 = self.bottom().min(other.bottom());
        (ix1 - ix0).max(0.0) * (iy1 - iy0).max(0.0)
    }

    fn contains(self, inner: Self, tolerance: f32) -> bool {
        inner.x + tolerance >= self.x
            && inner.y + tolerance >= self.y
            && inner.right() <= self.right() + tolerance
            && inner.bottom() <= self.bottom() + tolerance
    }
}

#[derive(Debug, Clone)]
struct LabeledBox {
    id: u64,
    label: String,
    bounds: LayoutBox,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct OverlapViolation {
    first_label: String,
    second_label: String,
    overlap_area: f32,
    first_bounds: LayoutBox,
    second_bounds: LayoutBox,
}

#[derive(Debug, Clone)]
struct LayoutOverlapDetector {
    min_overlap_area_px: f32,
}

impl Default for LayoutOverlapDetector {
    fn default() -> Self {
        Self {
            min_overlap_area_px: 4.0,
        }
    }
}

impl LayoutOverlapDetector {
    /// Extracts leaf/content text & interactive element boxes from a real [`SemanticGraph`]
    /// (headings, paragraphs, links, buttons, textboxes, checkboxes, list items with text).
    fn extract_content_boxes(graph: &SemanticGraph) -> Vec<LabeledBox> {
        let mut boxes = Vec::new();
        for node in graph.nodes.values() {
            let states = node.aria_states();
            if states.hidden {
                continue;
            }
            let Some(bbox) = node.bounds else {
                continue;
            };
            let rect = LayoutBox::from_engine_bbox(bbox);
            if !rect.is_valid() {
                continue;
            }
            let is_content_leaf = matches!(
                node.role,
                AriaRole::Heading
                    | AriaRole::Paragraph
                    | AriaRole::Link
                    | AriaRole::Button
                    | AriaRole::TextBox
                    | AriaRole::CheckBox
                    | AriaRole::Radio
                    | AriaRole::ComboBox
            );
            if !is_content_leaf {
                continue;
            }
            // Skip container nodes that wrap other content-leaf children to avoid parent-child noise.
            let has_content_child = node.children.iter().any(|cid| {
                graph.nodes.get(cid).is_some_and(|child| {
                    matches!(
                        child.role,
                        AriaRole::Heading
                            | AriaRole::Paragraph
                            | AriaRole::Link
                            | AriaRole::Button
                            | AriaRole::TextBox
                            | AriaRole::CheckBox
                    )
                })
            });
            if has_content_child {
                continue;
            }
            let text = node.text.trim();
            let label = if text.is_empty() {
                format!("{:?}#{}", node.role, node.id.0)
            } else {
                let snippet: String = text.chars().take(32).collect();
                format!("{:?}({snippet})", node.role)
            };
            boxes.push(LabeledBox {
                id: node.id.0,
                label,
                bounds: rect,
            });
        }
        boxes.sort_by_key(|b| b.id);
        boxes
    }

    fn detect_overlaps(&self, boxes: &[LabeledBox]) -> Vec<OverlapViolation> {
        let mut violations = Vec::new();
        for i in 0..boxes.len() {
            let a = &boxes[i];
            if !a.bounds.is_valid() {
                continue;
            }
            for b in boxes.iter().skip(i + 1) {
                if !b.bounds.is_valid() {
                    continue;
                }
                let area = a.bounds.intersection_area(b.bounds);
                if area < self.min_overlap_area_px {
                    continue;
                }
                let a_contains_b = a.bounds.contains(b.bounds, 0.5);
                let b_contains_a = b.bounds.contains(a.bounds, 0.5);
                let identical_extent =
                    (a.bounds.area() - b.bounds.area()).abs() <= self.min_overlap_area_px;
                if (a_contains_b || b_contains_a) && !identical_extent {
                    continue;
                }
                violations.push(OverlapViolation {
                    first_label: a.label.clone(),
                    second_label: b.label.clone(),
                    overlap_area: area,
                    first_bounds: a.bounds,
                    second_bounds: b.bounds,
                });
            }
        }
        violations
    }
}

#[derive(Debug, Clone, PartialEq)]
struct FrameStats {
    width: u32,
    height: u32,
    distinct_colors: usize,
    luminance_spread: f32,
    opaque_ratio: f32,
}

#[derive(Debug, Clone, PartialEq)]
enum FrameError {
    ZeroDimensions,
    InvalidRgbaLength { expected: usize, actual: usize },
    TransparentFrame,
    SolidColorFrame { distinct_colors: usize },
    InsufficientContrast { spread: f32 },
    InvalidPngHeader,
}

#[derive(Debug, Clone)]
struct ScreenshotVerifier {
    min_distinct_colors: usize,
    min_luminance_spread: f32,
}

impl Default for ScreenshotVerifier {
    fn default() -> Self {
        Self {
            min_distinct_colors: 2,
            min_luminance_spread: 0.08,
        }
    }
}

impl ScreenshotVerifier {
    fn verify_rgba(&self, width: u32, height: u32, rgba: &[u8]) -> Result<FrameStats, FrameError> {
        if width == 0 || height == 0 {
            return Err(FrameError::ZeroDimensions);
        }
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .unwrap_or(usize::MAX);
        if rgba.len() != expected {
            return Err(FrameError::InvalidRgbaLength {
                expected,
                actual: rgba.len(),
            });
        }

        let total = (width as usize) * (height as usize);
        let step = (total / 24_576).max(1);
        let mut distinct = HashSet::new();
        let mut opaque = 0usize;
        let mut sampled = 0usize;
        let mut min_lum = f32::INFINITY;
        let mut max_lum = f32::NEG_INFINITY;

        for idx in (0..total).step_by(step) {
            let off = idx * 4;
            let r = rgba[off];
            let g = rgba[off + 1];
            let b = rgba[off + 2];
            let a = rgba[off + 3];
            sampled += 1;
            if a >= 128 {
                opaque += 1;
            }
            if distinct.len() < 256 {
                distinct.insert((r >> 2, g >> 2, b >> 2));
            }
            let lum =
                (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0;
            min_lum = min_lum.min(lum);
            max_lum = max_lum.max(lum);
        }

        let opaque_ratio = opaque as f32 / sampled.max(1) as f32;
        if opaque_ratio < 0.90 {
            return Err(FrameError::TransparentFrame);
        }
        if distinct.len() < self.min_distinct_colors {
            return Err(FrameError::SolidColorFrame {
                distinct_colors: distinct.len(),
            });
        }
        let luminance_spread = (max_lum - min_lum).max(0.0);
        if luminance_spread < self.min_luminance_spread {
            return Err(FrameError::InsufficientContrast {
                spread: luminance_spread,
            });
        }

        Ok(FrameStats {
            width,
            height,
            distinct_colors: distinct.len(),
            luminance_spread,
            opaque_ratio,
        })
    }

    fn verify_png(&self, png_bytes: &[u8]) -> Result<(u32, u32), FrameError> {
        const SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        if png_bytes.len() < 24 || png_bytes[..8] != SIG || &png_bytes[12..16] != b"IHDR" {
            return Err(FrameError::InvalidPngHeader);
        }
        let w = u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
        let h = u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]);
        if w == 0 || h == 0 {
            return Err(FrameError::ZeroDimensions);
        }
        Ok((w, h))
    }
}

fn maybe_save_screenshot(name: &str, png_bytes: &[u8]) {
    if let Ok(dir) = std::env::var("RUST_BROWSER_E2E_SCREENSHOT_DIR") {
        let dir_path = std::path::Path::new(&dir);
        let _ = std::fs::create_dir_all(dir_path);
        let file_path = dir_path.join(format!("{name}.png"));
        let _ = std::fs::write(file_path, png_bytes);
    }
}

// ============================================================================
// 2. Rich Real-World Multi-Section HTML/CSS Fixtures
// ============================================================================

const FIXTURE_SEARCH_HOMEPAGE: &str = r#"<!doctype html>
<html>
<head>
  <title>PureSearch Homepage</title>
  <style>
    body { margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; font-family: sans-serif; }
    header { display: flex; gap: 16px; padding: 12px 16px; background: #1e293b; color: #ffffff; }
    header a { color: #e2e8f0; }
    main { display: flex; flex-direction: column; gap: 16px; padding: 32px 16px; }
    h1 { font-size: 32px; color: #1d4ed8; }
    .search-row { display: flex; gap: 12px; }
    input { width: 420px; height: 40px; background: #ffffff; color: #0f172a; }
    button { width: 120px; height: 40px; background: #2563eb; color: #ffffff; }
    footer { display: flex; gap: 20px; padding: 16px; background: #e2e8f0; }
  </style>
</head>
<body>
  <header>
    <a href="https://example.org/mail">Mail</a>
    <a href="https://example.org/images">Images</a>
    <a href="https://example.org/news">News</a>
    <a href="https://example.org/settings">Settings</a>
  </header>
  <main>
    <h1>PureSearch</h1>
    <p>Fast, private Pure-Rust web search.</p>
    <div class="search-row">
      <input type="text" aria-label="Search query" value="rust browser" />
      <button type="submit">Search</button>
    </div>
  </main>
  <footer>
    <a href="https://example.org/about">About</a>
    <a href="https://example.org/privacy">Privacy</a>
    <a href="https://example.org/terms">Terms</a>
  </footer>
</body>
</html>"#;

const FIXTURE_NEWS_ARTICLE_GRID: &str = r#"<!doctype html>
<html>
<head>
  <title>Daily Rust News</title>
  <style>
    body { margin: 0; padding: 20px; background: #ffffff; color: #111827; }
    header { padding: 16px; background: #0f172a; color: #f8fafc; }
    .grid { display: flex; flex-direction: column; gap: 18px; padding: 16px 0; }
    article { padding: 16px; background: #f1f5f9; display: flex; flex-direction: column; gap: 8px; }
    h2 { color: #1e3a8a; }
  </style>
</head>
<body>
  <header>
    <h1>Daily Rust Engineering</h1>
    <p>Systems, browsers, and Pure-Rust tooling coverage.</p>
  </header>
  <main class="grid">
    <article>
      <h2>Pure-Rust Layout Engine Reaches Milestone</h2>
      <p>Zero C++ dependencies with deterministic bounding boxes across desktop and mobile.</p>
      <a href="https://example.org/articles/layout">Read full article</a>
    </article>
    <article>
      <h2>AccessKit Desktop Accessibility Bridges</h2>
      <p>Native screen reader landmarks and focus rings integrated into egui chrome.</p>
      <a href="https://example.org/articles/a11y">Read full article</a>
    </article>
    <article>
      <h2>Headless Grounding for Autonomous Agents</h2>
      <p>Zero-token sleep and deterministic Set-of-Mark overlays for browser automation.</p>
      <a href="https://example.org/articles/agents">Read full article</a>
    </article>
  </main>
</body>
</html>"#;

const FIXTURE_VIDEO_CARD_GRID: &str = r#"<!doctype html>
<html>
<head>
  <title>PureTube Video Grid</title>
  <style>
    body { margin: 0; padding: 16px; background: #0b1120; color: #e2e8f0; }
    nav { display: flex; gap: 14px; padding: 12px; background: #1e293b; }
    .cards { display: flex; flex-direction: column; gap: 16px; padding-top: 16px; }
    .card { padding: 14px; background: #1e293b; display: flex; flex-direction: column; gap: 6px; }
    a { color: #38bdf8; }
  </style>
</head>
<body>
  <nav>
    <a href="https://example.org/feed">Home</a>
    <a href="https://example.org/trending">Trending</a>
    <a href="https://example.org/subscriptions">Subscriptions</a>
    <a href="https://example.org/library">Library</a>
  </nav>
  <main class="cards">
    <section class="card">
      <h2>Building a Pure-Rust Browser Engine</h2>
      <p>Systems Channel — 42K views</p>
      <a href="https://example.org/watch/1">Watch Video 1</a>
    </section>
    <section class="card">
      <h2>wgpu 30 + egui 0.38 Zero-Copy Compositing</h2>
      <p>Graphics Weekly — 18K views</p>
      <a href="https://example.org/watch/2">Watch Video 2</a>
    </section>
    <section class="card">
      <h2>Taint Firewalls and Safe AI Browsing</h2>
      <p>Security Deep Dive — 29K views</p>
      <a href="https://example.org/watch/3">Watch Video 3</a>
    </section>
  </main>
</body>
</html>"#;

const FIXTURE_DENSE_NAVBAR: &str = r#"<!doctype html>
<html>
<head>
  <title>Dense Portal Navbar</title>
  <style>
    body { margin: 0; padding: 16px; background: #f8fafc; color: #0f172a; }
    nav { display: flex; gap: 12px; padding: 12px; background: #1d4ed8; color: #ffffff; }
    nav a { color: #ffffff; }
    main { padding: 24px 12px; display: flex; flex-direction: column; gap: 12px; }
  </style>
</head>
<body>
  <nav>
    <a href="https://example.org/home">Home</a>
    <a href="https://example.org/docs">Docs</a>
    <a href="https://example.org/crates">Crates</a>
    <a href="https://example.org/learn">Learn</a>
    <a href="https://example.org/tools">Tools</a>
    <a href="https://example.org/blog">Blog</a>
    <a href="https://example.org/community">Community</a>
    <a href="https://example.org/status">Status</a>
  </nav>
  <main>
    <h1>Developer Documentation Portal</h1>
    <p>Browse API guides, architecture references, and release notes.</p>
    <button type="button">Get Started</button>
  </main>
</body>
</html>"#;

const FIXTURE_INTERACTIVE_FORM: &str = r#"<!doctype html>
<html>
<head>
  <title>Account Preferences Form</title>
  <style>
    body { margin: 0; padding: 24px; background: #f8fafc; color: #0f172a; }
    form { display: flex; flex-direction: column; gap: 14px; padding: 20px; background: #ffffff; }
    input { width: 320px; height: 34px; background: #f1f5f9; }
    button { width: 140px; height: 38px; background: #0f766e; color: #ffffff; }
  </style>
</head>
<body>
  <main>
    <h1>Workspace Settings</h1>
    <p>Configure your browser profile and privacy defaults.</p>
    <form>
      <input type="text" aria-label="Display Name" value="Ada Lovelace" />
      <input type="email" aria-label="Notification Email" value="ada@example.org" />
      <input type="checkbox" aria-label="Strict Privacy Mode" aria-checked="true" />
      <button type="submit">Save Preferences</button>
      <button type="button">Reset Defaults</button>
    </form>
  </main>
</body>
</html>"#;

const ALL_FIXTURES: &[(&str, &str, &str)] = &[
    (
        "search_homepage",
        "https://example.org/search",
        FIXTURE_SEARCH_HOMEPAGE,
    ),
    (
        "news_article_grid",
        "https://example.org/news",
        FIXTURE_NEWS_ARTICLE_GRID,
    ),
    (
        "video_card_grid",
        "https://example.org/videos",
        FIXTURE_VIDEO_CARD_GRID,
    ),
    (
        "dense_navbar",
        "https://example.org/portal",
        FIXTURE_DENSE_NAVBAR,
    ),
    (
        "interactive_form",
        "https://example.org/settings",
        FIXTURE_INTERACTIVE_FORM,
    ),
];

fn viewports() -> [(&'static str, ViewportSize); 4] {
    [
        ("1280x800", ViewportSize::new(1280, 800, 1.0)),
        ("1440x900", ViewportSize::new(1440, 900, 1.0)),
        ("800x600", ViewportSize::new(800, 600, 1.0)),
        ("480x800", ViewportSize::new(480, 800, 1.0)),
    ]
}

fn build_desktop_app(viewport: ViewportSize) -> BrowserApp {
    BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        },
        viewport,
    )
}

// ============================================================================
// 3. Self-Tests Proving Detector Catches Injected Overlap & Blank Frames
// ============================================================================

#[test]
fn self_test_engine_overlap_and_screenshot_detectors_catch_injected_faults() {
    let detector = LayoutOverlapDetector::default();
    let verifier = ScreenshotVerifier::default();

    let injected = vec![
        LabeledBox {
            id: 1,
            label: "Heading(Title)".to_owned(),
            bounds: LayoutBox::new(16.0, 20.0, 220.0, 32.0),
        },
        LabeledBox {
            id: 2,
            label: "Paragraph(Overlapping)".to_owned(),
            bounds: LayoutBox::new(40.0, 28.0, 260.0, 24.0),
        },
    ];
    let overlaps = detector.detect_overlaps(&injected);
    assert_eq!(overlaps.len(), 1);
    assert!(overlaps[0].overlap_area > 100.0);

    let blank = vec![255u8; 100 * 100 * 4];
    assert!(matches!(
        verifier.verify_rgba(100, 100, &blank),
        Err(FrameError::SolidColorFrame { distinct_colors: 1 })
    ));
    assert_eq!(
        verifier.verify_png(b"corrupt"),
        Err(FrameError::InvalidPngHeader)
    );
}

// ============================================================================
// 4. Real PureRustWebEngine + BrowserApp Visual & Bounding-Box E2E Suite
// ============================================================================

#[test]
fn real_pure_rust_engine_renders_all_five_fixtures_non_blank_across_all_viewports() {
    let verifier = ScreenshotVerifier::default();

    for (vp_label, vp) in viewports() {
        let mut app = build_desktop_app(vp);
        app.handle_viewport_resize(vp, SafeAreaInsets::default());

        for &(fixture_name, url, html) in ALL_FIXTURES {
            app.orchestrator_mut().engine_mut().load_html(url, html);
            app.sync_viewport_accessibility();

            // 1. Real semantic graph must have populated nodes and bounding boxes.
            let graph = app.web_engine().extract_semantic_graph();
            let content_boxes = LayoutOverlapDetector::extract_content_boxes(&graph);
            assert!(
                content_boxes.len() >= 3,
                "{fixture_name} @ {vp_label}: expected >=3 laid-out content boxes, got {}",
                content_boxes.len()
            );

            // 2. Projected ViewportAccessibilitySubtree must be mounted in BrowserApp UI shell.
            let subtree = app
                .ui()
                .viewport_accessibility()
                .expect("viewport accessibility subtree must be mounted");
            assert!(
                !subtree.nodes.is_empty(),
                "{fixture_name} @ {vp_label}: projected accessibility subtree is empty"
            );

            // 3. Real CPU RGBA framebuffer must match viewport dimensions and be non-blank.
            let (rgba_w, rgba_h, rgba) = app.web_engine().render_viewport_rgba(false);
            assert_eq!(
                (rgba_w, rgba_h),
                (vp.width, vp.height),
                "{fixture_name} @ {vp_label}: RGBA dimensions mismatch"
            );
            let stats = verifier
                .verify_rgba(rgba_w, rgba_h, &rgba)
                .unwrap_or_else(|err| {
                    panic!("{fixture_name} @ {vp_label}: RGBA verification failed: {err:?}")
                });
            assert!(
                stats.distinct_colors >= 2,
                "{fixture_name} @ {vp_label}: expected painted contrast, stats={stats:?}"
            );

            // 4. Real PNG screenshot must have a valid PNG header matching viewport dimensions.
            let png_frame = app
                .web_engine()
                .render_viewport_png(false)
                .expect("render_viewport_png should succeed");
            let (png_w, png_h) = verifier
                .verify_png(&png_frame.png_bytes)
                .expect("PNG header must be valid");
            assert_eq!((png_w, png_h), (vp.width, vp.height));

            // Save desktop 1280x800 screenshots if RUST_BROWSER_E2E_SCREENSHOT_DIR is set.
            if vp_label == "1280x800" {
                maybe_save_screenshot(&format!("{fixture_name}_{vp_label}"), &png_frame.png_bytes);
            }
        }
    }
}

#[test]
#[ignore = "Priority #3 bug: PureRustWebEngine layout produces overlapping text/element bounding boxes on multi-section HTML/CSS fixtures"]
fn priority3_repro_zero_content_bounding_box_overlaps_across_all_fixtures_and_viewports() {
    let detector = LayoutOverlapDetector::default();
    let mut all_failures = Vec::new();

    for (vp_label, vp) in viewports() {
        let mut app = build_desktop_app(vp);
        app.handle_viewport_resize(vp, SafeAreaInsets::default());

        for &(fixture_name, url, html) in ALL_FIXTURES {
            app.orchestrator_mut().engine_mut().load_html(url, html);
            let graph = app.web_engine().extract_semantic_graph();
            let boxes = LayoutOverlapDetector::extract_content_boxes(&graph);
            let overlaps = detector.detect_overlaps(&boxes);
            if !overlaps.is_empty() {
                all_failures.push(format!(
                    "{fixture_name} @ {vp_label}: {} overlap(s): {overlaps:#?}",
                    overlaps.len()
                ));
            }
        }
    }

    assert!(
        all_failures.is_empty(),
        "Layout overlap violations detected:\n{}",
        all_failures.join("\n")
    );
}

// ============================================================================
// 5. Real `WgpuEguiUiHost` + `PureRustWebEngine` Combined Frame Presentation
// ============================================================================

#[cfg(feature = "gui-wgpu")]
#[test]
fn real_engine_rgba_frame_presents_into_wgpu_egui_host_and_renders_chrome() {
    use browser_app::desktop_host::{drain_bridge_commands, present_active_page_frame};
    use browser_ui::{WgpuEguiUiHost, WgpuHostConfig};

    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = build_desktop_app(vp);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
        initial_viewport: vp,
        ..WgpuHostConfig::default()
    });
    let _ = drain_bridge_commands(&mut app, &mut host);

    app.orchestrator_mut()
        .engine_mut()
        .load_html("https://example.org/news", FIXTURE_NEWS_ARTICLE_GRID);
    app.sync_viewport_accessibility();

    present_active_page_frame(&app, &mut host)
        .expect("real engine RGBA frame should present into WgpuEguiUiHost");
    assert_eq!(host.presented_frames(), 1);

    let (mut out, res) = host.render_chrome_frame(app.ui_mut(), Default::default());
    out.textures_delta.clear();
    assert!(!out.shapes.is_empty());
    let vp_rect = res
        .viewport_rect_points
        .expect("central viewport rect must be reported");
    assert!(vp_rect[2] > 200.0 && vp_rect[3] > 200.0);
}

// ============================================================================
// 6. Real Local `TcpListener` HTTP Fixture Server (`#[cfg(feature = "net")]`)
// ============================================================================

#[cfg(feature = "net")]
#[test]
fn real_local_tcp_listener_http_fixtures_load_render_and_verify_end_to_end() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    use browser_core::NavigationPolicy;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local HTTP fixture server");
    let addr = listener.local_addr().expect("resolve local addr");
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);

    // Serve fixture routes (and any subresource/favicon requests) until the test signals stop.
    let server = thread::spawn(move || {
        while !server_stop.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            if server_stop.load(Ordering::Relaxed) {
                break;
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_buf = [0u8; 2048];
            let n = stream.read(&mut req_buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");

            let body = match path {
                "/search" => FIXTURE_SEARCH_HOMEPAGE,
                "/news" => FIXTURE_NEWS_ARTICLE_GRID,
                "/videos" => FIXTURE_VIDEO_CARD_GRID,
                "/portal" => FIXTURE_DENSE_NAVBAR,
                "/settings" => FIXTURE_INTERACTIVE_FORM,
                _ => "<html><body><h1>Not Found</h1></body></html>",
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    // Allow loopback HTTP strictly for this local test fixture server.
    let nav_policy = NavigationPolicy {
        block_private_networks: false,
        ..NavigationPolicy::default()
    };
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        navigation: nav_policy,
        ..BrowserConfig::default()
    };
    let vp = ViewportSize::new(1280, 800, 1.0);
    let mut app = BrowserApp::new(AppHostTarget::Desktop, config, vp).with_live_http_fetcher();
    let verifier = ScreenshotVerifier::default();

    for (fixture_name, route) in [
        ("search_homepage", "/search"),
        ("news_article_grid", "/news"),
        ("video_card_grid", "/videos"),
        ("dense_navbar", "/portal"),
        ("interactive_form", "/settings"),
    ] {
        let url = format!("http://{addr}{route}");
        let committed = app
            .navigate_active_tab(&url)
            .unwrap_or_else(|err| panic!("failed to navigate to local fixture {url}: {err}"));
        assert_eq!(committed, url);

        let graph = app.web_engine().extract_semantic_graph();
        let boxes = LayoutOverlapDetector::extract_content_boxes(&graph);
        assert!(
            boxes.len() >= 3,
            "{fixture_name} over HTTP: expected >=3 content boxes, got {}",
            boxes.len()
        );

        let (w, h, rgba) = app.web_engine().render_viewport_rgba(false);
        verifier
            .verify_rgba(w, h, &rgba)
            .unwrap_or_else(|err| panic!("{fixture_name} over HTTP: RGBA failed: {err:?}"));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(addr);
    server
        .join()
        .expect("local HTTP fixture server thread should exit cleanly");
}
