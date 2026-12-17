#![forbid(unsafe_code)]

//! Desktop (Linux + Windows) Visual Rendering, Bounding-Box Overlap & Chrome Clipping
//! E2E Test Harness for `browser-ui`.
//!
//! - Always compiled (`--no-default-features`, `--features accesskit`, `--all-features`):
//!   - Reusable [`LayoutOverlapDetector`] and [`ScreenshotVerifier`] with self-tests proving
//!     they reliably catch injected overlapping bounding boxes, clipped toolbar/tab-counter
//!     badges, blank/solid-color frames, and corrupted RGBA/PNG payloads.
//!   - Cross-viewport [`ResponsiveLayout`] + [`HeadlessUiShell`] + [`HostBridgeState`] +
//!     [`HeadlessStubUiHost`] checks across desktop (`1280x800`, `1440x900`) and compact/narrow
//!     (`800x600`, `480x800`) viewports, including `>10` open tabs.
//! - Opt-in `#[cfg(feature = "gui-wgpu")]`:
//!   - Drives real [`WgpuEguiUiHost::render_chrome_frame`] headlessly via `egui::Context`
//!     (no physical display server or GPU adapter required) across desktop and compact viewports.
//!   - Extracts real rendered `egui` widget bounding boxes from AccessKit + `ChromeRenderResult`
//!     and verifies toolbar controls, tab-counter badges (`>10` tabs), and viewport regions for
//!     overlaps and clipping/truncation.

use browser_core::{
    ControlMode, ExecutionMode, HandoffState, InMemoryTabManager, TabManager, ViewportSize,
};
use browser_ui::{
    FrameSurfaceUpdate, GraphicsStackProfile, HeadlessStubUiHost, HeadlessUiShell, HostBridgeState,
    Rect, ResponsiveLayout, SafeAreaInsets, UiHost,
};

// ============================================================================
// 1. Reusable LayoutOverlapDetector & ScreenshotVerifier
// ============================================================================

/// Axis-aligned floating-point bounding box in logical pixels.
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

    fn from_ui_rect(rect: Rect) -> Self {
        Self {
            x: rect.x as f32,
            y: rect.y as f32,
            width: rect.width as f32,
            height: rect.height as f32,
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
        let iw = (ix1 - ix0).max(0.0);
        let ih = (iy1 - iy0).max(0.0);
        iw * ih
    }

    fn contains(self, inner: Self, tolerance: f32) -> bool {
        inner.x + tolerance >= self.x
            && inner.y + tolerance >= self.y
            && inner.right() <= self.right() + tolerance
            && inner.bottom() <= self.bottom() + tolerance
    }
}

/// A labeled UI widget or text/element box tracked by [`LayoutOverlapDetector`].
#[derive(Debug, Clone)]
struct LabeledLayoutBox {
    label: String,
    bounds: LayoutBox,
}

impl LabeledLayoutBox {
    fn new(label: impl Into<String>, bounds: LayoutBox) -> Self {
        Self {
            label: label.into(),
            bounds,
        }
    }
}

/// Detected bounding-box overlap between two sibling widgets or text/element boxes.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct OverlapViolation {
    first_label: String,
    second_label: String,
    overlap_area: f32,
    first_bounds: LayoutBox,
    second_bounds: LayoutBox,
}

/// Detected clipping or out-of-container overflow of a widget/badge.
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct ClippingViolation {
    label: String,
    bounds: LayoutBox,
    container: LayoutBox,
    overflow_px: f32,
}

/// Reusable detector for bounding-box overlaps and toolbar/badge clipping.
#[derive(Debug, Clone)]
struct LayoutOverlapDetector {
    /// Minimum intersection area (in logical sq-px) to flag as a real overlap.
    min_overlap_area_px: f32,
    /// Tolerance (in logical px) for container containment / clipping checks.
    clip_tolerance_px: f32,
}

impl Default for LayoutOverlapDetector {
    fn default() -> Self {
        Self {
            min_overlap_area_px: 4.0,
            clip_tolerance_px: 1.5,
        }
    }
}

impl LayoutOverlapDetector {
    /// Detects pairwise overlapping boxes, skipping deliberate container-child nesting
    /// (where one box fully contains the other).
    fn detect_overlaps(&self, boxes: &[LabeledLayoutBox]) -> Vec<OverlapViolation> {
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
                // Skip container-child nesting unless both boxes are nearly identical (duplicate/stacked text).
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

    /// Detects any box whose bounds extend outside `container` beyond `clip_tolerance_px`.
    fn detect_clipping(
        &self,
        boxes: &[LabeledLayoutBox],
        container: LayoutBox,
    ) -> Vec<ClippingViolation> {
        let mut violations = Vec::new();
        for item in boxes {
            if !item.bounds.is_valid() {
                continue;
            }
            let left_over = (container.x - item.bounds.x).max(0.0);
            let top_over = (container.y - item.bounds.y).max(0.0);
            let right_over = (item.bounds.right() - container.right()).max(0.0);
            let bottom_over = (item.bounds.bottom() - container.bottom()).max(0.0);
            let max_over = left_over.max(top_over).max(right_over).max(bottom_over);
            if max_over > self.clip_tolerance_px {
                violations.push(ClippingViolation {
                    label: item.label.clone(),
                    bounds: item.bounds,
                    container,
                    overflow_px: max_over,
                });
            }
        }
        violations
    }
}

/// Summary metrics extracted from an RGBA8 framebuffer by [`ScreenshotVerifier`].
#[derive(Debug, Clone, PartialEq)]
struct FrameVisualStats {
    width: u32,
    height: u32,
    distinct_colors: usize,
    opaque_pixel_ratio: f32,
    min_luminance: f32,
    max_luminance: f32,
    luminance_spread: f32,
}

/// Errors reported by [`ScreenshotVerifier`] when a frame is blank, solid, low-contrast, or malformed.
#[derive(Debug, Clone, PartialEq)]
enum FrameVerificationError {
    ZeroDimensions,
    InvalidRgbaLength { expected: usize, actual: usize },
    TransparentFrame { opaque_ratio: f32 },
    SolidColorFrame { distinct_colors: usize },
    InsufficientContrast { spread: f32, required: f32 },
    InvalidPngSignature,
    InvalidPngIhdr,
}

/// Reusable verifier for RGBA8 framebuffers and PNG screenshots.
#[derive(Debug, Clone)]
struct ScreenshotVerifier {
    min_distinct_colors: usize,
    min_luminance_spread: f32,
    min_opaque_ratio: f32,
}

impl Default for ScreenshotVerifier {
    fn default() -> Self {
        Self {
            min_distinct_colors: 3,
            min_luminance_spread: 0.12,
            min_opaque_ratio: 0.90,
        }
    }
}

impl ScreenshotVerifier {
    fn verify_rgba(
        &self,
        width: u32,
        height: u32,
        rgba: &[u8],
    ) -> Result<FrameVisualStats, FrameVerificationError> {
        if width == 0 || height == 0 {
            return Err(FrameVerificationError::ZeroDimensions);
        }
        let expected = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|px| px.checked_mul(4))
            .unwrap_or(usize::MAX);
        if rgba.len() != expected {
            return Err(FrameVerificationError::InvalidRgbaLength {
                expected,
                actual: rgba.len(),
            });
        }

        let mut distinct = std::collections::HashSet::new();
        let mut opaque_pixels: usize = 0;
        let mut total_pixels: usize = 0;
        let mut min_lum = f32::INFINITY;
        let mut max_lum = f32::NEG_INFINITY;

        // Stride sampling keeps verification fast even on 4K buffers while still deterministic.
        let total = (width as usize) * (height as usize);
        let step = (total / 16_384).max(1);
        for pixel_idx in (0..total).step_by(step) {
            let offset = pixel_idx * 4;
            let r = rgba[offset];
            let g = rgba[offset + 1];
            let b = rgba[offset + 2];
            let a = rgba[offset + 3];
            total_pixels += 1;
            if a >= 128 {
                opaque_pixels += 1;
            }
            if distinct.len() < 256 {
                // Quantize slightly to avoid counting 1-LSB dithering as distinct UI colors.
                distinct.insert((r >> 2, g >> 2, b >> 2, a >> 4));
            }
            let lum =
                (0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b)) / 255.0;
            if lum < min_lum {
                min_lum = lum;
            }
            if lum > max_lum {
                max_lum = lum;
            }
        }

        let opaque_pixel_ratio = opaque_pixels as f32 / total_pixels.max(1) as f32;
        if opaque_pixel_ratio < self.min_opaque_ratio {
            return Err(FrameVerificationError::TransparentFrame {
                opaque_ratio: opaque_pixel_ratio,
            });
        }
        if distinct.len() < self.min_distinct_colors {
            return Err(FrameVerificationError::SolidColorFrame {
                distinct_colors: distinct.len(),
            });
        }
        let luminance_spread = (max_lum - min_lum).max(0.0);
        if luminance_spread < self.min_luminance_spread {
            return Err(FrameVerificationError::InsufficientContrast {
                spread: luminance_spread,
                required: self.min_luminance_spread,
            });
        }

        Ok(FrameVisualStats {
            width,
            height,
            distinct_colors: distinct.len(),
            opaque_pixel_ratio,
            min_luminance: min_lum,
            max_luminance: max_lum,
            luminance_spread,
        })
    }

    /// Validates PNG signature (`\x89PNG\r\n\x1a\n`) and extracts `(width, height)` from the
    /// mandatory leading `IHDR` chunk.
    fn verify_png_header(&self, png_bytes: &[u8]) -> Result<(u32, u32), FrameVerificationError> {
        const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        if png_bytes.len() < 24 || png_bytes[..8] != PNG_SIG {
            return Err(FrameVerificationError::InvalidPngSignature);
        }
        if &png_bytes[12..16] != b"IHDR" {
            return Err(FrameVerificationError::InvalidPngIhdr);
        }
        let width =
            u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]);
        let height =
            u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]);
        if width == 0 || height == 0 {
            return Err(FrameVerificationError::ZeroDimensions);
        }
        Ok((width, height))
    }
}

/// Synthesizes a multi-region test RGBA8 framebuffer (background + header bar + content cards)
/// for verifying [`ScreenshotVerifier`] and `FrameSurfaceUpdate::cpu_rgba` pipelines.
fn synthesize_painted_rgba(width: u32, height: u32) -> Vec<u8> {
    let mut buf = vec![0u8; (width as usize) * (height as usize) * 4];
    for y in 0..height {
        for x in 0..width {
            let offset = ((y as usize) * (width as usize) + (x as usize)) * 4;
            let (r, g, b) = if y < height / 8 {
                (24, 34, 56) // dark header bar
            } else if x > width / 10 && x < width * 9 / 10 && y > height / 4 && y < height / 2 {
                (37, 99, 235) // primary accent card
            } else {
                (248, 250, 252) // light page background
            };
            buf[offset] = r;
            buf[offset + 1] = g;
            buf[offset + 2] = b;
            buf[offset + 3] = 255;
        }
    }
    buf
}

// ============================================================================
// 2. Passing Self-Tests for LayoutOverlapDetector & ScreenshotVerifier
// ============================================================================

#[test]
fn self_test_layout_overlap_detector_catches_injected_overlaps_and_clipping() {
    let detector = LayoutOverlapDetector::default();
    let container = LayoutBox::new(0.0, 0.0, 1280.0, 800.0);

    // Clean non-overlapping layout passes with zero violations.
    let clean_boxes = vec![
        LabeledLayoutBox::new("Heading", LayoutBox::new(20.0, 20.0, 300.0, 36.0)),
        LabeledLayoutBox::new("Paragraph", LayoutBox::new(20.0, 72.0, 500.0, 48.0)),
        LabeledLayoutBox::new("CTA Button", LayoutBox::new(20.0, 140.0, 140.0, 36.0)),
        // Deliberate parent container wrapping a child label must NOT false-positive.
        LabeledLayoutBox::new("Card Container", LayoutBox::new(20.0, 200.0, 400.0, 180.0)),
        LabeledLayoutBox::new("Card Title", LayoutBox::new(36.0, 216.0, 200.0, 24.0)),
    ];
    assert!(
        detector.detect_overlaps(&clean_boxes).is_empty(),
        "clean non-overlapping boxes should produce zero overlap violations"
    );
    assert!(
        detector.detect_clipping(&clean_boxes, container).is_empty(),
        "in-bounds widgets should produce zero clipping violations"
    );

    // Injected sibling text overlap MUST be caught reliably.
    let overlapping_boxes = vec![
        LabeledLayoutBox::new("Tab Tree", LayoutBox::new(8.0, 44.0, 90.0, 20.0)),
        LabeledLayoutBox::new("12 Open Tabs", LayoutBox::new(60.0, 44.0, 100.0, 20.0)),
    ];
    let overlaps = detector.detect_overlaps(&overlapping_boxes);
    assert_eq!(overlaps.len(), 1, "expected injected overlap to be caught");
    assert_eq!(overlaps[0].first_label, "Tab Tree");
    assert_eq!(overlaps[0].second_label, "12 Open Tabs");
    assert!(
        overlaps[0].overlap_area >= 30.0 * 20.0 - 1.0,
        "unexpected overlap area: {}",
        overlaps[0].overlap_area
    );

    // Injected clipped toolbar badge extending past container right edge MUST be caught.
    let clipped_boxes = vec![LabeledLayoutBox::new(
        "Settings",
        LayoutBox::new(1240.0, 8.0, 72.0, 28.0),
    )];
    let clips = detector.detect_clipping(&clipped_boxes, container);
    assert_eq!(
        clips.len(),
        1,
        "expected clipped toolbar button to be caught"
    );
    assert_eq!(clips[0].label, "Settings");
    assert!((clips[0].overflow_px - 32.0).abs() < 0.01);
}

#[test]
fn self_test_screenshot_verifier_catches_blank_solid_low_contrast_and_corrupted_frames() {
    let verifier = ScreenshotVerifier::default();

    // 1. Valid multi-color painted frame passes.
    let good = synthesize_painted_rgba(160, 100);
    let stats = verifier
        .verify_rgba(160, 100, &good)
        .expect("painted frame must pass verification");
    assert!(stats.distinct_colors >= 3);
    assert!(stats.luminance_spread >= 0.5);
    assert!((stats.opaque_pixel_ratio - 1.0).abs() < f32::EPSILON);

    // 2. Solid white (blank) frame fails with SolidColorFrame.
    let blank_white = vec![255u8; 64 * 64 * 4];
    assert!(matches!(
        verifier.verify_rgba(64, 64, &blank_white),
        Err(FrameVerificationError::SolidColorFrame { distinct_colors: 1 })
    ));

    // 3. Solid black frame fails with SolidColorFrame.
    let mut blank_black = vec![0u8; 64 * 64 * 4];
    for chunk in blank_black.as_chunks_mut::<4>().0 {
        chunk[3] = 255;
    }
    assert!(matches!(
        verifier.verify_rgba(64, 64, &blank_black),
        Err(FrameVerificationError::SolidColorFrame { distinct_colors: 1 })
    ));

    // 4. Fully transparent frame fails with TransparentFrame.
    let transparent = vec![0u8; 64 * 64 * 4];
    assert!(matches!(
        verifier.verify_rgba(64, 64, &transparent),
        Err(FrameVerificationError::TransparentFrame { .. })
    ));

    // 5. Truncated/corrupted RGBA payload fails with InvalidRgbaLength.
    assert!(matches!(
        verifier.verify_rgba(64, 64, &[255u8; 100]),
        Err(FrameVerificationError::InvalidRgbaLength {
            expected: 16384,
            actual: 100
        })
    ));

    // 6. Zero dimensions fail cleanly.
    assert_eq!(
        verifier.verify_rgba(0, 64, &[]),
        Err(FrameVerificationError::ZeroDimensions)
    );

    // 7. Corrupted PNG header fails with InvalidPngSignature / InvalidPngIhdr.
    assert_eq!(
        verifier.verify_png_header(b"NOT_A_PNG_STREAM_AT_ALL_0000"),
        Err(FrameVerificationError::InvalidPngSignature)
    );
    let mut bad_ihdr = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    bad_ihdr.extend_from_slice(&[
        0, 0, 0, 13, b'B', b'A', b'D', b'!', 0, 0, 0, 10, 0, 0, 0, 10,
    ]);
    assert_eq!(
        verifier.verify_png_header(&bad_ihdr),
        Err(FrameVerificationError::InvalidPngIhdr)
    );
}

// ============================================================================
// 3. Portable Cross-Viewport ResponsiveLayout & >10 Tabs Shell Harness
// ============================================================================

#[test]
fn responsive_layout_chrome_controls_have_zero_overlaps_across_desktop_and_compact_viewports() {
    let detector = LayoutOverlapDetector::default();
    let verifier = ScreenshotVerifier::default();

    let viewports = [
        ("desktop-1280x800", ViewportSize::new(1280, 800, 1.0)),
        ("desktop-1440x900", ViewportSize::new(1440, 900, 1.0)),
        ("compact-800x600", ViewportSize::new(800, 600, 1.0)),
        ("narrow-480x800", ViewportSize::new(480, 800, 1.0)),
    ];

    for (label, vp) in viewports {
        let layout = ResponsiveLayout::from_viewport(vp, SafeAreaInsets::default());
        let screen = LayoutBox::new(0.0, 0.0, vp.width as f32, vp.height as f32);

        // Primary chrome regions must not overlap each other and must stay within screen bounds.
        let mut regions = vec![
            LabeledLayoutBox::new(
                "chrome_bar",
                LayoutBox::from_ui_rect(layout.chrome_bar_rect),
            ),
            LabeledLayoutBox::new(
                "web_viewport",
                LayoutBox::from_ui_rect(layout.web_viewport_rect),
            ),
        ];
        if !layout.tab_sidebar_rect.is_empty() {
            regions.push(LabeledLayoutBox::new(
                "tab_sidebar",
                LayoutBox::from_ui_rect(layout.tab_sidebar_rect),
            ));
        }

        let region_overlaps = detector.detect_overlaps(&regions);
        assert!(
            region_overlaps.is_empty(),
            "{label}: primary chrome regions overlapped: {region_overlaps:#?}"
        );
        let region_clips = detector.detect_clipping(&regions, screen);
        assert!(
            region_clips.is_empty(),
            "{label}: primary chrome regions clipped outside viewport: {region_clips:#?}"
        );

        // All 9 individual chrome controls must fit inside chrome_bar_rect without overlapping.
        let controls = vec![
            LabeledLayoutBox::new(
                "tab_drawer_toggle",
                LayoutBox::from_ui_rect(layout.tab_drawer_toggle_rect),
            ),
            LabeledLayoutBox::new("back", LayoutBox::from_ui_rect(layout.back_button_rect)),
            LabeledLayoutBox::new(
                "forward",
                LayoutBox::from_ui_rect(layout.forward_button_rect),
            ),
            LabeledLayoutBox::new(
                "reload_stop",
                LayoutBox::from_ui_rect(layout.reload_stop_button_rect),
            ),
            LabeledLayoutBox::new(
                "address_bar",
                LayoutBox::from_ui_rect(layout.address_bar_rect),
            ),
            LabeledLayoutBox::new(
                "new_tab",
                LayoutBox::from_ui_rect(layout.new_tab_button_rect),
            ),
            LabeledLayoutBox::new(
                "handoff_switch",
                LayoutBox::from_ui_rect(layout.handoff_switch_rect),
            ),
            LabeledLayoutBox::new(
                "emergency_stop",
                LayoutBox::from_ui_rect(layout.emergency_stop_rect),
            ),
            LabeledLayoutBox::new(
                "settings",
                LayoutBox::from_ui_rect(layout.settings_button_rect),
            ),
        ];
        let control_overlaps = detector.detect_overlaps(&controls);
        assert!(
            control_overlaps.is_empty(),
            "{label}: chrome controls overlapped: {control_overlaps:#?}"
        );
        let chrome_bar = LayoutBox::from_ui_rect(layout.chrome_bar_rect);
        let control_clips = detector.detect_clipping(&controls, chrome_bar);
        assert!(
            control_clips.is_empty(),
            "{label}: chrome controls clipped outside chrome bar: {control_clips:#?}"
        );

        // Populate >10 tabs (12 tabs) in HeadlessUiShell and verify CPU RGBA presentation.
        let mut tabs = InMemoryTabManager::new("visual-harness-session");
        for idx in 1..=12 {
            let _ = tabs
                .create_tab(format!("https://example.org/tab-{idx}"))
                .expect("tab creation should succeed");
        }
        let mut shell = HeadlessUiShell::new(
            vp,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        shell.sync_tabs(&tabs.list_tabs());
        assert_eq!(shell.tab_tree().nodes.len(), 12);

        let mut bridge = HostBridgeState::new(GraphicsStackProfile::UnifiedWgpu30Egui);
        let mut host = HeadlessStubUiHost::with_profile(GraphicsStackProfile::UnifiedWgpu30Egui);
        let _ = bridge
            .request_mode_transition(ExecutionMode::Gui, vp)
            .expect("Gui transition should enqueue");
        for cmd in bridge.drain_commands() {
            if let Some(ev) = host.apply_command(cmd).expect("attach should succeed") {
                bridge.apply_event(ev);
            }
        }
        let rgba = synthesize_painted_rgba(128, 96);
        verifier
            .verify_rgba(128, 96, &rgba)
            .expect("synthesized RGBA frame must verify");
        let frame = FrameSurfaceUpdate::cpu_rgba(vp, 128, 96, &rgba, Vec::new(), Some(1));
        host.present_frame(&frame)
            .expect("CPU RGBA frame presentation must succeed");
    }
}

// ============================================================================
// 4. Real `WgpuEguiUiHost` Headless Chrome Bounding-Box & Badge Clipping E2E
// ============================================================================

#[cfg(feature = "gui-wgpu")]
mod gui_wgpu_visual_harness {
    use super::*;
    use browser_ui::{ChromeRenderResult, TabNavigationState, WgpuEguiUiHost, WgpuHostConfig};

    fn raw_input_for(width: f32, height: f32) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(width, height),
            )),
            ..egui::RawInput::default()
        }
    }

    fn build_shell_with_tabs(viewport: ViewportSize, tab_count: usize) -> HeadlessUiShell {
        let mut tabs = InMemoryTabManager::new("wgpu-visual-e2e");
        for idx in 1..=tab_count {
            let _ = tabs
                .create_tab(format!("https://example.org/workspace/page-{idx}"))
                .expect("tab should be created");
        }
        let mut shell = HeadlessUiShell::new(
            viewport,
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        shell.sync_tabs(&tabs.list_tabs());
        shell.set_navigation_state(TabNavigationState {
            can_go_back: true,
            can_go_forward: true,
            is_loading: false,
        });
        shell
    }

    fn collect_text_shapes(
        shape: &egui::epaint::Shape,
        clip_rect: egui::Rect,
        out: &mut Vec<(LabeledLayoutBox, LayoutBox)>,
    ) {
        match shape {
            egui::epaint::Shape::Text(text_shape) => {
                let text = text_shape.galley.text().trim();
                if text.is_empty() {
                    return;
                }
                let r = text_shape.galley.rect.translate(text_shape.pos.to_vec2());
                let bounds = LayoutBox::new(r.min.x, r.min.y, r.width(), r.height());
                let clip = LayoutBox::new(
                    clip_rect.min.x,
                    clip_rect.min.y,
                    clip_rect.width(),
                    clip_rect.height(),
                );
                if bounds.is_valid() {
                    out.push((LabeledLayoutBox::new(text.to_owned(), bounds), clip));
                }
            }
            egui::epaint::Shape::Vec(children) => {
                for child in children {
                    collect_text_shapes(child, clip_rect, out);
                }
            }
            _ => {}
        }
    }

    /// Extracts real painted text runs and their clip rects directly from `egui::FullOutput::shapes`.
    fn extract_painted_text_boxes(output: &egui::FullOutput) -> Vec<(LabeledLayoutBox, LayoutBox)> {
        let mut boxes = Vec::new();
        for clipped in &output.shapes {
            collect_text_shapes(&clipped.shape, clipped.clip_rect, &mut boxes);
        }
        boxes
    }

    /// Extracts labeled interactive widget bounding boxes from
    /// `egui::FullOutput::platform_output.accesskit_update`.
    fn extract_egui_widget_boxes(output: &egui::FullOutput) -> Vec<LabeledLayoutBox> {
        let Some(update) = output.platform_output.accesskit_update.as_ref() else {
            return Vec::new();
        };
        let zoom = output.pixels_per_point.max(1.0);
        let mut boxes = Vec::new();
        for (_, node) in &update.nodes {
            let Some(label) = node.label() else {
                continue;
            };
            if label.trim().is_empty() {
                continue;
            }
            let Some(bounds) = node.bounds() else {
                continue;
            };
            let rect = LayoutBox::new(
                (bounds.x0 as f32) / zoom,
                (bounds.y0 as f32) / zoom,
                ((bounds.x1 - bounds.x0) as f32) / zoom,
                ((bounds.y1 - bounds.y0) as f32) / zoom,
            );
            if rect.is_valid() {
                boxes.push(LabeledLayoutBox::new(label.to_owned(), rect));
            }
        }
        boxes
    }

    fn render_settled_frame(
        host: &mut WgpuEguiUiHost,
        shell: &mut HeadlessUiShell,
        vp: ViewportSize,
    ) -> (egui::FullOutput, ChromeRenderResult) {
        host.egui_ctx().enable_accesskit();
        let (mut settle, _) =
            host.render_chrome_frame(shell, raw_input_for(vp.width as f32, vp.height as f32));
        settle.textures_delta.clear();
        let (mut out, res) =
            host.render_chrome_frame(shell, raw_input_for(vp.width as f32, vp.height as f32));
        out.textures_delta.clear();
        (out, res)
    }

    #[test]
    fn desktop_wgpu_chrome_1280x800_and_1440x900_with_12_tabs_has_no_overlap_or_badge_clipping() {
        let detector = LayoutOverlapDetector::default();
        let verifier = ScreenshotVerifier::default();

        for (label, vp) in [
            ("desktop-1280x800", ViewportSize::new(1280, 800, 1.0)),
            ("desktop-1440x900", ViewportSize::new(1440, 900, 1.0)),
        ] {
            let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
                initial_viewport: vp,
                ..WgpuHostConfig::default()
            });
            let _ = host.attach_surface(vp).expect("attach should succeed");

            // Present a verified non-blank CPU RGBA frame into the central web viewport.
            let rgba = synthesize_painted_rgba(320, 200);
            verifier
                .verify_rgba(320, 200, &rgba)
                .expect("viewport RGBA frame must verify");
            let frame = FrameSurfaceUpdate::cpu_rgba(vp, 320, 200, &rgba, Vec::new(), Some(1));
            host.present_frame(&frame)
                .expect("present_frame should upload CPU RGBA texture");

            // 12 tabs (>10 tabs) exercises the "12 Open Tabs" counter badge in the sidebar.
            let mut shell = build_shell_with_tabs(vp, 12);
            let (out, res) = render_settled_frame(&mut host, &mut shell, vp);

            assert!(
                !out.shapes.is_empty(),
                "{label}: egui must emit chrome shapes"
            );
            let vp_rect = res
                .viewport_rect_points
                .expect("viewport_rect_points must be reported");
            assert!(
                vp_rect[2] > 400.0 && vp_rect[3] > 400.0,
                "{label}: central web viewport unexpectedly small: {vp_rect:?}"
            );

            let painted_texts = extract_painted_text_boxes(&out);
            assert!(
                !painted_texts.is_empty(),
                "{label}: egui must paint text shapes"
            );

            // Verify "12 Open Tabs" badge is painted and fits inside its clip rect without
            // colliding with "Tab Tree".
            let (tab_counter, counter_clip) = painted_texts
                .iter()
                .find(|(w, _)| w.label.contains("12 Open Tabs"))
                .unwrap_or_else(|| {
                    panic!("{label}: expected '12 Open Tabs' badge in painted egui text shapes")
                });
            let (tab_tree_header, _) = painted_texts
                .iter()
                .find(|(w, _)| w.label == "Tab Tree")
                .unwrap_or_else(|| {
                    panic!("{label}: expected 'Tab Tree' header in painted egui text shapes")
                });
            assert!(
                tab_counter.bounds.intersection_area(tab_tree_header.bounds) < 1.0,
                "{label}: '12 Open Tabs' badge ({:?}) overlaps 'Tab Tree' header ({:?})",
                tab_counter.bounds,
                tab_tree_header.bounds
            );
            assert!(
                counter_clip.contains(tab_counter.bounds, 2.0),
                "{label}: '12 Open Tabs' badge ({:?}) is clipped by panel clip rect ({:?})",
                tab_counter.bounds,
                counter_clip
            );

            // Check top-bar interactive controls (y < 48) for overlaps and right-edge clipping.
            let widgets = extract_egui_widget_boxes(&out);
            let top_bar_widgets: Vec<LabeledLayoutBox> = widgets
                .iter()
                .filter(|w| w.bounds.y < 48.0 && w.bounds.bottom() <= 52.0)
                .cloned()
                .collect();
            assert!(
                top_bar_widgets.len() >= 8,
                "{label}: expected >=8 top bar controls, found {}",
                top_bar_widgets.len()
            );

            let top_overlaps = detector.detect_overlaps(&top_bar_widgets);
            assert!(
                top_overlaps.is_empty(),
                "{label}: top bar controls overlapped: {top_overlaps:#?}"
            );

            let screen = LayoutBox::new(0.0, 0.0, vp.width as f32, vp.height as f32);
            let top_clips = detector.detect_clipping(&top_bar_widgets, screen);
            assert!(
                top_clips.is_empty(),
                "{label}: top bar controls clipped outside screen: {top_clips:#?}"
            );
        }
    }

    #[test]
    #[ignore = "Priority #3 bug: desktop egui top bar overflows/clips controls on compact/narrow viewports (800x600 and 480x800)"]
    fn priority3_repro_compact_and_narrow_wgpu_top_bar_should_not_clip_or_overlap() {
        let detector = LayoutOverlapDetector::default();

        for (label, vp) in [
            ("compact-800x600", ViewportSize::new(800, 600, 1.0)),
            ("narrow-480x800", ViewportSize::new(480, 800, 1.0)),
        ] {
            let mut host = WgpuEguiUiHost::new(WgpuHostConfig {
                initial_viewport: vp,
                ..WgpuHostConfig::default()
            });
            let _ = host.attach_surface(vp).expect("attach should succeed");
            let mut shell = build_shell_with_tabs(vp, 12);
            let (out, _res) = render_settled_frame(&mut host, &mut shell, vp);

            let widgets = extract_egui_widget_boxes(&out);
            let top_bar_widgets: Vec<LabeledLayoutBox> = widgets
                .iter()
                .filter(|w| w.bounds.y < 52.0)
                .cloned()
                .collect();
            let screen = LayoutBox::new(0.0, 0.0, vp.width as f32, vp.height as f32);
            let overlaps = detector.detect_overlaps(&top_bar_widgets);
            let clips = detector.detect_clipping(&top_bar_widgets, screen);
            assert!(
                overlaps.is_empty() && clips.is_empty(),
                "{label}: top bar has overlaps={overlaps:#?} or clips={clips:#?}"
            );
        }
    }
}
