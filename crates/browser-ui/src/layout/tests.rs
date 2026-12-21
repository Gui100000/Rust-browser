use super::*;

#[test]
fn adapts_layout_mode_and_chrome_placement_across_phone_tablet_desktop() {
    let phone = ResponsiveLayout::from_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(phone.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(phone.chrome_placement, ChromePlacement::BottomReachableBar);
    assert!(!phone.show_tab_sidebar);
    assert!(phone.min_touch_target_px >= 48);
    assert_eq!(phone.focus_landmarks()[0], ChromeFocusTarget::WebViewport);
    assert!(
        !phone
            .focus_landmarks()
            .contains(&ChromeFocusTarget::TabTree),
        "TabTree must be excluded from phone focus cycle while show_tab_sidebar is false"
    );
    assert!(phone.focus_landmarks().contains(&ChromeFocusTarget::UrlBar));

    let tablet = ResponsiveLayout::from_viewport(
        ViewportSize::new(820, 1180, 2.0),
        SafeAreaInsets::default(),
    );
    assert_eq!(tablet.mode, LayoutMode::TabletSplitView);
    assert_eq!(tablet.chrome_placement, ChromePlacement::TopAddressBar);
    assert!(tablet.min_touch_target_px >= 24);
    assert_eq!(tablet.focus_landmarks()[0], ChromeFocusTarget::UrlBar);

    let desktop = ResponsiveLayout::from_viewport(
        ViewportSize::new(1440, 900, 1.0),
        SafeAreaInsets::default(),
    );
    assert_eq!(desktop.mode, LayoutMode::DesktopMultiPane);
    assert!(desktop.show_tab_sidebar);
    assert!(desktop.min_touch_target_px >= 24);
    assert_eq!(desktop.focus_landmarks()[0], ChromeFocusTarget::UrlBar);
}

#[test]
fn all_layouts_satisfy_wcag_target_size_minimum_and_unique_landmarks() {
    for (viewport, expected_len) in [
        (ViewportSize::new(1440, 900, 1.0), 6),
        (ViewportSize::new(820, 1180, 2.0), 6),
        (ViewportSize::new(390, 844, 3.0), 5),
    ] {
        let layout = ResponsiveLayout::from_viewport(viewport, SafeAreaInsets::default());
        assert!(
            layout.min_touch_target_px >= 24,
            "WCAG 2.2 SC 2.5.8 requires at least 24px minimum target size"
        );
        let landmarks = layout.focus_landmarks();
        assert_eq!(landmarks.len(), expected_len);
        for (idx, target) in landmarks.iter().enumerate() {
            assert!(
                !landmarks[idx + 1..].contains(target),
                "focus_landmarks must not contain duplicate targets"
            );
        }
    }
}

#[test]
fn rect_contains_rejects_non_finite_negative_and_out_of_bounds_coordinates() {
    let rect = Rect::new(10, 20, 100, 50);
    assert!(rect.contains(10.0, 20.0));
    assert!(rect.contains(109.99, 69.99));
    assert!(!rect.contains(110.0, 20.0));
    assert!(!rect.contains(10.0, 70.0));
    assert!(!rect.contains(9.99, 20.0));
    assert!(!rect.contains(-1.0, 25.0));
    assert!(!rect.contains(15.0, -0.01));
    assert!(!rect.contains(f32::NAN, 25.0));
    assert!(!rect.contains(15.0, f32::NAN));
    assert!(!rect.contains(f32::INFINITY, 25.0));
    assert!(!rect.contains(15.0, f32::NEG_INFINITY));

    let empty = Rect::new(10, 20, 0, 50);
    assert!(!empty.contains(10.0, 20.0));

    // Large u32 coordinates must never overflow or panic.
    let extreme = Rect::new(u32::MAX - 10, u32::MAX - 10, 100, 100);
    assert!(!extreme.contains(0.0, 0.0));
    assert!(!extreme.contains(f32::MAX, f32::MAX));
}

#[test]
fn computes_non_overlapping_safe_area_chrome_geometry_across_profiles() {
    let cases = [
        (
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
            48_u32,
        ),
        (
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
            44_u32,
        ),
        (
            ViewportSize::new(1440, 900, 1.0),
            SafeAreaInsets::default(),
            32_u32,
        ),
    ];

    for (viewport, safe_area, expected_min_target) in cases {
        let layout = ResponsiveLayout::from_viewport(viewport, safe_area);
        assert_eq!(layout.viewport, viewport);
        assert_eq!(layout.min_touch_target_px, expected_min_target);
        assert!(!layout.safe_area_rect.is_empty());

        // Chrome bar and web viewport are strictly inside safe_area_rect and non-overlapping.
        assert!(layout.safe_area_rect.contains_rect(&layout.chrome_bar_rect));
        assert!(
            layout
                .safe_area_rect
                .contains_rect(&layout.web_viewport_rect)
        );
        assert!(
            layout
                .safe_area_rect
                .contains_rect(&layout.tab_sidebar_rect)
        );
        assert!(!layout.chrome_bar_rect.intersects(&layout.web_viewport_rect));
        assert!(!layout.chrome_bar_rect.intersects(&layout.tab_sidebar_rect));

        if layout.show_tab_sidebar {
            assert!(
                !layout
                    .tab_sidebar_rect
                    .intersects(&layout.web_viewport_rect)
            );
            assert_eq!(layout.chrome_bar_rect.y, layout.safe_area_rect.y);
        } else {
            assert_eq!(
                layout.chrome_bar_rect.bottom(),
                layout.safe_area_rect.bottom()
            );
        }

        // All 5 interactive chrome bar controls are strictly inside chrome_bar_rect,
        // mutually non-overlapping, and satisfy min_touch_target_px.
        let controls = [
            layout.tab_drawer_toggle_rect,
            layout.address_bar_rect,
            layout.handoff_switch_rect,
            layout.emergency_stop_rect,
            layout.settings_button_rect,
        ];
        for (i, ctrl) in controls.iter().enumerate() {
            assert!(layout.chrome_bar_rect.contains_rect(ctrl));
            assert!(ctrl.width >= expected_min_target);
            assert!(ctrl.height >= expected_min_target);
            for other in &controls[i + 1..] {
                assert!(!ctrl.intersects(other));
            }
        }
    }
}

#[test]
fn from_viewport_with_override_applies_explicit_form_factor() {
    let desktop_vp = ViewportSize::new(1440, 900, 1.0);
    let forced_phone = ResponsiveLayout::from_viewport_with_override(
        desktop_vp,
        SafeAreaInsets::default(),
        Some(DeviceFormFactor::Phone),
    );
    assert_eq!(forced_phone.form_factor, DeviceFormFactor::Phone);
    assert_eq!(forced_phone.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(
        forced_phone.chrome_placement,
        ChromePlacement::BottomReachableBar
    );
    assert!(!forced_phone.show_tab_sidebar);
    assert_eq!(forced_phone.min_touch_target_px, 48);
    assert!(
        !forced_phone
            .focus_landmarks()
            .contains(&ChromeFocusTarget::TabTree)
    );

    let phone_vp = ViewportSize::new(390, 844, 3.0);
    let forced_desktop = ResponsiveLayout::from_viewport_with_override(
        phone_vp,
        SafeAreaInsets::default(),
        Some(DeviceFormFactor::Desktop),
    );
    assert_eq!(forced_desktop.form_factor, DeviceFormFactor::Desktop);
    assert_eq!(forced_desktop.mode, LayoutMode::DesktopMultiPane);
    assert!(forced_desktop.show_tab_sidebar);
    assert_eq!(forced_desktop.min_touch_target_px, 32);
}

#[test]
fn clamps_extreme_and_overflowing_safe_area_insets() {
    let viewport = ViewportSize::new(390, 844, 3.0);

    let max_insets = ResponsiveLayout::from_viewport(
        viewport,
        SafeAreaInsets {
            top: u32::MAX,
            bottom: u32::MAX,
            left: u32::MAX,
            right: u32::MAX,
        },
    );
    assert!(
        max_insets
            .safe_area
            .top
            .saturating_add(max_insets.safe_area.bottom)
            < viewport.height
    );
    assert!(
        max_insets
            .safe_area
            .left
            .saturating_add(max_insets.safe_area.right)
            < viewport.width
    );
    assert_eq!(max_insets.safe_area.top, 843);
    assert_eq!(max_insets.safe_area.bottom, 0);
    assert_eq!(max_insets.safe_area.left, 389);
    assert_eq!(max_insets.safe_area.right, 0);

    let oversized = ResponsiveLayout::from_viewport(
        viewport,
        SafeAreaInsets {
            top: 500,
            bottom: 500,
            left: 300,
            right: 300,
        },
    );
    assert_eq!(oversized.safe_area.top, 500);
    assert_eq!(oversized.safe_area.bottom, 343);
    assert_eq!(oversized.safe_area.left, 300);
    assert_eq!(oversized.safe_area.right, 89);
    assert!(oversized.safe_area.top + oversized.safe_area.bottom < viewport.height);
    assert!(oversized.safe_area.left + oversized.safe_area.right < viewport.width);

    let tiny = ResponsiveLayout::from_viewport(
        ViewportSize::new(1, 1, 1.0),
        SafeAreaInsets {
            top: 10,
            bottom: 10,
            left: 10,
            right: 10,
        },
    );
    assert_eq!(tiny.safe_area, SafeAreaInsets::default());

    let zero_literal = ResponsiveLayout::from_viewport(
        ViewportSize {
            width: 0,
            height: 0,
            scale_factor: 1.0,
        },
        SafeAreaInsets {
            top: 10,
            bottom: 10,
            left: 10,
            right: 10,
        },
    );
    assert_eq!(zero_literal.safe_area, SafeAreaInsets::default());
}

#[test]
fn from_viewport_and_font_scale_scales_targets_chrome_and_keeps_rects_non_overlapping() {
    let cases = [
        (
            ViewportSize::new(1440, 900, 2.0),
            SafeAreaInsets::default(),
            32_u32,
            64_u32,
            128_u32,
        ),
        (
            ViewportSize::new(820, 1180, 2.0),
            SafeAreaInsets {
                top: 24,
                bottom: 20,
                left: 0,
                right: 0,
            },
            44_u32,
            88_u32,
            176_u32,
        ),
        (
            ViewportSize::new(390, 844, 3.0),
            SafeAreaInsets {
                top: 47,
                bottom: 34,
                left: 0,
                right: 0,
            },
            48_u32,
            96_u32,
            288_u32,
        ),
    ];

    for (viewport, safe_area, base_target, expected_zoom_target, expected_physical) in cases {
        let base = ResponsiveLayout::from_viewport(viewport, safe_area);
        let zoomed = ResponsiveLayout::from_viewport_and_font_scale(viewport, safe_area, None, 2.0);

        assert_eq!(base.min_touch_target_px, base_target);
        assert_eq!(zoomed.min_touch_target_px, expected_zoom_target);
        assert_eq!(zoomed.form_factor, base.form_factor);
        assert_eq!(zoomed.mode, base.mode);
        assert!((zoomed.scale_metrics.font_scale - 2.0).abs() < f32::EPSILON);
        assert!((zoomed.scale_metrics.scale_factor - viewport.scale_factor).abs() < f32::EPSILON);
        assert!(
            (zoomed.scale_metrics.chrome_font_size_px
                - base.scale_metrics.chrome_font_size_px * 2.0)
                .abs()
                < f32::EPSILON
        );
        assert!(
            zoomed.scale_metrics.chrome_bar_height_px > base.scale_metrics.chrome_bar_height_px
        );
        assert_eq!(
            zoomed.scale_metrics.chrome_bar_height_px,
            zoomed.chrome_bar_rect.height
        );
        assert_eq!(
            zoomed.scale_metrics.min_touch_target_physical_px,
            expected_physical
        );

        assert!(zoomed.safe_area_rect.contains_rect(&zoomed.chrome_bar_rect));
        assert!(
            zoomed
                .safe_area_rect
                .contains_rect(&zoomed.web_viewport_rect)
        );
        assert!(
            zoomed
                .safe_area_rect
                .contains_rect(&zoomed.tab_sidebar_rect)
        );
        assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.web_viewport_rect));
        assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.tab_sidebar_rect));
        if zoomed.show_tab_sidebar {
            assert!(
                !zoomed
                    .tab_sidebar_rect
                    .intersects(&zoomed.web_viewport_rect)
            );
        }

        let controls = [
            zoomed.tab_drawer_toggle_rect,
            zoomed.address_bar_rect,
            zoomed.handoff_switch_rect,
            zoomed.emergency_stop_rect,
            zoomed.settings_button_rect,
        ];
        for (i, ctrl) in controls.iter().enumerate() {
            assert!(zoomed.chrome_bar_rect.contains_rect(ctrl));
            for other in &controls[i + 1..] {
                assert!(!ctrl.intersects(other));
            }
        }
    }
}

#[test]
fn physical_touch_target_scales_proportionally_for_2x_and_3x_hidpi_across_profiles() {
    for (width, height, expected_logical) in [
        (1440_u32, 900_u32, 32_u32),
        (820_u32, 1180_u32, 44_u32),
        (390_u32, 844_u32, 48_u32),
    ] {
        let s1 = ResponsiveLayout::from_viewport(
            ViewportSize::new(width, height, 1.0),
            SafeAreaInsets::default(),
        );
        let s2 = ResponsiveLayout::from_viewport(
            ViewportSize::new(width, height, 2.0),
            SafeAreaInsets::default(),
        );
        let s3 = ResponsiveLayout::from_viewport(
            ViewportSize::new(width, height, 3.0),
            SafeAreaInsets::default(),
        );

        assert_eq!(
            s1.scale_metrics.min_touch_target_physical_px,
            expected_logical
        );
        assert_eq!(
            s2.scale_metrics.min_touch_target_physical_px,
            expected_logical * 2
        );
        assert_eq!(
            s3.scale_metrics.min_touch_target_physical_px,
            expected_logical * 3
        );
    }
}

#[test]
fn sanitizes_non_finite_and_out_of_range_scale_and_font_scale_values() {
    for (raw_scale, expected_scale) in [
        (f32::NAN, 1.0),
        (f32::INFINITY, 1.0),
        (f32::NEG_INFINITY, 1.0),
        (-3.0, 1.0),
        (0.25, 1.0),
        (2.5, 2.5),
        (15.0, 10.0),
    ] {
        for (raw_font, expected_font) in [
            (f32::NAN, 1.0),
            (f32::INFINITY, 1.0),
            (f32::NEG_INFINITY, 1.0),
            (-1.0, 0.5),
            (0.2, 0.5),
            (2.0, 2.0),
            (9.0, 3.0),
        ] {
            let layout = ResponsiveLayout::from_viewport_and_font_scale(
                ViewportSize {
                    width: 1280,
                    height: 800,
                    scale_factor: raw_scale,
                },
                SafeAreaInsets::default(),
                None,
                raw_font,
            );
            assert!(layout.scale_metrics.scale_factor.is_finite());
            assert!(layout.scale_metrics.font_scale.is_finite());
            assert!(layout.scale_metrics.chrome_font_size_px.is_finite());
            assert!((layout.scale_metrics.scale_factor - expected_scale).abs() < f32::EPSILON);
            assert!((layout.scale_metrics.font_scale - expected_font).abs() < f32::EPSILON);
            assert!(
                layout.min_touch_target_px >= 24,
                "WCAG 2.2 SC 2.5.8 minimum must hold even at reduced font_scale"
            );
        }
    }
}

#[test]
fn orientation_detection_tablet_sidebar_collapse_and_phone_200_zoom_ergonomics() {
    // Portrait vs Landscape orientation detection.
    let phone_portrait = ResponsiveLayout::from_viewport(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
    );
    assert_eq!(phone_portrait.orientation, ViewportOrientation::Portrait);
    assert_eq!(phone_portrait.mode, LayoutMode::PhoneCompactSinglePane);

    let phone_landscape = ResponsiveLayout::from_viewport_with_override(
        ViewportSize::new(844, 390, 3.0),
        SafeAreaInsets {
            top: 0,
            bottom: 21,
            left: 44,
            right: 44,
        },
        Some(DeviceFormFactor::Phone),
    );
    assert_eq!(phone_landscape.orientation, ViewportOrientation::Landscape);
    assert_eq!(phone_landscape.mode, LayoutMode::PhoneCompactSinglePane);
    assert!(
        phone_landscape
            .safe_area_rect
            .contains_rect(&phone_landscape.chrome_bar_rect)
    );
    assert!(
        phone_landscape
            .safe_area_rect
            .contains_rect(&phone_landscape.web_viewport_rect)
    );

    // Phone at 200% zoom: every chrome control must be non-overlapping and strictly >= 24px.
    let phone_200 = ResponsiveLayout::from_viewport_and_font_scale(
        ViewportSize::new(390, 844, 3.0),
        SafeAreaInsets {
            top: 47,
            bottom: 34,
            left: 0,
            right: 0,
        },
        None,
        2.0,
    );
    let controls = [
        phone_200.back_button_rect,
        phone_200.forward_button_rect,
        phone_200.reload_stop_button_rect,
        phone_200.new_tab_button_rect,
        phone_200.tab_drawer_toggle_rect,
        phone_200.address_bar_rect,
        phone_200.handoff_switch_rect,
        phone_200.emergency_stop_rect,
        phone_200.settings_button_rect,
    ];
    for (i, rect) in controls.iter().enumerate() {
        assert!(
            phone_200.chrome_bar_rect.contains_rect(rect),
            "control {i} must stay within chrome_bar_rect: {rect:?}"
        );
        assert!(
            rect.width >= 24 && rect.height >= 24,
            "control {i} must satisfy WCAG 2.2 AA >= 24px at 200% zoom: {rect:?}"
        );
        for other in &controls[i + 1..] {
            assert!(
                !rect.intersects(other),
                "controls must not overlap at 200% zoom: {rect:?} vs {other:?}"
            );
        }
    }
    assert!(phone_200.web_viewport_rect.height > 0);

    // Tablet sidebar collapse expands web_viewport_rect to full safe_area width.
    let tablet_open = ResponsiveLayout::from_viewport_with_options(
        ViewportSize::new(820, 1180, 2.0),
        SafeAreaInsets::default(),
        None,
        1.0,
        false,
    );
    assert_eq!(tablet_open.mode, LayoutMode::TabletSplitView);
    assert!(tablet_open.show_tab_sidebar);
    assert!(!tablet_open.tab_sidebar_collapsed);
    assert!(tablet_open.tab_sidebar_rect.width > 0);

    let tablet_collapsed = ResponsiveLayout::from_viewport_with_options(
        ViewportSize::new(820, 1180, 2.0),
        SafeAreaInsets::default(),
        None,
        1.0,
        true,
    );
    assert_eq!(tablet_collapsed.mode, LayoutMode::TabletSplitView);
    assert!(!tablet_collapsed.show_tab_sidebar);
    assert!(tablet_collapsed.tab_sidebar_collapsed);
    assert_eq!(tablet_collapsed.tab_sidebar_rect.width, 0);
    assert_eq!(
        tablet_collapsed.web_viewport_rect.width,
        tablet_collapsed.safe_area_rect.width
    );
    assert!(tablet_collapsed.web_viewport_rect.width > tablet_open.web_viewport_rect.width);
}

#[test]
fn landscape_phone_tablet_and_zoomed_chrome_guardrails() {
    // 1. Landscape phone (844x390) without form_factor_override stays Phone with bottom chrome.
    let phone_landscape = ResponsiveLayout::from_viewport(
        ViewportSize::new(844, 390, 3.0),
        SafeAreaInsets {
            top: 0,
            bottom: 21,
            left: 44,
            right: 44,
        },
    );
    assert_eq!(phone_landscape.form_factor, DeviceFormFactor::Phone);
    assert_eq!(phone_landscape.orientation, ViewportOrientation::Landscape);
    assert_eq!(phone_landscape.mode, LayoutMode::PhoneCompactSinglePane);
    assert_eq!(
        phone_landscape.chrome_placement,
        ChromePlacement::BottomReachableBar
    );
    assert!(!phone_landscape.show_tab_sidebar);
    assert!(phone_landscape.min_touch_target_px >= 48);
    assert!(phone_landscape.chrome_bar_rect.height <= phone_landscape.safe_area_rect.height / 2);
    assert!(phone_landscape.web_viewport_rect.height > 0);

    // 2. Landscape tablet (1180x820) stays Tablet with >= 44px base touch targets.
    let tablet_landscape = ResponsiveLayout::from_viewport(
        ViewportSize::new(1180, 820, 2.0),
        SafeAreaInsets::default(),
    );
    assert_eq!(tablet_landscape.form_factor, DeviceFormFactor::Tablet);
    assert_eq!(tablet_landscape.orientation, ViewportOrientation::Landscape);
    assert_eq!(tablet_landscape.mode, LayoutMode::TabletSplitView);
    assert!(tablet_landscape.min_touch_target_px >= 44);

    // 3. Standard desktop (1440x900) remains Desktop.
    let desktop = ResponsiveLayout::from_viewport(
        ViewportSize::new(1440, 900, 1.0),
        SafeAreaInsets::default(),
    );
    assert_eq!(desktop.form_factor, DeviceFormFactor::Desktop);
    assert_eq!(desktop.mode, LayoutMode::DesktopMultiPane);

    // 4. Landscape phone (844x390) at 200% and 300% font_scale keeps chrome_bar_rect.height
    //    <= safe_area_rect.height / 2, web_viewport_rect.height > 0, and all 9 controls
    //    non-overlapping and >= 24px.
    for font_scale in [2.0_f32, 3.0_f32] {
        for safe_area in [
            SafeAreaInsets::default(),
            SafeAreaInsets {
                top: 0,
                bottom: 21,
                left: 44,
                right: 44,
            },
        ] {
            let zoomed = ResponsiveLayout::from_viewport_and_font_scale(
                ViewportSize::new(844, 390, 3.0),
                safe_area,
                None,
                font_scale,
            );
            assert_eq!(zoomed.form_factor, DeviceFormFactor::Phone);
            assert_eq!(zoomed.mode, LayoutMode::PhoneCompactSinglePane);
            assert!(
                zoomed.chrome_bar_rect.height <= zoomed.safe_area_rect.height / 2,
                "chrome_bar_rect.height ({}) must be <= safe_area_rect.height / 2 ({}) at font_scale={font_scale}",
                zoomed.chrome_bar_rect.height,
                zoomed.safe_area_rect.height / 2
            );
            assert!(
                zoomed.web_viewport_rect.height > 0,
                "web_viewport_rect must retain positive height at font_scale={font_scale}"
            );
            assert!(zoomed.safe_area_rect.contains_rect(&zoomed.chrome_bar_rect));
            assert!(
                zoomed
                    .safe_area_rect
                    .contains_rect(&zoomed.web_viewport_rect)
            );
            assert!(!zoomed.chrome_bar_rect.intersects(&zoomed.web_viewport_rect));

            let controls = [
                zoomed.back_button_rect,
                zoomed.forward_button_rect,
                zoomed.reload_stop_button_rect,
                zoomed.new_tab_button_rect,
                zoomed.tab_drawer_toggle_rect,
                zoomed.address_bar_rect,
                zoomed.handoff_switch_rect,
                zoomed.emergency_stop_rect,
                zoomed.settings_button_rect,
            ];
            for (i, rect) in controls.iter().enumerate() {
                assert!(
                    zoomed.chrome_bar_rect.contains_rect(rect),
                    "control {i} must stay inside chrome_bar_rect at font_scale={font_scale}: {rect:?}"
                );
                assert!(
                    rect.width >= 24 && rect.height >= 24,
                    "control {i} must be >= 24px at font_scale={font_scale}: {rect:?}"
                );
                for other in &controls[i + 1..] {
                    assert!(
                        !rect.intersects(other),
                        "controls must not overlap at font_scale={font_scale}: {rect:?} vs {other:?}"
                    );
                }
            }
        }
    }

    // 5. Single-row chrome bar height is also capped at half of safe_area_rect.height on short viewports.
    let short_single_row = ResponsiveLayout::from_viewport_and_font_scale(
        ViewportSize::new(1440, 120, 1.0),
        SafeAreaInsets::default(),
        None,
        2.0,
    );
    assert!(
        short_single_row.chrome_bar_rect.height <= short_single_row.safe_area_rect.height / 2,
        "single-row bar_h ({}) must be capped at safe_area_rect.height / 2 ({})",
        short_single_row.chrome_bar_rect.height,
        short_single_row.safe_area_rect.height / 2
    );
    assert!(short_single_row.web_viewport_rect.height > 0);
}
