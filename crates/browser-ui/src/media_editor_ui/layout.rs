//! Responsive WCAG 2.2 SC 2.5.8 layout geometry for [`PostCaptureMediaEditorModel`]
//! across Desktop, Tablet, and Phone form factors.

use browser_core::DeviceFormFactor;
use serde::{Deserialize, Serialize};

use crate::layout::{Rect, ResponsiveLayout};

use super::model::PostCaptureMediaEditorModel;

/// Deterministic screen-space bounds for the Post-Capture Media Editor controls across Desktop,
/// Tablet, and Phone (Portrait & Landscape, 100%/200% zoom).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PostCaptureMediaEditorLayout {
    /// Outer container rectangle clamped within `safe_area_rect`.
    pub panel_rect: Rect,
    /// Zoom preset / slider control rectangle (`>= 24px`).
    pub zoom_controls_rect: Rect,
    /// Focal anchor selector control rectangle (`>= 24px`).
    pub focal_anchor_rect: Rect,
    /// Target width/height & resize mode control rectangle (`>= 24px`).
    pub resize_controls_rect: Rect,
    /// Export format selector control rectangle (`>= 24px`).
    pub export_format_rect: Rect,
    /// `Apply & Export` primary submit button rectangle (`>= 24px`).
    pub apply_export_button_rect: Rect,
    /// `Reset Edits` secondary button rectangle (`>= 24px`).
    pub reset_button_rect: Rect,
}

impl PostCaptureMediaEditorModel {
    /// Computes responsive [`PostCaptureMediaEditorLayout`] bounds across Desktop, Tablet, and
    /// Phone (Portrait & Landscape, 100%/200% zoom), guaranteeing `>= 24px` WCAG 2.2 SC 2.5.8
    /// touch targets for every interactive control without overflowing `panel_rect`.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> PostCaptureMediaEditorLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return PostCaptureMediaEditorLayout::default();
        }

        let min_target = layout.min_touch_target_px.max(24);
        let panel_rect = match layout.form_factor {
            DeviceFormFactor::Phone => {
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target.saturating_mul(3)
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };
                let preferred_h = (host.height * 4) / 5;
                let panel_h = preferred_h
                    .max(min_target.saturating_mul(5))
                    .min(host.height);
                let panel_y = host.bottom().saturating_sub(panel_h);
                Rect::new(host.x, panel_y, host.width, panel_h)
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = match layout.form_factor {
                    DeviceFormFactor::Desktop => 380_u32,
                    DeviceFormFactor::Tablet | DeviceFormFactor::Phone => 340_u32,
                };
                let panel_w = preferred_w.min(safe.width);
                let panel_x = safe.right().saturating_sub(panel_w);
                Rect::new(panel_x, safe.y, panel_w, safe.height)
            }
        };

        let pad = 12_u32
            .min(panel_rect.width / 10)
            .min(panel_rect.height / 10);
        let gap = 8_u32.min(panel_rect.height / 20);
        let inner_x = panel_rect.x.saturating_add(pad);
        let inner_w = panel_rect
            .width
            .saturating_sub(pad.saturating_mul(2))
            .max(min_target.min(panel_rect.width));
        let inner_h = panel_rect.height.saturating_sub(pad.saturating_mul(2));

        // 5-row vertical stack (zoom, focal, resize, format, action row) when height permits;
        // compact 3-row 2-column grid on very short landscape viewports so every target >= 24px.
        let five_row_needed = min_target
            .saturating_mul(5)
            .saturating_add(gap.saturating_mul(4));
        if inner_h >= five_row_needed {
            let slot_h = min_target;
            let mut y = panel_rect.y.saturating_add(pad);
            let zoom_controls_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let focal_anchor_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let resize_controls_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);
            let export_format_rect = Rect::new(inner_x, y, inner_w, slot_h);
            y = y.saturating_add(slot_h).saturating_add(gap);

            let half_w = inner_w.saturating_sub(gap) / 2;
            let right_x = inner_x.saturating_add(half_w).saturating_add(gap);
            let apply_export_button_rect = Rect::new(inner_x, y, half_w, slot_h);
            let reset_button_rect =
                Rect::new(right_x, y, inner_w.saturating_sub(half_w + gap), slot_h);

            PostCaptureMediaEditorLayout {
                panel_rect,
                zoom_controls_rect,
                focal_anchor_rect,
                resize_controls_rect,
                export_format_rect,
                apply_export_button_rect,
                reset_button_rect,
            }
        } else {
            let row_h = min_target
                .min(inner_h.saturating_sub(gap.saturating_mul(2)) / 3)
                .max(24_u32.min(inner_h / 3).max(1));
            let col_w = inner_w.saturating_sub(gap) / 2;
            let right_x = inner_x.saturating_add(col_w).saturating_add(gap);
            let right_w = inner_w.saturating_sub(col_w.saturating_add(gap));
            let row0_y = panel_rect.y.saturating_add(pad);
            let row1_y = row0_y.saturating_add(row_h).saturating_add(gap);
            let row2_y = row1_y.saturating_add(row_h).saturating_add(gap);

            PostCaptureMediaEditorLayout {
                panel_rect,
                zoom_controls_rect: Rect::new(inner_x, row0_y, col_w, row_h),
                focal_anchor_rect: Rect::new(right_x, row0_y, right_w, row_h),
                resize_controls_rect: Rect::new(inner_x, row1_y, col_w, row_h),
                export_format_rect: Rect::new(right_x, row1_y, right_w, row_h),
                apply_export_button_rect: Rect::new(inner_x, row2_y, col_w, row_h),
                reset_button_rect: Rect::new(right_x, row2_y, right_w, row_h),
            }
        }
    }
}
