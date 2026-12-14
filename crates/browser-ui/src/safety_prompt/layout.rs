//! Responsive screen-space layout and hit-testing for [`SafetyPromptModel`].

use browser_core::DeviceFormFactor;
use serde::{Deserialize, Serialize};

use super::SafetyPromptModel;
use crate::layout::{Rect, ResponsiveLayout};

/// Deterministic screen-space bounds for an active [`SafetyPromptModel`] modal dialog
/// and its ordered action buttons.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SafetyPromptLayout {
    /// Outer bounding rectangle of the modal dialog (bottom sheet on phone, centered modal on tablet/desktop).
    pub dialog_rect: Rect,
    /// Per-action button hit-test rectangles corresponding 1:1 with [`SafetyPromptModel::actions`].
    pub action_rects: Vec<Rect>,
}

impl SafetyPromptModel {
    /// Computes deterministic modal dialog and per-action button [`Rect`] bounds for `layout`.
    ///
    /// - On [`DeviceFormFactor::Phone`], docks a full-width bottom sheet above the bottom
    ///   chrome bar (or bottom safe-area inset when vertical space is constrained) with
    ///   stacked full-width action buttons enforcing `layout.min_touch_target_px`.
    /// - On [`DeviceFormFactor::Tablet`] and [`DeviceFormFactor::Desktop`], centers a modal
    ///   dialog within `layout.safe_area_rect` with action buttons enforcing
    ///   `layout.min_touch_target_px`.
    #[must_use]
    pub fn compute_layout(&self, layout: &ResponsiveLayout) -> SafetyPromptLayout {
        let safe = layout.safe_area_rect;
        if safe.is_empty() {
            return SafetyPromptLayout {
                dialog_rect: Rect::default(),
                action_rects: vec![Rect::default(); self.actions.len()],
            };
        }

        let min_target = layout.min_touch_target_px.max(1);
        let action_count = self.actions.len();
        let action_count_u32 = u32::try_from(action_count).unwrap_or(u32::MAX);

        match layout.form_factor {
            DeviceFormFactor::Phone => {
                // Dock bottom sheet directly above the bottom chrome bar when space permits,
                // otherwise anchor to the bottom of the safe area.
                let host = if !layout.web_viewport_rect.is_empty()
                    && layout.web_viewport_rect.height >= min_target
                {
                    layout.web_viewport_rect
                } else {
                    safe
                };

                let pad_x = 16_u32.min(host.width / 8);
                let inner_w = host.width.saturating_sub(pad_x.saturating_mul(2));
                let btn_w = inner_w.max(min_target.min(host.width));
                let btn_x = host.x.saturating_add(host.width.saturating_sub(btn_w) / 2);

                let gap_y = if action_count > 1
                    && host.height
                        >= min_target
                            .saturating_mul(action_count_u32)
                            .saturating_add(12)
                {
                    12_u32
                } else {
                    0_u32
                };
                let total_gaps = if action_count_u32 > 1 {
                    gap_y.saturating_mul(action_count_u32 - 1)
                } else {
                    0
                };

                let btn_h = host
                    .height
                    .saturating_sub(total_gaps)
                    .checked_div(action_count_u32)
                    .map_or(0, |max_each| min_target.min(max_each));
                let buttons_total_h = btn_h
                    .saturating_mul(action_count_u32)
                    .saturating_add(total_gaps);

                let pad_bottom = 16_u32.min(host.height.saturating_sub(buttons_total_h));
                let header_h = 112_u32.min(
                    host.height
                        .saturating_sub(buttons_total_h)
                        .saturating_sub(pad_bottom),
                );
                let dialog_h = header_h
                    .saturating_add(buttons_total_h)
                    .saturating_add(pad_bottom)
                    .min(host.height);
                let dialog_y = host.bottom().saturating_sub(dialog_h);
                let dialog_rect = Rect::new(host.x, dialog_y, host.width, dialog_h);

                let buttons_start_y = dialog_rect
                    .bottom()
                    .saturating_sub(pad_bottom)
                    .saturating_sub(buttons_total_h);

                let mut action_rects = Vec::with_capacity(action_count);
                let mut cursor_y = buttons_start_y;
                for _ in 0..action_count {
                    action_rects.push(Rect::new(btn_x, cursor_y, btn_w, btn_h));
                    cursor_y = cursor_y.saturating_add(btn_h).saturating_add(gap_y);
                }

                SafetyPromptLayout {
                    dialog_rect,
                    action_rects,
                }
            }
            DeviceFormFactor::Tablet | DeviceFormFactor::Desktop => {
                let preferred_w = 480_u32;
                let dialog_w = preferred_w.min(safe.width);
                let pad_x = 20_u32.min(dialog_w / 8);
                let inner_w = dialog_w.saturating_sub(pad_x.saturating_mul(2));
                let gap = 12_u32;

                // Prefer horizontal button row when all buttons satisfy min_touch_target_px;
                // fall back to vertical stacking on narrow viewports.
                let row_gaps = if action_count_u32 > 1 {
                    gap.saturating_mul(action_count_u32 - 1)
                } else {
                    0
                };
                let can_layout_row = action_count_u32 > 0
                    && inner_w
                        >= min_target
                            .saturating_mul(action_count_u32)
                            .saturating_add(row_gaps);

                let (buttons_total_h, pad_bottom, action_layout_is_row) = if action_count_u32 == 0 {
                    (0, 20_u32.min(safe.height), true)
                } else if can_layout_row {
                    let btn_h = min_target.min(safe.height);
                    let pb = 20_u32.min(safe.height.saturating_sub(btn_h));
                    (btn_h, pb, true)
                } else {
                    let gap_y = if action_count_u32 > 1
                        && safe.height
                            >= min_target
                                .saturating_mul(action_count_u32)
                                .saturating_add(row_gaps)
                    {
                        gap
                    } else {
                        0
                    };
                    let total_gaps = if action_count_u32 > 1 {
                        gap_y.saturating_mul(action_count_u32 - 1)
                    } else {
                        0
                    };
                    let btn_h =
                        min_target.min(safe.height.saturating_sub(total_gaps) / action_count_u32);
                    let total_h = btn_h
                        .saturating_mul(action_count_u32)
                        .saturating_add(total_gaps);
                    let pb = 16_u32.min(safe.height.saturating_sub(total_h));
                    (total_h, pb, false)
                };

                let header_h = 120_u32.min(
                    safe.height
                        .saturating_sub(buttons_total_h)
                        .saturating_sub(pad_bottom),
                );
                let dialog_h = header_h
                    .saturating_add(buttons_total_h)
                    .saturating_add(pad_bottom)
                    .min(safe.height);
                let dialog_x = safe
                    .x
                    .saturating_add(safe.width.saturating_sub(dialog_w) / 2);
                let dialog_y = safe
                    .y
                    .saturating_add(safe.height.saturating_sub(dialog_h) / 2);
                let dialog_rect = Rect::new(dialog_x, dialog_y, dialog_w, dialog_h);

                let buttons_start_y = dialog_rect
                    .bottom()
                    .saturating_sub(pad_bottom)
                    .saturating_sub(buttons_total_h);

                let mut action_rects = Vec::with_capacity(action_count);
                if let Some(btn_w_row) = inner_w
                    .saturating_sub(row_gaps)
                    .checked_div(action_count_u32)
                {
                    if action_layout_is_row {
                        let btn_h = buttons_total_h;
                        let mut cursor_x = dialog_rect.x.saturating_add(pad_x);
                        for _ in 0..action_count {
                            action_rects.push(Rect::new(
                                cursor_x,
                                buttons_start_y,
                                btn_w_row,
                                btn_h,
                            ));
                            cursor_x = cursor_x.saturating_add(btn_w_row).saturating_add(gap);
                        }
                    } else {
                        let base_h = buttons_total_h.checked_div(action_count_u32).unwrap_or(0);
                        let gap_y = action_count_u32
                            .checked_sub(1)
                            .and_then(|gaps| {
                                buttons_total_h
                                    .saturating_sub(base_h.saturating_mul(action_count_u32))
                                    .checked_div(gaps)
                            })
                            .unwrap_or(0);
                        let total_gaps = gap_y.saturating_mul(action_count_u32.saturating_sub(1));
                        let btn_h = buttons_total_h
                            .saturating_sub(total_gaps)
                            .checked_div(action_count_u32)
                            .unwrap_or(0);
                        let btn_w = inner_w.max(min_target.min(dialog_rect.width));
                        let btn_x = dialog_rect
                            .x
                            .saturating_add(dialog_rect.width.saturating_sub(btn_w) / 2);
                        let mut cursor_y = buttons_start_y;
                        for _ in 0..action_count {
                            action_rects.push(Rect::new(btn_x, cursor_y, btn_w, btn_h));
                            cursor_y = cursor_y.saturating_add(btn_h).saturating_add(gap_y);
                        }
                    }
                }

                SafetyPromptLayout {
                    dialog_rect,
                    action_rects,
                }
            }
        }
    }

    /// Returns the index into [`Self::actions`] hit by logical point `(x, y)`, if any.
    #[must_use]
    pub fn hit_test_action(&self, layout: &ResponsiveLayout, x: f32, y: f32) -> Option<usize> {
        let geom = self.compute_layout(layout);
        geom.action_rects
            .iter()
            .position(|rect| rect.contains(x, y))
    }
}
