//! Desktop multi-pane `egui 0.38` chrome renderer driven directly from [`HeadlessUiShell`].
//!
//! Layout and visual hierarchy follow the approved Stitch desktop mockup
//! (`1cbda7d404984d098b36f89545d06853`) and WCAG 2.2 Level AA guardrails (minimum 24 logical
//! pixel interactive targets, high-contrast option, font scaling, and safe Escape dismissal
//! of blocking safety prompts).

use std::collections::BTreeMap;

use browser_core::{ClearBrowsingDataScope, ControlMode, TabId};

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget, FocusVisibleMode, ViewportBounds};
use crate::browsing::BrowserDrawerKind;
use crate::host::SurfaceAttachmentState;
use crate::layout::{ChromePlacement, LayoutMode};
use crate::safety_prompt::{PreAuthDecisionCommand, SafetyPromptActionKind};
use crate::settings::GranularSettingsModel;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::drawers::{
    ChromeDrawerInputState, render_settings_drawer, render_utility_drawer,
};
use crate::wgpu_host::keyboard::{
    record_chrome_bounds, route_desktop_keyboard_events, sync_egui_focus_from_shell,
};
use crate::wgpu_host::media_and_metadata::{
    render_media_editor_drawer, render_metadata_inspector_drawer,
};
use crate::wgpu_host::mode_chrome::{
    render_active_mode_banner, top_bar_frame, viewport_panel_frame,
};
use crate::wgpu_host::tab_context::render_tab_context_drawer;
use crate::wgpu_host::theme::ChromePalette;
use crate::wgpu_host::viewport::ViewportSurfaceBinding;

#[path = "find_bar.rs"]
mod find_bar;
#[path = "nav_bar.rs"]
mod nav_bar;
#[path = "top_nav.rs"]
mod top_nav;

pub(crate) use self::nav_bar::responsive_min_target_px;

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// User-triggered desktop chrome action emitted during an `egui` frame for consumption by the
/// application coordinator.
///
/// Implements a redacted [`std::fmt::Debug`] representation so passphrases and migration
/// payloads are never emitted into logs or diagnostic output.
#[derive(Clone, PartialEq)]
pub enum ChromeRenderAction {
    /// Operator selected a different tab in the vertical Tab Tree sidebar.
    SelectTab(TabId),
    /// Operator requested toggling between Human GUI mode and Autonomous AI Agent mode.
    RequestControlMode(ControlMode),
    /// Operator activated the crimson Emergency Stop control.
    EmergencyStop,
    /// Operator resolved an active [`crate::SafetyPromptModel`] modal action.
    ResolveSafetyPrompt {
        /// Semantic action kind chosen by the operator.
        action: SafetyPromptActionKind,
        /// Optional granular pre-authorization decision.
        pre_auth: Option<PreAuthDecisionCommand>,
    },
    /// Operator dismissed an active [`crate::SafetyPromptModel`] via Escape.
    DismissSafetyPrompt,
    /// Operator updated one or more controls in the Settings drawer.
    UpdateSettings(Box<GranularSettingsModel>),
    /// Operator toggled the bookmark state for the currently active tab.
    ToggleActiveTabBookmark,
    /// Operator removed a bookmark entry by ID in the Bookmarks drawer.
    RemoveBookmark(u64),
    /// Operator removed a browsing history entry by ID in the History drawer.
    RemoveHistoryEntry(u64),
    /// Operator cleared browsing history in the History drawer.
    ClearHistory,
    /// Operator cancelled an in-progress or paused download item by ID in the Downloads drawer.
    CancelDownload(u64),
    /// Operator removed a download item by ID in the Downloads drawer.
    RemoveDownload(u64),
    /// Operator revoked an active pre-authorization grant by ID in the Settings drawer.
    RevokePreAuthorization(String),
    /// Operator requested clearing selected browsing data categories in the Settings drawer.
    ClearBrowsingData(ClearBrowsingDataScope),
    /// Operator explicitly requested detaching the desktop window into background mode.
    DetachToBackground,
    /// Operator selected a recently inspected file in the File Metadata Inspector drawer.
    SelectRecentInspectedFile(usize),
    /// Operator requested capturing the active viewport into the Post-Capture Media Editor.
    CaptureViewportToMediaEditor,
    /// Operator requested exporting bookmarks in Netscape HTML format from the Bookmarks drawer.
    ExportBookmarksHtml,
    /// Operator requested importing Netscape HTML bookmarks from the Bookmarks drawer.
    ImportBookmarksHtml(String),
    /// Operator requested exporting bookmarks in RFC 4180 CSV format from the Bookmarks drawer.
    ExportBookmarksCsv,
    /// Operator requested importing RFC 4180 CSV bookmarks from the Bookmarks drawer.
    ImportBookmarksCsv(String),
    /// Operator requested exporting browsing history in RFC 4180 CSV format from the History drawer.
    ExportHistoryCsv,
    /// Operator requested importing browsing history in RFC 4180 CSV format from the History drawer.
    ImportHistoryCsv(String),
    /// Operator requested exporting an Argon2id + XChaCha20Poly1305 encrypted profile bundle.
    ExportEncryptedBundle {
        /// User-supplied encryption passphrase (never logged).
        passphrase: String,
        /// Whether to include bookmarks in the encrypted bundle.
        include_bookmarks: bool,
        /// Whether to include browsing history in the encrypted bundle.
        include_history: bool,
        /// Whether to include browser settings in the encrypted bundle.
        include_settings: bool,
    },
    /// Operator requested decrypting and applying an encrypted profile bundle.
    ImportEncryptedBundle {
        /// Encoded encrypted bundle JSON envelope (never logged).
        payload: String,
        /// User-supplied decryption passphrase (never logged).
        passphrase: String,
        /// Whether to restore bookmarks from the decrypted bundle.
        include_bookmarks: bool,
        /// Whether to restore browsing history from the decrypted bundle.
        include_history: bool,
        /// Whether to restore browser settings from the decrypted bundle.
        include_settings: bool,
    },
    /// Operator scrolled the central web content viewport (in logical points; negative `delta_y` scrolls down).
    ScrollViewport {
        /// Horizontal scroll delta in logical points.
        delta_x: f32,
        /// Vertical scroll delta in logical points.
        delta_y: f32,
    },
    /// Operator primary-clicked inside the central web content viewport in viewport-local logical coordinates.
    ClickViewport {
        /// Horizontal click coordinate relative to the viewport top-left in logical points.
        local_x: f32,
        /// Vertical click coordinate relative to the viewport top-left in logical points.
        local_y: f32,
    },
    /// Operator typed text or pressed Backspace while a webpage `ViewportNode` owns focus.
    ViewportTextInput {
        /// UTF-8 text to insert into the focused webpage input (empty for pure Backspace).
        text: String,
        /// Number of Unicode scalar values to delete before inserting `text`.
        backspace_count: u32,
    },
}

impl std::fmt::Debug for ChromeRenderAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SelectTab(id) => f.debug_tuple("SelectTab").field(id).finish(),
            Self::RequestControlMode(mode) => {
                f.debug_tuple("RequestControlMode").field(mode).finish()
            }
            Self::EmergencyStop => f.write_str("EmergencyStop"),
            Self::ResolveSafetyPrompt { action, pre_auth } => f
                .debug_struct("ResolveSafetyPrompt")
                .field("action", action)
                .field("pre_auth", pre_auth)
                .finish(),
            Self::DismissSafetyPrompt => f.write_str("DismissSafetyPrompt"),
            Self::UpdateSettings(settings) => {
                f.debug_tuple("UpdateSettings").field(settings).finish()
            }
            Self::ToggleActiveTabBookmark => f.write_str("ToggleActiveTabBookmark"),
            Self::RemoveBookmark(id) => f.debug_tuple("RemoveBookmark").field(id).finish(),
            Self::RemoveHistoryEntry(id) => f.debug_tuple("RemoveHistoryEntry").field(id).finish(),
            Self::ClearHistory => f.write_str("ClearHistory"),
            Self::CancelDownload(id) => f.debug_tuple("CancelDownload").field(id).finish(),
            Self::RemoveDownload(id) => f.debug_tuple("RemoveDownload").field(id).finish(),
            Self::RevokePreAuthorization(id) => {
                f.debug_tuple("RevokePreAuthorization").field(id).finish()
            }
            Self::ClearBrowsingData(scope) => {
                f.debug_tuple("ClearBrowsingData").field(scope).finish()
            }
            Self::DetachToBackground => f.write_str("DetachToBackground"),
            Self::SelectRecentInspectedFile(idx) => f
                .debug_tuple("SelectRecentInspectedFile")
                .field(idx)
                .finish(),
            Self::CaptureViewportToMediaEditor => f.write_str("CaptureViewportToMediaEditor"),
            Self::ExportBookmarksHtml => f.write_str("ExportBookmarksHtml"),
            Self::ImportBookmarksHtml(_) => f
                .debug_tuple("ImportBookmarksHtml")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportBookmarksCsv => f.write_str("ExportBookmarksCsv"),
            Self::ImportBookmarksCsv(_) => f
                .debug_tuple("ImportBookmarksCsv")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportHistoryCsv => f.write_str("ExportHistoryCsv"),
            Self::ImportHistoryCsv(_) => f
                .debug_tuple("ImportHistoryCsv")
                .field(&"[REDACTED]")
                .finish(),
            Self::ExportEncryptedBundle {
                include_bookmarks,
                include_history,
                include_settings,
                ..
            } => f
                .debug_struct("ExportEncryptedBundle")
                .field("passphrase", &"[REDACTED]")
                .field("include_bookmarks", include_bookmarks)
                .field("include_history", include_history)
                .field("include_settings", include_settings)
                .finish(),
            Self::ImportEncryptedBundle {
                include_bookmarks,
                include_history,
                include_settings,
                ..
            } => f
                .debug_struct("ImportEncryptedBundle")
                .field("payload", &"[REDACTED]")
                .field("passphrase", &"[REDACTED]")
                .field("include_bookmarks", include_bookmarks)
                .field("include_history", include_history)
                .field("include_settings", include_settings)
                .finish(),
            Self::ScrollViewport { delta_x, delta_y } => f
                .debug_struct("ScrollViewport")
                .field("delta_x", delta_x)
                .field("delta_y", delta_y)
                .finish(),
            Self::ClickViewport { local_x, local_y } => f
                .debug_struct("ClickViewport")
                .field("local_x", local_x)
                .field("local_y", local_y)
                .finish(),
            Self::ViewportTextInput {
                backspace_count, ..
            } => f
                .debug_struct("ViewportTextInput")
                .field("text", &"[REDACTED]")
                .field("backspace_count", backspace_count)
                .finish(),
        }
    }
}

/// Summary returned after rendering one desktop chrome frame in `egui 0.38`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ChromeRenderResult {
    /// High-level chrome actions triggered by pointer/keyboard interaction during this frame.
    pub actions: Vec<ChromeRenderAction>,
    /// Computed logical rectangle of the central web content viewport in `egui` points.
    pub viewport_rect_points: Option<[f32; 4]>,
    /// Whether a blocking [`crate::SafetyPromptModel`] modal was rendered in this frame.
    pub safety_prompt_visible: bool,
    /// Whether any non-blocking [`crate::CompatibilityNotice`] banners were rendered.
    pub compatibility_notice_count: usize,
    /// Whether a right-hand drawer (Settings or utility drawer) was rendered.
    pub right_drawer_visible: bool,
    /// Whether a dedicated AI Agent, Headless Grounding, or Waiting-for-Human mode banner was rendered.
    pub active_mode_banner_visible: bool,
    /// Live physical-pixel chrome widget bounds captured for [`AccessKitBridge`] when
    /// accessibility is attached (empty when detached to avoid per-frame allocations).
    pub chrome_bounds: BTreeMap<accesskit::NodeId, ViewportBounds>,
}

/// Applies the resolved semantic light, dark, or high-contrast [`ChromePalette`] and
/// `font_scale` to `ctx`, returning the applied palette.
pub fn apply_desktop_theme(ctx: &egui::Context, shell: &HeadlessUiShell) -> ChromePalette {
    let palette = ChromePalette::for_shell(shell);
    ctx.set_visuals(palette.to_egui_visuals());
    ctx.set_zoom_factor(shell.settings().sanitized_font_scale());
    palette
}

/// Paints a high-contrast WCAG 2.2 SC 2.4.7 keyboard focus ring outside `rect` using the
/// active [`ChromePalette`] focus ring token (`>= 3.0:1` across light, dark, and high-contrast).
pub(crate) fn paint_focus_ring(ui: &egui::Ui, palette: &ChromePalette, rect: egui::Rect) {
    if !rect.is_finite() || rect.width() <= 0.0 || rect.height() <= 0.0 {
        return;
    }
    let ring_rect = rect.expand(2.0);
    ui.painter().rect_stroke(
        ring_rect,
        egui::CornerRadius::same(4),
        palette.focus_ring_stroke(),
        egui::StrokeKind::Outside,
    );
}

/// Paints a high-contrast keyboard focus ring around `rect` when `shell.focus_state()` is in
/// [`FocusVisibleMode::Keyboard`] and its active target matches `target`.
pub(crate) fn paint_focus_ring_if_focused(
    ui: &egui::Ui,
    shell: &HeadlessUiShell,
    palette: &ChromePalette,
    target: ChromeFocusTarget,
    rect: egui::Rect,
) {
    let focus = shell.focus_state();
    if focus.focus_visible == FocusVisibleMode::Keyboard && focus.active_target == target {
        paint_focus_ring(ui, palette, rect);
    }
}

/// Returns high-contrast button text whose color never collides with `selection.bg_fill`.
pub(crate) fn selectable_button_text(
    label: impl Into<String>,
    selected: bool,
    palette: &ChromePalette,
) -> egui::RichText {
    let color = if selected {
        palette.on_primary
    } else {
        palette.on_surface
    };
    egui::RichText::new(label).color(color)
}

fn muted_selectable_text(label: &str, selected: bool, palette: &ChromePalette) -> egui::RichText {
    if selected {
        egui::RichText::new(label)
            .color(palette.on_primary)
            .strong()
    } else {
        egui::RichText::new(label).color(palette.on_surface_variant)
    }
}

/// Renders the complete multi-pane desktop browser chrome directly from [`HeadlessUiShell`] state.
///
/// This function is pure `egui 0.38` UI construction and runs identically inside a live `wgpu 30`
/// window or inside a headless `egui::Context::run_ui` CI test.
pub fn render_desktop_chrome(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
    drawer_state: &mut ChromeDrawerInputState,
) -> ChromeRenderResult {
    let palette = apply_desktop_theme(ui.ctx(), shell);

    let mut result = ChromeRenderResult {
        compatibility_notice_count: shell.compatibility_notices().len(),
        ..ChromeRenderResult::default()
    };

    let keyboard_moved_focus = route_desktop_keyboard_events(ui, shell, drawer_state, &mut result);
    record_chrome_bounds(
        ui,
        shell,
        &mut result,
        AccessKitBridge::ROOT_NODE_ID,
        ui.ctx().content_rect(),
    );

    let layout = shell.layout();
    let font_scale = shell.settings().sanitized_font_scale().max(0.5);
    let safe_left = nav_bar::safe_area_inset_i8(layout.safe_area.left, font_scale);
    let safe_right = nav_bar::safe_area_inset_i8(layout.safe_area.right, font_scale);
    let safe_top = nav_bar::safe_area_inset_i8(layout.safe_area.top, font_scale);
    let safe_bottom = nav_bar::safe_area_inset_i8(layout.safe_area.bottom, font_scale);
    let content_rect = ui.ctx().content_rect();
    let was_tab_drawer_open = shell.is_tab_drawer_open();

    // 1. Primary Navigation Bar (top on desktop/tablet, bottom-reachable on compact phone)
    let mut tab_drawer_toggle_rect: Option<egui::Rect> = None;
    match layout.chrome_placement {
        ChromePlacement::TopAddressBar => {
            let nav_frame = nav_bar::apply_safe_area_margins(
                top_bar_frame(ui, shell, &palette),
                safe_left,
                safe_right,
                safe_top,
                0,
            );
            egui::Panel::top("rust_browser_top_bar")
                .frame(nav_frame)
                .show(ui, |ui| {
                    tab_drawer_toggle_rect = render_top_nav_bar(
                        ui,
                        shell,
                        &palette,
                        drawer_state,
                        &mut result,
                        keyboard_moved_focus,
                    );
                });
        }
        ChromePlacement::BottomReachableBar => {
            let nav_frame = nav_bar::apply_safe_area_margins(
                top_bar_frame(ui, shell, &palette),
                safe_left,
                safe_right,
                0,
                safe_bottom,
            );
            let default_bar_h = (layout.chrome_bar_rect.height as f32 / font_scale)
                .max(48.0)
                .min((content_rect.height() * 0.45).max(48.0));
            egui::Panel::bottom("rust_browser_bottom_bar")
                .default_size(default_bar_h)
                .frame(nav_frame)
                .show(ui, |ui| {
                    tab_drawer_toggle_rect = render_top_nav_bar(
                        ui,
                        shell,
                        &palette,
                        drawer_state,
                        &mut result,
                        keyboard_moved_focus,
                    );
                });
        }
    }

    // 1b. Dedicated AI Agent / Headless Grounding / Waiting-for-Human mode banner
    result.active_mode_banner_visible =
        render_active_mode_banner(ui, shell, &palette, drawer_state, &mut result);

    // 2. Non-blocking CompatibilityNotice banners (never steal keyboard focus)
    if !shell.compatibility_notices().is_empty() {
        egui::Panel::top("rust_browser_compatibility_notices")
            .frame(nav_bar::apply_safe_area_margins(
                egui::Frame::side_top_panel(ui.style())
                    .fill(palette.notice_bg)
                    .stroke(egui::Stroke::new(1.0, palette.notice_border))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
                safe_left,
                safe_right,
                0,
                0,
            ))
            .show(ui, |ui| {
                for notice in shell.compatibility_notices() {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("Compatibility notice ({}):", notice.feature));
                        ui.label(&notice.message);
                        ui.weak(&notice.non_circumvention_disclosure);
                    });
                }
            });
    }

    // 3. Bottom Status Bar (GPU/CPU surface status + Accessibility Tree status)
    let status_bottom_inset = match layout.chrome_placement {
        ChromePlacement::TopAddressBar => safe_bottom,
        ChromePlacement::BottomReachableBar => 0,
    };
    let status_panel = egui::Panel::bottom("rust_browser_status_bar")
        .frame(nav_bar::apply_safe_area_margins(
            egui::Frame::side_top_panel(ui.style())
                .fill(palette.surface_container_low)
                .inner_margin(egui::Margin::symmetric(12, 4)),
            safe_left,
            safe_right,
            0,
            status_bottom_inset,
        ))
        .show(ui, |ui| {
            render_status_bar(ui, shell, &palette, attachment, viewport_binding);
        });
    record_chrome_bounds(
        ui,
        shell,
        &mut result,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
        status_panel.response.rect,
    );

    // 4. Left Vertical Tab Tree Sidebar (clamped from ResponsiveLayout::tab_sidebar_rect)
    if layout.show_tab_sidebar && !shell.is_tab_sidebar_collapsed() {
        let (default_w, min_w, max_w) =
            nav_bar::clamped_sidebar_widths(content_rect.width(), &layout, font_scale);
        let sidebar_top_inset = match layout.chrome_placement {
            ChromePlacement::TopAddressBar => 0,
            ChromePlacement::BottomReachableBar => safe_top,
        };
        let tab_panel = egui::Panel::left("rust_browser_tab_tree_sidebar")
            .default_size(default_w)
            .min_size(min_w)
            .max_size(max_w)
            .frame(nav_bar::apply_safe_area_margins(
                egui::Frame::side_top_panel(ui.style())
                    .fill(palette.surface_container_low)
                    .inner_margin(egui::Margin::same(8)),
                safe_left,
                0,
                sidebar_top_inset,
                0,
            ))
            .show(ui, |ui| {
                let _ = render_tab_tree_contents(ui, shell, &palette, &mut result, false);
            });
        record_chrome_bounds(
            ui,
            shell,
            &mut result,
            AccessKitBridge::TAB_TREE_NODE_ID,
            tab_panel.response.rect,
        );
    }

    // 5. Collapsible Drawer (right pane on Desktop/Tablet, bottom sheet on PhoneCompactSinglePane)
    let active_drawer = shell.active_drawer();
    let tab_context_open = shell.is_tab_context_panel_open();
    if drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
        || tab_context_open
        || active_drawer.is_some()
    {
        result.right_drawer_visible = true;
        drawer_state.begin_drawer_focus_frame();
        let drawer_rect = if layout.mode == LayoutMode::PhoneCompactSinglePane {
            let (default_h, min_h, max_h) =
                nav_bar::clamped_bottom_sheet_heights(content_rect.height(), &layout, font_scale);
            egui::Panel::bottom("rust_browser_bottom_sheet_drawer")
                .default_size(default_h)
                .min_size(min_h)
                .max_size(max_h)
                .frame(nav_bar::apply_safe_area_margins(
                    egui::Frame::side_top_panel(ui.style())
                        .fill(palette.surface_container_low)
                        .inner_margin(egui::Margin::same(10)),
                    safe_left,
                    safe_right,
                    0,
                    0,
                ))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("rust_browser_bottom_sheet_scroll")
                        .show(ui, |ui| {
                            render_active_drawer_body(
                                ui,
                                shell,
                                drawer_state,
                                active_drawer,
                                tab_context_open,
                                &mut result,
                            );
                        });
                })
                .response
                .rect
        } else {
            let (default_w, min_w, max_w) =
                nav_bar::clamped_right_drawer_widths(content_rect.width(), &layout, font_scale);
            let drawer_top_inset = match layout.chrome_placement {
                ChromePlacement::TopAddressBar => 0,
                ChromePlacement::BottomReachableBar => safe_top,
            };
            egui::Panel::right("rust_browser_right_drawer")
                .default_size(default_w)
                .min_size(min_w)
                .max_size(max_w)
                .frame(nav_bar::apply_safe_area_margins(
                    egui::Frame::side_top_panel(ui.style())
                        .fill(palette.surface_container_low)
                        .inner_margin(egui::Margin::same(12)),
                    0,
                    safe_right,
                    drawer_top_inset,
                    0,
                ))
                .show(ui, |ui| {
                    render_active_drawer_body(
                        ui,
                        shell,
                        drawer_state,
                        active_drawer,
                        tab_context_open,
                        &mut result,
                    );
                })
                .response
                .rect
        };
        let drawer_node_id = if drawer_state.settings_open {
            Some(AccessKitBridge::SETTINGS_PANEL_NODE_ID)
        } else if drawer_state.media_editor_open {
            Some(AccessKitBridge::MEDIA_EDITOR_SECTION_NODE_ID)
        } else if drawer_state.metadata_inspector_open {
            Some(AccessKitBridge::METADATA_INSPECTOR_SECTION_NODE_ID)
        } else if tab_context_open {
            Some(AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID)
        } else {
            active_drawer.map(|d| match d {
                BrowserDrawerKind::Bookmarks => AccessKitBridge::BOOKMARKS_DRAWER_NODE_ID,
                BrowserDrawerKind::History => AccessKitBridge::HISTORY_DRAWER_NODE_ID,
                BrowserDrawerKind::Downloads => AccessKitBridge::DOWNLOADS_DRAWER_NODE_ID,
                BrowserDrawerKind::AiInspector => AccessKitBridge::AI_INSPECTOR_PANEL_NODE_ID,
                BrowserDrawerKind::ActionLog => AccessKitBridge::ACTION_LOG_PANEL_NODE_ID,
            })
        };
        if let Some(node_id) = drawer_node_id {
            record_chrome_bounds(ui, shell, &mut result, node_id, drawer_rect);
        }
    } else {
        drawer_state.clear_drawer_focus_frame();
    }

    // 6. Central Web Content Viewport
    let viewport_top_inset = match layout.chrome_placement {
        ChromePlacement::TopAddressBar => 0,
        ChromePlacement::BottomReachableBar => safe_top,
    };
    egui::CentralPanel::default()
        .frame(nav_bar::apply_safe_area_margins(
            viewport_panel_frame(ui, shell, &palette),
            0,
            0,
            viewport_top_inset,
            0,
        ))
        .show(ui, |ui| {
            let rect = ui.available_rect_before_wrap();
            result.viewport_rect_points =
                Some([rect.min.x, rect.min.y, rect.width(), rect.height()]);
            record_chrome_bounds(
                ui,
                shell,
                &mut result,
                AccessKitBridge::WEB_VIEWPORT_NODE_ID,
                rect,
            );
            render_central_viewport(ui, shell, viewport_binding, &mut result);
            if shell.focus_state().focus_visible == FocusVisibleMode::Keyboard
                && shell.focus_state().active_target == ChromeFocusTarget::WebViewport
                && rect.width() > 8.0
                && rect.height() > 8.0
            {
                paint_focus_ring(ui, &palette, rect.shrink(4.0));
            }
        });

    // 6b. Compact Slide-Over Tab Drawer Overlay (when sidebar is hidden and drawer is open)
    nav_bar::render_tab_drawer_overlay(
        ui,
        shell,
        &palette,
        &mut result,
        was_tab_drawer_open,
        tab_drawer_toggle_rect,
    );

    // 6c. Non-blocking floating Find-in-Page bar (strictly below SafetyPromptModel priority)
    find_bar::render_find_in_page_overlay(
        ui.ctx(),
        shell,
        &palette,
        result.viewport_rect_points,
        &mut result,
    );

    // 7. Blocking SafetyPromptModel Modal Overlay (Granular Pre-Auth / Taint / Handoff)
    if shell.active_safety_prompt().is_some() {
        result.safety_prompt_visible = true;
        render_safety_prompt_modal(ui.ctx(), shell, &palette, &mut result);
    }

    if keyboard_moved_focus {
        sync_egui_focus_from_shell(ui.ctx(), shell, drawer_state);
    }

    result
}

fn render_active_drawer_body(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    active_drawer: Option<BrowserDrawerKind>,
    tab_context_open: bool,
    result: &mut ChromeRenderResult,
) {
    if drawer_state.settings_open {
        render_settings_drawer(ui, shell, drawer_state, result);
    } else if drawer_state.media_editor_open {
        render_media_editor_drawer(ui, shell, drawer_state, result);
    } else if drawer_state.metadata_inspector_open {
        render_metadata_inspector_drawer(ui, shell, drawer_state, result);
    } else if tab_context_open {
        render_tab_context_drawer(ui, shell, drawer_state, result);
    } else if let Some(drawer) = active_drawer {
        render_utility_drawer(ui, shell, drawer, drawer_state, result);
    }
}

fn render_top_nav_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
) -> Option<egui::Rect> {
    top_nav::render_top_nav_bar(
        ui,
        shell,
        palette,
        drawer_state,
        result,
        keyboard_moved_focus,
    )
}

pub(super) fn render_tab_tree_contents(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
    show_close_button: bool,
) -> bool {
    let target_px = responsive_min_target_px(shell);
    let total_tabs = shell.tab_tree().nodes.len();
    let mut close_drawer_clicked = false;
    let header_resp = ui.horizontal(|ui| {
        ui.strong("Tab Tree");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if show_close_button
                && ui
                    .add_sized([target_px, target_px], egui::Button::new("×"))
                    .on_hover_text("Close Tab Drawer")
                    .clicked()
            {
                close_drawer_clicked = true;
            }
            let suffix = if total_tabs == 1 { "Tab" } else { "Tabs" };
            ui.weak(format!("{total_tabs} Open {suffix}"));
        });
    });
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::TabTree,
        header_resp.response.rect,
    );
    ui.separator();

    let visible_tabs: Vec<(TabId, String, usize, bool)> = shell
        .tab_tree()
        .visible_nodes()
        .into_iter()
        .map(|n| (n.tab_id, n.title.clone(), n.depth, n.active))
        .collect();

    let mut close_tab_id: Option<TabId> = None;
    let scroll_height = (ui.available_height() - (target_px + 16.0)).max(40.0);
    egui::ScrollArea::vertical()
        .max_height(scroll_height)
        .show(ui, |ui| {
            for (tab_id, title, depth, active) in visible_tabs {
                let indent_px = f32::from(u16::try_from(depth).unwrap_or(8).min(8)) * 14.0;
                ui.horizontal(|ui| {
                    ui.add_space(indent_px);
                    let display_title = if title.trim().is_empty() {
                        "New Tab".to_owned()
                    } else {
                        title
                    };
                    let tab_width = (ui.available_width() - target_px - 8.0).max(40.0);
                    let label = muted_selectable_text(&display_title, active, palette);
                    let tab_resp = ui
                        .add_sized(
                            [tab_width, target_px],
                            egui::Button::selectable(active, label).truncate(),
                        )
                        .on_hover_text(&display_title);
                    record_chrome_bounds(
                        ui,
                        shell,
                        result,
                        AccessKitBridge::tab_node_id(tab_id),
                        tab_resp.rect,
                    );
                    paint_focus_ring_if_focused(
                        ui,
                        shell,
                        palette,
                        ChromeFocusTarget::TabItem(tab_id),
                        tab_resp.rect,
                    );
                    if tab_resp.clicked() {
                        result.actions.push(ChromeRenderAction::SelectTab(tab_id));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized([target_px, target_px], egui::Button::new("×"))
                            .on_hover_text("Close tab")
                            .clicked()
                        {
                            close_tab_id = Some(tab_id);
                        }
                    });
                });
            }
        });

    if let Some(tab_id) = close_tab_id {
        let _ = shell.close_tab(tab_id);
    }

    ui.separator();
    let new_tab_resp = ui.add_sized(
        [ui.available_width(), target_px.max(32.0)],
        egui::Button::new("+ New Tab"),
    );
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        new_tab_resp.rect,
    );
    paint_focus_ring_if_focused(
        ui,
        shell,
        palette,
        ChromeFocusTarget::NewTabButton,
        new_tab_resp.rect,
    );
    if new_tab_resp.clicked() {
        let _ = shell.new_tab();
    }
    close_drawer_clicked
}

/// Computes the aspect-ratio-preserving fitted display size `(width, height)` in logical points
/// for a texture of pixel dimensions `(tex_width, tex_height)` inside a container of
/// `available_size` logical points.
///
/// The returned dimensions never exceed `available_size` on either axis and preserve
/// `tex_width / tex_height` without stretching or distortion. Non-finite or non-positive
/// `available_size` clamps safely to `(0.0, 0.0)`, and a zero texture dimension falls back
/// to the clamped `available_size`.
#[must_use]
pub fn fit_viewport_texture_size(
    available_size: egui::Vec2,
    texture_dimensions: (u32, u32),
) -> egui::Vec2 {
    let avail_w = if available_size.x.is_finite() {
        available_size.x.max(0.0)
    } else {
        0.0
    };
    let avail_h = if available_size.y.is_finite() {
        available_size.y.max(0.0)
    } else {
        0.0
    };
    if avail_w <= 0.0 || avail_h <= 0.0 {
        return egui::vec2(0.0, 0.0);
    }
    let (tex_w, tex_h) = texture_dimensions;
    if tex_w == 0 || tex_h == 0 {
        return egui::vec2(avail_w, avail_h);
    }
    let tex_w_f = tex_w as f32;
    let tex_h_f = tex_h as f32;
    let scale = (avail_w / tex_w_f).min(avail_h / tex_h_f);
    egui::vec2(
        (tex_w_f * scale).min(avail_w),
        (tex_h_f * scale).min(avail_h),
    )
}

fn render_central_viewport(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    viewport_binding: Option<ViewportSurfaceBinding>,
    result: &mut ChromeRenderResult,
) {
    let viewport_rect = ui.available_rect_before_wrap();
    let has_blocking_overlay = shell.active_safety_prompt().is_some()
        || (!shell.layout().show_tab_sidebar
            && (shell.is_tab_drawer_open() || shell.active_drawer().is_some()));
    if !has_blocking_overlay && ui.rect_contains_pointer(viewport_rect) {
        let delta = ui.input(|i| i.smooth_scroll_delta);
        if delta.x.is_finite()
            && delta.y.is_finite()
            && (delta.x.abs() > f32::EPSILON || delta.y.abs() > f32::EPSILON)
        {
            result.actions.push(ChromeRenderAction::ScrollViewport {
                delta_x: delta.x,
                delta_y: delta.y,
            });
        }
    }
    if let Some(binding) = viewport_binding {
        let (tex_w, tex_h) = binding.dimensions();
        let fitted = fit_viewport_texture_size(viewport_rect.size(), (tex_w, tex_h));
        if fitted.x > 0.0 && fitted.y > 0.0 {
            let intrinsic = if tex_w > 0 && tex_h > 0 {
                egui::vec2(tex_w as f32, tex_h as f32)
            } else {
                fitted
            };
            let image_rect = egui::Rect::from_center_size(viewport_rect.center(), fitted);
            let img_resp = ui.put(
                image_rect,
                egui::Image::new(egui::load::SizedTexture::new(
                    binding.texture_id(),
                    intrinsic,
                ))
                .max_size(fitted)
                .fit_to_exact_size(fitted)
                .sense(egui::Sense::click()),
            );
            if !has_blocking_overlay
                && img_resp.clicked_by(egui::PointerButton::Primary)
                && let Some(pos) = img_resp.interact_pointer_pos()
            {
                let web_rect = shell.layout().web_viewport_rect;
                let scale_x = if web_rect.width > 0 && image_rect.width() > 0.0 {
                    web_rect.width as f32 / image_rect.width()
                } else {
                    1.0
                };
                let scale_y = if web_rect.height > 0 && image_rect.height() > 0.0 {
                    web_rect.height as f32 / image_rect.height()
                } else {
                    1.0
                };
                let local_x = ((pos.x - image_rect.min.x) * scale_x).max(0.0);
                let local_y = ((pos.y - image_rect.min.y) * scale_y).max(0.0);
                if local_x.is_finite() && local_y.is_finite() {
                    result
                        .actions
                        .push(ChromeRenderAction::ClickViewport { local_x, local_y });
                }
            }
        }
    } else {
        let surface_resp = ui.interact(
            viewport_rect,
            ui.scope_id().with("central_viewport_surface"),
            egui::Sense::click(),
        );
        if !has_blocking_overlay
            && surface_resp.clicked_by(egui::PointerButton::Primary)
            && let Some(pos) = surface_resp.interact_pointer_pos()
        {
            let local_x = (pos.x - viewport_rect.min.x).max(0.0);
            let local_y = (pos.y - viewport_rect.min.y).max(0.0);
            if local_x.is_finite() && local_y.is_finite() {
                result
                    .actions
                    .push(ChromeRenderAction::ClickViewport { local_x, local_y });
            }
        }
        ui.centered_and_justified(|ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.heading(if shell.url_bar().value.is_empty() {
                    "Rust-browser"
                } else {
                    shell.url_bar().value.as_str()
                });
                ui.weak("Waiting for web engine frame surface (GPU zero-copy or CPU fallback)...");
            });
        });
    }
}

fn render_safety_prompt_modal(
    ctx: &egui::Context,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    result: &mut ChromeRenderResult,
) {
    super::safety_prompt::render_safety_prompt_modal(ctx, shell, palette, result);
}

fn render_status_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    palette: &ChromePalette,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
) {
    super::safety_prompt::render_status_bar(ui, shell, palette, attachment, viewport_binding);
}
