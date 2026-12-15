//! Desktop multi-pane `egui 0.38` chrome renderer driven directly from [`HeadlessUiShell`].
//!
//! Layout and visual hierarchy follow the approved Stitch desktop mockup
//! (`1cbda7d404984d098b36f89545d06853`) and WCAG 2.2 Level AA guardrails (minimum 24 logical
//! pixel interactive targets, high-contrast option, font scaling, and safe Escape dismissal
//! of blocking safety prompts).

use std::collections::BTreeMap;

use browser_core::{ControlMode, TabId};

use crate::accessibility::{AccessKitBridge, ChromeFocusTarget, ViewportBounds};
use crate::browsing::BrowserDrawerKind;
use crate::host::SurfaceAttachmentState;
use crate::input::InputEvent;
use crate::safety_prompt::{PreAuthDecisionCommand, SafetyPromptActionKind};
use crate::settings::GranularSettingsModel;
use crate::shell::{HeadlessUiShell, UiShell};
use crate::wgpu_host::drawers::{
    ChromeDrawerInputState, render_settings_drawer, render_utility_drawer,
};
use crate::wgpu_host::keyboard::{
    record_chrome_bounds, route_desktop_keyboard_events, safety_prompt_message_egui_id,
    sync_egui_focus_from_shell, url_bar_egui_id,
};
use crate::wgpu_host::media_and_metadata::{
    render_media_editor_drawer, render_metadata_inspector_drawer,
};
use crate::wgpu_host::tab_context::render_tab_context_drawer;
use crate::wgpu_host::viewport::ViewportSurfaceBinding;

/// Surface container low background (`#f2f3ff`) from the approved desktop design system.
const COLOR_SURFACE_CONTAINER_LOW: egui::Color32 = egui::Color32::from_rgb(0xf2, 0xf3, 0xff);
/// Surface container background (`#eaedff`) for address bar and segmented controls.
const COLOR_SURFACE_CONTAINER: egui::Color32 = egui::Color32::from_rgb(0xea, 0xed, 0xff);
/// Primary brand indigo (`#3525cd`).
const COLOR_PRIMARY: egui::Color32 = egui::Color32::from_rgb(0x35, 0x25, 0xcd);
/// Crimson Emergency Stop fill (`#bb0112`).
const COLOR_EMERGENCY_CRIMSON: egui::Color32 = egui::Color32::from_rgb(0xbb, 0x01, 0x12);
/// Primary text on light surfaces (`#131b2e`).
const COLOR_ON_SURFACE: egui::Color32 = egui::Color32::from_rgb(0x13, 0x1b, 0x2e);
/// Muted secondary text (`#464555`).
const COLOR_ON_SURFACE_VARIANT: egui::Color32 = egui::Color32::from_rgb(0x46, 0x45, 0x55);
/// Subtle outline border (`#c7c4d8`).
const COLOR_OUTLINE_VARIANT: egui::Color32 = egui::Color32::from_rgb(0xc7, 0xc4, 0xd8);
/// Soft compatibility warning banner fill.
const COLOR_NOTICE_BG: egui::Color32 = egui::Color32::from_rgb(0xff, 0xf4, 0xe5);
/// Warning banner border color.
const COLOR_NOTICE_BORDER: egui::Color32 = egui::Color32::from_rgb(0xb4, 0x53, 0x09);

/// Minimum WCAG 2.2 SC 2.5.8 target size in logical pixels.
const MIN_TARGET_PX: f32 = 24.0;

/// User-triggered desktop chrome action emitted during an `egui` frame for consumption by the
/// application coordinator.
#[derive(Debug, Clone, PartialEq)]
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
    /// Operator removed a bookmark entry by ID in the Bookmarks drawer.
    RemoveBookmark(u64),
    /// Operator removed a browsing history entry by ID in the History drawer.
    RemoveHistoryEntry(u64),
    /// Operator cleared browsing history in the History drawer.
    ClearHistory,
    /// Operator removed a download item by ID in the Downloads drawer.
    RemoveDownload(u64),
    /// Operator selected a recently inspected file in the File Metadata Inspector drawer.
    SelectRecentInspectedFile(usize),
    /// Operator scrolled the central web content viewport (in logical points; negative `delta_y` scrolls down).
    ScrollViewport {
        /// Horizontal scroll delta in logical points.
        delta_x: f32,
        /// Vertical scroll delta in logical points.
        delta_y: f32,
    },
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
    /// Live physical-pixel chrome widget bounds captured for [`AccessKitBridge`] when
    /// accessibility is attached (empty when detached to avoid per-frame allocations).
    pub chrome_bounds: BTreeMap<accesskit::NodeId, ViewportBounds>,
}

/// Applies the approved Stitch desktop light (or high-contrast) theme and `font_scale` to `ctx`.
pub fn apply_desktop_theme(ctx: &egui::Context, shell: &HeadlessUiShell) {
    let settings = shell.settings();
    let mut visuals = if settings.high_contrast_mode {
        let mut hc = egui::Visuals::light();
        hc.panel_fill = egui::Color32::WHITE;
        hc.window_fill = egui::Color32::WHITE;
        hc.override_text_color = Some(egui::Color32::BLACK);
        hc.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.5, egui::Color32::BLACK);
        hc.widgets.inactive.bg_stroke = egui::Stroke::new(1.5, egui::Color32::BLACK);
        hc
    } else {
        let mut light = egui::Visuals::light();
        light.panel_fill = COLOR_SURFACE_CONTAINER_LOW;
        light.window_fill = egui::Color32::WHITE;
        light.extreme_bg_color = COLOR_SURFACE_CONTAINER;
        light.override_text_color = Some(COLOR_ON_SURFACE);
        light.selection.bg_fill = COLOR_PRIMARY;
        light.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, COLOR_OUTLINE_VARIANT);
        light
    };
    visuals.window_corner_radius = egui::CornerRadius::same(8);
    ctx.set_visuals(visuals);
    ctx.set_zoom_factor(settings.sanitized_font_scale());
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
    apply_desktop_theme(ui.ctx(), shell);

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

    // 1. Top Navigation Bar (URL/omnibox, Back/Forward/Reload-Stop, Handoff switch, Emergency Stop, Drawers)
    egui::Panel::top("rust_browser_top_bar")
        .frame(
            egui::Frame::side_top_panel(ui.style())
                .fill(COLOR_SURFACE_CONTAINER_LOW)
                .inner_margin(egui::Margin::symmetric(10, 6)),
        )
        .show(ui, |ui| {
            render_top_nav_bar(ui, shell, drawer_state, &mut result, keyboard_moved_focus);
        });

    // 2. Non-blocking CompatibilityNotice banners (never steal keyboard focus)
    if !shell.compatibility_notices().is_empty() {
        egui::Panel::top("rust_browser_compatibility_notices")
            .frame(
                egui::Frame::side_top_panel(ui.style())
                    .fill(COLOR_NOTICE_BG)
                    .stroke(egui::Stroke::new(1.0, COLOR_NOTICE_BORDER))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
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
    let status_panel = egui::Panel::bottom("rust_browser_status_bar")
        .frame(
            egui::Frame::side_top_panel(ui.style())
                .fill(COLOR_SURFACE_CONTAINER_LOW)
                .inner_margin(egui::Margin::symmetric(12, 4)),
        )
        .show(ui, |ui| {
            render_status_bar(ui, shell, attachment, viewport_binding);
        });
    record_chrome_bounds(
        ui,
        shell,
        &mut result,
        AccessKitBridge::LIVE_ANNOUNCEMENT_NODE_ID,
        status_panel.response.rect,
    );

    // 4. Left Vertical Tab Tree Sidebar (240px wide, matching Stitch mockup)
    if shell.layout().show_tab_sidebar && !shell.is_tab_sidebar_collapsed() {
        let tab_panel = egui::Panel::left("rust_browser_tab_tree_sidebar")
            .default_size(240.0)
            .min_size(180.0)
            .max_size(360.0)
            .frame(
                egui::Frame::side_top_panel(ui.style())
                    .fill(COLOR_SURFACE_CONTAINER_LOW)
                    .inner_margin(egui::Margin::same(8)),
            )
            .show(ui, |ui| {
                render_tab_tree_sidebar(ui, shell, &mut result);
            });
        record_chrome_bounds(
            ui,
            shell,
            &mut result,
            AccessKitBridge::TAB_TREE_NODE_ID,
            tab_panel.response.rect,
        );
    }

    // 5. Right Collapsible Drawer (Settings, Media Editor, Metadata Inspector, Dual Tab Context, OR utility drawer)
    let active_drawer = shell.active_drawer();
    let tab_context_open = shell.is_tab_context_panel_open();
    if drawer_state.settings_open
        || drawer_state.media_editor_open
        || drawer_state.metadata_inspector_open
        || tab_context_open
        || active_drawer.is_some()
    {
        result.right_drawer_visible = true;
        let drawer_panel = egui::Panel::right("rust_browser_right_drawer")
            .default_size(280.0)
            .min_size(240.0)
            .max_size(440.0)
            .frame(
                egui::Frame::side_top_panel(ui.style())
                    .fill(COLOR_SURFACE_CONTAINER_LOW)
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ui, |ui| {
                if drawer_state.settings_open {
                    render_settings_drawer(ui, shell, drawer_state, &mut result);
                } else if drawer_state.media_editor_open {
                    render_media_editor_drawer(ui, shell, drawer_state, &mut result);
                } else if drawer_state.metadata_inspector_open {
                    render_metadata_inspector_drawer(ui, shell, drawer_state, &mut result);
                } else if tab_context_open {
                    render_tab_context_drawer(ui, shell, &mut result);
                } else if let Some(drawer) = active_drawer {
                    render_utility_drawer(ui, shell, drawer, drawer_state, &mut result);
                }
            });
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
            record_chrome_bounds(ui, shell, &mut result, node_id, drawer_panel.response.rect);
        }
    }

    // 6. Central Elevated White Web Content Viewport
    egui::CentralPanel::default()
        .frame(
            egui::Frame::central_panel(ui.style())
                .fill(egui::Color32::WHITE)
                .inner_margin(egui::Margin::same(0)),
        )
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
        });

    // 7. Blocking SafetyPromptModel Modal Overlay (Granular Pre-Auth / Taint / Handoff)
    if shell.active_safety_prompt().is_some() {
        result.safety_prompt_visible = true;
        render_safety_prompt_modal(ui.ctx(), shell, &mut result);
    }

    if keyboard_moved_focus {
        sync_egui_focus_from_shell(ui.ctx(), shell);
    }

    result
}

fn render_top_nav_bar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    drawer_state: &mut ChromeDrawerInputState,
    result: &mut ChromeRenderResult,
    keyboard_moved_focus: bool,
) {
    ui.horizontal(|ui| {
        ui.strong("Rust-browser");
        ui.add_space(4.0);

        let nav = shell.navigation_state();
        let back_resp = ui
            .add_enabled(
                nav.can_go_back,
                egui::Button::new("←").min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
            )
            .on_hover_text("Back");
        record_chrome_bounds(
            ui,
            shell,
            result,
            AccessKitBridge::BACK_BUTTON_NODE_ID,
            back_resp.rect,
        );
        if back_resp.clicked() {
            let _ = shell.navigate_back();
        }
        let fwd_resp = ui
            .add_enabled(
                nav.can_go_forward,
                egui::Button::new("→").min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
            )
            .on_hover_text("Forward");
        record_chrome_bounds(
            ui,
            shell,
            result,
            AccessKitBridge::FORWARD_BUTTON_NODE_ID,
            fwd_resp.rect,
        );
        if fwd_resp.clicked() {
            let _ = shell.navigate_forward();
        }
        let reload_label = if nav.is_loading { "×" } else { "↻" };
        let reload_tip = if nav.is_loading {
            "Stop loading"
        } else {
            "Reload"
        };
        let reload_resp = ui
            .add(egui::Button::new(reload_label).min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)))
            .on_hover_text(reload_tip);
        record_chrome_bounds(
            ui,
            shell,
            result,
            AccessKitBridge::RELOAD_STOP_BUTTON_NODE_ID,
            reload_resp.rect,
        );
        if reload_resp.clicked() {
            let _ = shell.reload_or_stop();
        }

        // Security lock indicator + Address Bar omnibox
        let lock_text = if shell.url_bar().is_secure {
            "HTTPS"
        } else {
            "URL"
        };
        ui.colored_label(
            if shell.url_bar().is_secure {
                COLOR_PRIMARY
            } else {
                COLOR_ON_SURFACE_VARIANT
            },
            lock_text,
        );

        let mut url_draft = shell.url_bar().value.clone();
        let address_width = (ui.available_width() - 420.0).max(160.0);
        let url_resp = ui.add_sized(
            [address_width, 28.0],
            egui::TextEdit::singleline(&mut url_draft)
                .id(url_bar_egui_id())
                .hint_text("Enter URL or search..."),
        );
        record_chrome_bounds(
            ui,
            shell,
            result,
            AccessKitBridge::URL_BAR_NODE_ID,
            url_resp.rect,
        );
        if !keyboard_moved_focus && url_resp.gained_focus() {
            shell.set_focus(ChromeFocusTarget::UrlBar);
        }
        if url_resp.changed() {
            shell.set_url_bar_draft(url_draft);
        }
        if url_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            let _ = shell.submit_url_bar();
        }

        // Right-aligned Handoff Switch, Crimson Emergency Stop, Drawers, and Settings
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Settings toggle button
            let settings_btn = egui::Button::new("⚙")
                .selected(drawer_state.settings_open)
                .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX));
            if ui.add(settings_btn).on_hover_text("Settings").clicked() {
                drawer_state.settings_open = !drawer_state.settings_open;
                if drawer_state.settings_open {
                    if drawer_state.previous_focus.is_none() {
                        drawer_state.previous_focus = Some(shell.focus_state().active_target);
                    }
                    drawer_state.media_editor_open = false;
                    drawer_state.metadata_inspector_open = false;
                    shell.set_focus(ChromeFocusTarget::SettingsPanel);
                } else if let Some(prev) = drawer_state.previous_focus.take() {
                    shell.set_focus(prev);
                }
            }

            // File Metadata Inspector toggle button
            if ui
                .add(
                    egui::Button::new("Meta")
                        .selected(drawer_state.metadata_inspector_open)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                )
                .on_hover_text("Universal File Metadata & Properties Inspector")
                .clicked()
            {
                drawer_state.metadata_inspector_open = !drawer_state.metadata_inspector_open;
                if drawer_state.metadata_inspector_open {
                    if drawer_state.previous_focus.is_none() {
                        drawer_state.previous_focus = Some(shell.focus_state().active_target);
                    }
                    drawer_state.settings_open = false;
                    drawer_state.media_editor_open = false;
                    shell.set_focus(ChromeFocusTarget::MetadataInspectorPanel);
                } else if let Some(prev) = drawer_state.previous_focus.take() {
                    shell.set_focus(prev);
                }
            }

            // Post-Capture Media Editor toggle button
            if ui
                .add(
                    egui::Button::new("Media")
                        .selected(drawer_state.media_editor_open)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                )
                .on_hover_text("Post-Capture Screenshot & Video Editor")
                .clicked()
            {
                drawer_state.media_editor_open = !drawer_state.media_editor_open;
                if drawer_state.media_editor_open {
                    if drawer_state.previous_focus.is_none() {
                        drawer_state.previous_focus = Some(shell.focus_state().active_target);
                    }
                    drawer_state.settings_open = false;
                    drawer_state.metadata_inspector_open = false;
                    shell.set_focus(ChromeFocusTarget::MediaEditorPanel);
                } else if let Some(prev) = drawer_state.previous_focus.take() {
                    shell.set_focus(prev);
                }
            }

            // Dual/Secondary Tab Context toggle button
            let ctx_open = !drawer_state.settings_open
                && !drawer_state.media_editor_open
                && !drawer_state.metadata_inspector_open
                && shell.is_tab_context_panel_open();
            let ctx_tip = format!(
                "Dual Tab Context: {} | {}",
                shell.tab_context_panel().active_mode_badge(),
                shell.tab_context_panel().sandbox_invariant_badge()
            );
            if ui
                .add(
                    egui::Button::new("Ctx")
                        .selected(ctx_open)
                        .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                )
                .on_hover_text(ctx_tip)
                .clicked()
            {
                drawer_state.settings_open = false;
                drawer_state.media_editor_open = false;
                drawer_state.metadata_inspector_open = false;
                if ctx_open {
                    shell.close_tab_context_panel();
                } else {
                    shell.open_tab_context_panel();
                }
            }

            // Utility & AI drawer toggles
            for (drawer, short_label) in [
                (BrowserDrawerKind::ActionLog, "Log"),
                (BrowserDrawerKind::AiInspector, "AI"),
                (BrowserDrawerKind::Downloads, "DL"),
                (BrowserDrawerKind::History, "Hist"),
                (BrowserDrawerKind::Bookmarks, "BM"),
            ] {
                let is_open = !drawer_state.settings_open
                    && !drawer_state.media_editor_open
                    && !drawer_state.metadata_inspector_open
                    && !shell.is_tab_context_panel_open()
                    && shell.active_drawer() == Some(drawer);
                if ui
                    .add(
                        egui::Button::new(short_label)
                            .selected(is_open)
                            .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    )
                    .on_hover_text(drawer.accessible_name())
                    .clicked()
                {
                    drawer_state.settings_open = false;
                    drawer_state.media_editor_open = false;
                    drawer_state.metadata_inspector_open = false;
                    if shell.is_tab_context_panel_open() {
                        shell.close_tab_context_panel();
                    }
                    if is_open {
                        shell.close_drawer();
                    } else {
                        shell.open_drawer(drawer);
                    }
                }
            }

            // Crimson Emergency Stop button
            let stop_btn = egui::Button::new(
                egui::RichText::new("Emergency Stop")
                    .color(egui::Color32::WHITE)
                    .strong(),
            )
            .fill(COLOR_EMERGENCY_CRIMSON)
            .min_size(egui::vec2(MIN_TARGET_PX, 28.0));
            let stop_resp = ui
                .add(stop_btn)
                .on_hover_text("Halt AI agent immediately and activate Zero-Token Sleep");
            record_chrome_bounds(
                ui,
                shell,
                result,
                AccessKitBridge::EMERGENCY_STOP_NODE_ID,
                stop_resp.rect,
            );
            if stop_resp.clicked() {
                let _ = shell.handle_input_command(InputEvent::EmergencyStopHotkey);
                result.actions.push(ChromeRenderAction::EmergencyStop);
            }

            // Segmented Handoff Switch (Human vs AI Agent Mode vs Headless Grounding)
            let handoff_switch = shell.handoff_switch();
            let is_waiting = handoff_switch.waiting_for_human;
            let active_mode = handoff_switch.active_mode;
            let is_headless = !is_waiting && active_mode == ControlMode::HeadlessGrounding;
            let is_ai = !is_waiting && active_mode == ControlMode::AutonomousAgent;
            let is_human = !is_waiting && active_mode == ControlMode::HumanGui;

            let headless_btn =
                egui::Button::new(egui::RichText::new("Headless").color(if is_headless {
                    COLOR_PRIMARY
                } else {
                    COLOR_ON_SURFACE_VARIANT
                }))
                .selected(is_headless)
                .min_size(egui::vec2(MIN_TARGET_PX, 26.0));
            let headless_resp = ui
                .add(headless_btn)
                .on_hover_text("Detach desktop window and continue in Headless Grounding mode");
            if headless_resp.clicked() && !is_headless {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::HeadlessGrounding,
                ));
            }

            let ai_btn = egui::Button::new(egui::RichText::new("AI Agent Mode").color(if is_ai {
                COLOR_PRIMARY
            } else {
                COLOR_ON_SURFACE_VARIANT
            }))
            .selected(is_ai)
            .min_size(egui::vec2(MIN_TARGET_PX, 26.0));
            let ai_resp = ui.add(ai_btn);
            if ai_resp.clicked() && !is_ai {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::AutonomousAgent,
                ));
            }

            let human_btn = egui::Button::new(egui::RichText::new("Human").color(if is_human {
                COLOR_PRIMARY
            } else {
                COLOR_ON_SURFACE_VARIANT
            }))
            .selected(is_human)
            .min_size(egui::vec2(MIN_TARGET_PX, 26.0));
            let human_resp = ui.add(human_btn);
            if human_resp.clicked() && !is_human {
                result.actions.push(ChromeRenderAction::RequestControlMode(
                    ControlMode::HumanGui,
                ));
            }
            let handoff_union = headless_resp
                .rect
                .union(ai_resp.rect)
                .union(human_resp.rect);
            record_chrome_bounds(
                ui,
                shell,
                result,
                AccessKitBridge::HANDOFF_SWITCH_NODE_ID,
                handoff_union,
            );
        });
    });
}

fn render_tab_tree_sidebar(
    ui: &mut egui::Ui,
    shell: &mut HeadlessUiShell,
    result: &mut ChromeRenderResult,
) {
    let total_tabs = shell.tab_tree().nodes.len();
    ui.horizontal(|ui| {
        ui.strong("Tab Tree");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let suffix = if total_tabs == 1 { "Tab" } else { "Tabs" };
            ui.weak(format!("{total_tabs} Open {suffix}"));
        });
    });
    ui.separator();

    let visible_tabs: Vec<(TabId, String, usize, bool)> = shell
        .tab_tree()
        .visible_nodes()
        .into_iter()
        .map(|n| (n.tab_id, n.title.clone(), n.depth, n.active))
        .collect();

    let mut close_tab_id: Option<TabId> = None;
    let scroll_height = (ui.available_height() - 40.0).max(40.0);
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
                    let label = if active {
                        egui::RichText::new(display_title)
                            .color(COLOR_PRIMARY)
                            .strong()
                    } else {
                        egui::RichText::new(display_title).color(COLOR_ON_SURFACE_VARIANT)
                    };
                    let tab_resp = ui.add(
                        egui::Button::selectable(active, label)
                            .min_size(egui::vec2(MIN_TARGET_PX, MIN_TARGET_PX)),
                    );
                    record_chrome_bounds(
                        ui,
                        shell,
                        result,
                        AccessKitBridge::tab_node_id(tab_id),
                        tab_resp.rect,
                    );
                    if tab_resp.clicked() {
                        result.actions.push(ChromeRenderAction::SelectTab(tab_id));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_sized([MIN_TARGET_PX, MIN_TARGET_PX], egui::Button::new("×"))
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
    let new_tab_resp = ui.add_sized([ui.available_width(), 32.0], egui::Button::new("+ New Tab"));
    record_chrome_bounds(
        ui,
        shell,
        result,
        AccessKitBridge::NEW_TAB_BUTTON_NODE_ID,
        new_tab_resp.rect,
    );
    if new_tab_resp.clicked() {
        let _ = shell.new_tab();
    }
}

fn render_central_viewport(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    viewport_binding: Option<ViewportSurfaceBinding>,
    result: &mut ChromeRenderResult,
) {
    let viewport_rect = ui.available_rect_before_wrap();
    if ui.rect_contains_pointer(viewport_rect) {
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
        let size = ui.available_size();
        ui.add(
            egui::Image::new(egui::load::SizedTexture::new(binding.texture_id(), size))
                .fit_to_exact_size(size),
        );
    } else {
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
    result: &mut ChromeRenderResult,
) {
    let Some(prompt) = shell.active_safety_prompt().cloned() else {
        return;
    };

    let mut chosen: Option<(SafetyPromptActionKind, Option<PreAuthDecisionCommand>)> = None;
    let mut updated_human_draft: Option<String> = None;
    let mut human_draft = prompt.human_message_draft.clone();
    let is_over_limit = prompt.is_human_message_over_limit();
    let counter_label = prompt.human_message_counter_label();
    let mut msg_gained_focus = false;

    let modal_resp =
        egui::Modal::new(egui::Id::unique("rust_browser_safety_prompt_modal")).show(ctx, |ui| {
            ui.set_min_width(420.0);
            ui.set_max_width(560.0);

            ui.heading(&prompt.title);
            ui.separator();
            ui.label(&prompt.description);
            ui.add_space(6.0);
            ui.weak(&prompt.provenance_or_reason);

            if let Some(agent_msg) = &prompt.agent_message {
                ui.add_space(8.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.strong("Message from AI Agent");
                    ui.label(agent_msg);
                });
            }

            if let Some(details) = &prompt.pre_auth_details {
                ui.add_space(8.0);
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!(
                            "Risk: {} ({}/100)",
                            details.risk_level, details.risk_score
                        ));
                        ui.separator();
                        ui.label(format!(
                            "Trust: {}/100 ({:?})",
                            details.trust_score, details.source_trust
                        ));
                    });
                    ui.label(format!("Origin: {}", details.origin));
                    ui.label(format!("Action: {}", details.action_kind));
                    if let Some(taint) = &details.taint_source {
                        ui.colored_label(
                            COLOR_EMERGENCY_CRIMSON,
                            format!("Taint provenance: {taint}"),
                        );
                    }
                    for reason in &details.risk_reasons {
                        ui.weak(format!("• {reason}"));
                    }
                });
            }

            ui.add_space(8.0);
            ui.strong("Optional Message to AI Agent (max 1,000 chars)");
            let msg_resp = ui.add(
                egui::TextEdit::multiline(&mut human_draft)
                    .id(safety_prompt_message_egui_id())
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .hint_text("Explain your decision or suggest an alternative for the agent..."),
            );
            record_chrome_bounds(
                ui,
                shell,
                result,
                AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
                msg_resp.rect,
            );
            if msg_resp.gained_focus() {
                msg_gained_focus = true;
            }
            if msg_resp.changed() {
                updated_human_draft = Some(human_draft.clone());
            }
            if is_over_limit {
                ui.colored_label(COLOR_EMERGENCY_CRIMSON, &counter_label);
            } else {
                ui.weak(&counter_label);
            }

            ui.add_space(12.0);
            ui.horizontal_wrapped(|ui| {
                for (action_idx, action) in prompt.actions.iter().enumerate() {
                    let btn = if action.is_default_safe {
                        egui::Button::new(
                            egui::RichText::new(&action.label)
                                .color(egui::Color32::WHITE)
                                .strong(),
                        )
                        .fill(COLOR_EMERGENCY_CRIMSON)
                        .min_size(egui::vec2(MIN_TARGET_PX, 28.0))
                    } else {
                        egui::Button::new(&action.label).min_size(egui::vec2(MIN_TARGET_PX, 28.0))
                    };
                    let btn_resp = ui.add_enabled(!is_over_limit, btn);
                    record_chrome_bounds(
                        ui,
                        shell,
                        result,
                        AccessKitBridge::safety_prompt_action_node_id(action_idx),
                        btn_resp.rect,
                    );
                    if btn_resp.clicked() {
                        chosen = Some((action.kind, action.pre_auth_decision));
                    }
                }
            });
        });
    if shell.is_accessibility_attached() {
        let ppp = ctx.pixels_per_point();
        let rect = modal_resp.response.rect;
        if ppp.is_finite() && ppp > 0.0 && rect.is_finite() {
            result.chrome_bounds.insert(
                AccessKitBridge::SAFETY_PROMPT_NODE_ID,
                ViewportBounds::new(
                    rect.min.x * ppp,
                    rect.min.y * ppp,
                    (rect.width() * ppp).max(0.0),
                    (rect.height() * ppp).max(0.0),
                ),
            );
        }
    }

    if msg_gained_focus {
        shell.set_focus(ChromeFocusTarget::SafetyPromptMessageInput);
    }

    if let Some(draft) = updated_human_draft
        && let Some(active) = shell.active_safety_prompt_mut()
    {
        active.update_human_message_draft_unvalidated(draft);
    }

    if let Some((action_kind, pre_auth)) = chosen {
        if let Some(decision) = pre_auth {
            let has_draft = shell
                .active_safety_prompt()
                .is_some_and(|p| !p.human_message_draft.is_empty());
            if has_draft {
                if shell
                    .resolve_pre_auth_prompt_with_message(decision, None)
                    .is_err()
                {
                    return;
                }
            } else {
                let _ = shell.resolve_pre_auth_prompt(decision);
            }
        } else {
            shell.dismiss_safety_prompt();
        }
        result
            .actions
            .push(ChromeRenderAction::ResolveSafetyPrompt {
                action: action_kind,
                pre_auth,
            });
    }
}

fn render_status_bar(
    ui: &mut egui::Ui,
    shell: &HeadlessUiShell,
    attachment: SurfaceAttachmentState,
    viewport_binding: Option<ViewportSurfaceBinding>,
) {
    ui.horizontal(|ui| {
        let (dot_color, surface_label) = match (attachment, viewport_binding) {
            (
                SurfaceAttachmentState::Attached { .. },
                Some(ViewportSurfaceBinding::CpuFallback { .. }),
            ) => (COLOR_NOTICE_BORDER, "CPU Fallback Surface Attached"),
            (SurfaceAttachmentState::Attached { .. }, _) => {
                (COLOR_PRIMARY, "Zero-Copy GPU Surface Attached")
            }
            (SurfaceAttachmentState::Detached, _) => {
                (COLOR_ON_SURFACE_VARIANT, "Surface Detached (Headless)")
            }
        };
        ui.colored_label(dot_color, "●");
        ui.weak(surface_label);
        ui.separator();
        ui.weak(format!(
            "AI Translation: {}",
            shell.translation_override().active_mode_badge()
        ));
        let status_msg = shell.latest_announcement().message.trim();
        if !status_msg.is_empty() {
            ui.separator();
            ui.weak(status_msg);
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let a11y_label = if shell.is_accessibility_attached() {
                "Accessibility Tree Active"
            } else {
                "Accessibility Tree Detached"
            };
            ui.weak(a11y_label);
        });
    });
}
