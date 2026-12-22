use browser_core::{ControlMode, HandoffState, InMemoryTabManager, TabManager, ViewportSize};
use browser_ui::{
    AccessibleRole, BrowserControlCommand, ChromeFocusTarget, HeadlessUiShell, TabNavigationState,
    UrlBarModel,
};
use serde::Deserialize;
use serde::de::IntoDeserializer;
use serde::de::value::{Error as ValueDeError, MapDeserializer};

fn desktop_shell() -> HeadlessUiShell {
    HeadlessUiShell::new(
        ViewportSize::new(1280, 800, 1.0),
        HandoffState::Active {
            mode: ControlMode::HumanGui,
        },
    )
}

#[derive(Clone)]
enum TestSerdeVal {
    Str(&'static str),
    Bool(bool),
    None,
}

impl<'de> IntoDeserializer<'de, ValueDeError> for TestSerdeVal {
    type Deserializer = TestSerdeVal;

    fn into_deserializer(self) -> Self::Deserializer {
        self
    }
}

impl<'de> serde::Deserializer<'de> for TestSerdeVal {
    type Error = ValueDeError;

    fn deserialize_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self {
            Self::Str(s) => visitor.visit_str(s),
            Self::Bool(b) => visitor.visit_bool(b),
            Self::None => visitor.visit_none(),
        }
    }

    fn deserialize_option<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self {
            Self::None => visitor.visit_none(),
            other => visitor.visit_some(other),
        }
    }

    fn deserialize_enum<V>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: serde::de::Visitor<'de>,
    {
        match self {
            Self::Str(s) => visitor.visit_enum(s.into_deserializer()),
            _ => Err(serde::de::Error::custom("expected enum variant string")),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
        map struct identifier ignored_any
    }
}

#[test]
fn url_bar_model_has_unsaved_draft_serde_default_compatibility() {
    // Legacy serialized payload omitting `has_unsaved_draft` must deserialize with default `false`.
    let legacy_entries: Vec<(&'static str, TestSerdeVal)> = vec![
        ("role", TestSerdeVal::Str("text_input")),
        ("accessible_name", TestSerdeVal::Str("Address bar")),
        ("value", TestSerdeVal::Str("https://example.org")),
        ("active_tab_id", TestSerdeVal::None),
        ("is_focused", TestSerdeVal::Bool(false)),
        ("is_secure", TestSerdeVal::Bool(true)),
    ];
    let legacy: UrlBarModel =
        UrlBarModel::deserialize(MapDeserializer::new(legacy_entries.into_iter()))
            .expect("legacy UrlBarModel payload without has_unsaved_draft must deserialize");
    assert_eq!(legacy.role, AccessibleRole::TextInput);
    assert_eq!(legacy.value, "https://example.org");
    assert!(!legacy.has_unsaved_draft);
    assert!(legacy.is_secure);

    // Explicit `has_unsaved_draft = true` must round-trip accurately.
    let explicit_entries: Vec<(&'static str, TestSerdeVal)> = vec![
        ("role", TestSerdeVal::Str("text_input")),
        ("accessible_name", TestSerdeVal::Str("Address bar")),
        ("value", TestSerdeVal::Str("rust-lang")),
        ("active_tab_id", TestSerdeVal::None),
        ("is_focused", TestSerdeVal::Bool(true)),
        ("has_unsaved_draft", TestSerdeVal::Bool(true)),
        ("is_secure", TestSerdeVal::Bool(false)),
    ];
    let explicit: UrlBarModel =
        UrlBarModel::deserialize(MapDeserializer::new(explicit_entries.into_iter()))
            .expect("explicit UrlBarModel payload with has_unsaved_draft=true must deserialize");
    assert!(explicit.has_unsaved_draft);
    assert!(explicit.is_focused);
    assert_eq!(explicit.value, "rust-lang");
}

#[test]
fn same_tab_background_sync_preserves_unsaved_draft_and_focus() {
    let mut shell = desktop_shell();
    let mut tabs = InMemoryTabManager::new("wave-32u-draft-guard");
    let tab_id = tabs
        .create_tab("https://example.org/start")
        .expect("create tab");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://example.org/start");
    assert!(!shell.url_bar().has_unsaved_draft);
    assert!(shell.url_bar().is_secure);

    // 1. Even after focus moves away from UrlBar, an unsaved draft must survive same-tab syncs.
    shell.set_focus(ChromeFocusTarget::WebViewport);
    assert!(!shell.url_bar().is_focused);
    shell.set_url_bar_draft("https://rust-lang.org/learn");
    assert!(shell.url_bar().has_unsaved_draft);
    assert_eq!(shell.url_bar().value, "https://rust-lang.org/learn");

    // Background loading transition and same-tab URL update must not clobber the unsaved draft,
    // while committed metadata (`is_loading`, `is_secure`) still updates accurately.
    tabs.set_tab_loading(tab_id, true).expect("set loading");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://rust-lang.org/learn");
    assert!(shell.url_bar().has_unsaved_draft);
    assert!(shell.url_bar().is_loading);

    tabs.navigate_tab(tab_id, "http://background.example/redirect")
        .expect("background redirect");
    tabs.set_tab_loading(tab_id, false).expect("clear loading");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://rust-lang.org/learn");
    assert!(shell.url_bar().has_unsaved_draft);
    assert!(!shell.url_bar().is_loading);
    assert!(!shell.url_bar().is_secure);

    // 2. When the URL bar is focused with NO unsaved draft (such as default startup focus before
    //    the user types), committed same-tab navigations must still sync `self.value` so
    //    programmatic, omnibox, and MCP navigations never display a stale URL.
    assert!(shell.revert_url_bar_draft());
    assert_eq!(shell.url_bar().value, "http://background.example/redirect");
    assert!(!shell.url_bar().has_unsaved_draft);
    shell.set_focus(ChromeFocusTarget::UrlBar);
    assert!(shell.url_bar().is_focused);

    tabs.navigate_tab(tab_id, "https://background.example/committed")
        .expect("committed navigation while focused without draft");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(
        shell.url_bar().value,
        "https://background.example/committed"
    );
    assert!(shell.url_bar().is_secure);

    // 3. Once the user begins typing while focused, `has_unsaved_draft` protects the draft from
    //    subsequent same-tab syncs.
    shell.set_url_bar_draft("https://typing.example/in-progress");
    assert!(shell.url_bar().is_focused);
    assert!(shell.url_bar().has_unsaved_draft);
    tabs.navigate_tab(tab_id, "http://background.example/poll")
        .expect("background poll while user is typing");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://typing.example/in-progress");
    assert!(shell.url_bar().has_unsaved_draft);
    assert!(!shell.url_bar().is_secure);
}

#[test]
fn submit_escape_navigation_and_tab_switch_clear_draft_and_sync() {
    let mut shell = desktop_shell();
    let mut tabs = InMemoryTabManager::new("wave-32u-clear-paths");
    let tab1 = tabs
        .create_tab("https://first.example/page")
        .expect("create tab1");
    let tab2 = tabs
        .create_tab("https://second.example/page")
        .expect("create tab2");
    tabs.activate_tab(tab1).expect("activate tab1");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://first.example/page");

    // 1. Escape / cancel via `revert_url_bar_draft` restores committed URL and clears draft.
    shell.set_focus(ChromeFocusTarget::UrlBar);
    shell.set_url_bar_draft("in-progress-query");
    assert!(shell.url_bar().has_unsaved_draft);
    assert!(shell.revert_url_bar_draft());
    assert!(!shell.url_bar().has_unsaved_draft);
    assert!(!shell.url_bar().is_focused);
    assert_eq!(shell.url_bar().value, "https://first.example/page");
    assert!(shell.url_bar().is_secure);

    // Subsequent same-tab sync now updates `url_bar.value`.
    tabs.navigate_tab(tab1, "https://first.example/updated")
        .expect("navigate tab1");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://first.example/updated");

    // 2. Submit clears `has_unsaved_draft` and allows normalized final URL to sync back.
    shell.set_focus(ChromeFocusTarget::UrlBar);
    shell.set_url_bar_draft("google.com");
    assert_eq!(
        shell.submit_url_bar(),
        Some(BrowserControlCommand::NavigateToUrl {
            url: "google.com".to_owned(),
        })
    );
    assert!(!shell.url_bar().has_unsaved_draft);
    assert!(!shell.url_bar().is_focused);
    tabs.navigate_tab(tab1, "https://google.com")
        .expect("commit normalized url");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://google.com");

    // 3. Back / Forward clear any unsaved draft and allow history URLs to sync.
    shell.set_navigation_state(TabNavigationState {
        can_go_back: true,
        can_go_forward: true,
        is_loading: false,
    });
    shell.set_focus(ChromeFocusTarget::UrlBar);
    shell.set_url_bar_draft("abandoned-draft");
    assert_eq!(
        shell.navigate_back(),
        Some(BrowserControlCommand::NavigateBack)
    );
    assert!(!shell.url_bar().has_unsaved_draft);
    tabs.navigate_tab(tab1, "https://first.example/updated")
        .expect("back nav");
    shell.sync_tabs(&tabs.list_tabs());
    assert_eq!(shell.url_bar().value, "https://first.example/updated");

    // 4. Tab switch clears `has_unsaved_draft` even while URL bar is focused and updates value.
    shell.set_focus(ChromeFocusTarget::UrlBar);
    shell.set_url_bar_draft("unfinished-tab1-edit");
    assert!(shell.url_bar().has_unsaved_draft);
    assert!(shell.url_bar().is_focused);
    tabs.activate_tab(tab2).expect("switch to tab2");
    shell.sync_tabs(&tabs.list_tabs());
    assert!(!shell.url_bar().has_unsaved_draft);
    assert_eq!(shell.url_bar().value, "https://second.example/page");
    assert_eq!(shell.url_bar().active_tab_id, Some(tab2));

    // 5. Closing all tabs clears value and draft flag.
    shell.set_url_bar_draft("stale-draft");
    shell.sync_tabs(&[]);
    assert!(!shell.url_bar().has_unsaved_draft);
    assert!(shell.url_bar().value.is_empty());
    assert_eq!(shell.url_bar().active_tab_id, None);
}

#[cfg(feature = "gui-wgpu")]
mod viewport_aspect_ratio_tests {
    use browser_core::{ControlMode, HandoffState, ViewportSize};
    use browser_ui::HeadlessUiShell;
    use browser_ui::host::SurfaceAttachmentState;
    use browser_ui::wgpu_host::chrome::{fit_viewport_texture_size, render_desktop_chrome};
    use browser_ui::wgpu_host::drawers::ChromeDrawerInputState;
    use browser_ui::wgpu_host::viewport::ViewportSurfaceBinding;

    fn assert_close(actual: f32, expected: f32, eps: f32, label: &str) {
        assert!(
            (actual - expected).abs() <= eps,
            "{label}: expected {expected}, got {actual} (diff {})",
            (actual - expected).abs()
        );
    }

    #[test]
    fn fit_viewport_texture_size_preserves_aspect_ratio_across_orientations_and_ratios() {
        // 1. Landscape 16:10 (1280x800) inside narrowed central panel (760x720) -> letterboxed to 760x475.
        let fitted_narrow = fit_viewport_texture_size(egui::vec2(760.0, 720.0), (1280, 800));
        assert_close(fitted_narrow.x, 760.0, 1e-3, "landscape narrow width");
        assert_close(fitted_narrow.y, 475.0, 1e-3, "landscape narrow height");
        assert_close(
            fitted_narrow.x / fitted_narrow.y,
            1280.0 / 800.0,
            1e-4,
            "landscape narrow aspect ratio",
        );

        // 2. Portrait 9:16 (720x1280) inside wide desktop panel (1000x800) -> pillarboxed to 450x800.
        let fitted_portrait = fit_viewport_texture_size(egui::vec2(1000.0, 800.0), (720, 1280));
        assert_close(fitted_portrait.x, 450.0, 1e-3, "portrait wide width");
        assert_close(fitted_portrait.y, 800.0, 1e-3, "portrait wide height");
        assert_close(
            fitted_portrait.x / fitted_portrait.y,
            720.0 / 1280.0,
            1e-4,
            "portrait wide aspect ratio",
        );

        // 3. Matching aspect ratio scales proportionally (downscale and upscale).
        let fitted_half = fit_viewport_texture_size(egui::vec2(640.0, 400.0), (1280, 800));
        assert_close(fitted_half.x, 640.0, 1e-3, "half scale width");
        assert_close(fitted_half.y, 400.0, 1e-3, "half scale height");

        let fitted_double = fit_viewport_texture_size(egui::vec2(1280.0, 800.0), (640, 400));
        assert_close(fitted_double.x, 1280.0, 1e-3, "double scale width");
        assert_close(fitted_double.y, 800.0, 1e-3, "double scale height");

        // 4. Edge cases: zero texture dimension, zero/negative/NaN available size never panic.
        let fallback_zero_tex = fit_viewport_texture_size(egui::vec2(500.0, 300.0), (0, 800));
        assert_eq!(fallback_zero_tex, egui::vec2(500.0, 300.0));
        assert_eq!(
            fit_viewport_texture_size(egui::vec2(0.0, 300.0), (1280, 800)),
            egui::vec2(0.0, 0.0)
        );
        assert_eq!(
            fit_viewport_texture_size(egui::vec2(-10.0, 300.0), (1280, 800)),
            egui::vec2(0.0, 0.0)
        );
        assert_eq!(
            fit_viewport_texture_size(egui::vec2(f32::NAN, f32::INFINITY), (1280, 800)),
            egui::vec2(0.0, 0.0)
        );
    }

    #[test]
    fn render_desktop_chrome_preserves_viewport_texture_aspect_ratio_when_drawers_open() {
        let ctx = egui::Context::default();
        let mut shell = HeadlessUiShell::new(
            ViewportSize::new(1280, 800, 1.0),
            HandoffState::Active {
                mode: ControlMode::HumanGui,
            },
        );
        let mut drawer_state = ChromeDrawerInputState {
            settings_open: true,
            ..ChromeDrawerInputState::default()
        };

        let texture_id = egui::TextureId::User(42);
        let binding = ViewportSurfaceBinding::CpuFallback {
            egui_texture_id: texture_id,
            width: 1280,
            height: 800,
        };

        let raw_input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            ..Default::default()
        };

        let mut render_result = None;
        let mut output = ctx.run_ui(raw_input, |ui| {
            render_result = Some(render_desktop_chrome(
                ui,
                &mut shell,
                SurfaceAttachmentState::Detached,
                Some(binding),
                &mut drawer_state,
            ));
        });
        output.textures_delta.clear();

        let result = render_result.expect("chrome render result");
        assert!(result.right_drawer_visible);
        let [vp_x, vp_y, vp_w, vp_h] = result
            .viewport_rect_points
            .expect("central viewport rect must be recorded");
        assert!(
            vp_w / vp_h < 1.5,
            "with sidebar and settings drawer open, central panel ({vp_w}x{vp_h}) must be narrower than 16:10"
        );

        // Locate the tessellated mesh for `texture_id` and verify its aspect ratio matches 1280:800
        // and that it is centered cleanly within the central panel rect.
        let primitives = ctx.tessellate(output.shapes, output.pixels_per_point);
        let mut mesh_bounds: Option<egui::Rect> = None;
        for clipped in &primitives {
            if let egui::epaint::Primitive::Mesh(mesh) = &clipped.primitive
                && mesh.texture_id == texture_id
            {
                let mut rect = egui::Rect::NOTHING;
                for v in &mesh.vertices {
                    rect.extend_with(v.pos);
                }
                mesh_bounds = Some(rect);
                break;
            }
        }
        let img_rect = mesh_bounds.expect("viewport texture mesh must be painted");
        assert!(
            img_rect.width() <= vp_w + 1.5,
            "img_rect={img_rect:?} exceeded vp_w={vp_w} (vp_h={vp_h})"
        );
        assert!(
            img_rect.height() <= vp_h + 1.5,
            "img_rect={img_rect:?} exceeded vp_h={vp_h} (vp_w={vp_w})"
        );
        assert_close(
            img_rect.width() / img_rect.height(),
            1280.0 / 800.0,
            1e-2,
            "rendered viewport image aspect ratio",
        );
        let vp_center = egui::pos2(vp_x + vp_w * 0.5, vp_y + vp_h * 0.5);
        assert_close(
            img_rect.center().x,
            vp_center.x,
            1.0,
            "viewport image horizontal center",
        );
        assert_close(
            img_rect.center().y,
            vp_center.y,
            1.0,
            "viewport image vertical center",
        );
    }
}
