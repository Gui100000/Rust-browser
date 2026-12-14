# Cross-Device Strategy (Desktop, Tablet, Phone)

**Rust-browser** is architected from Phase 1 to run identically across **PC/Desktop**, **Tablet**, and **Phone (Android/iOS)** targets from a single Pure-Rust codebase. Desktop-only capabilities are strictly isolated behind Cargo feature gates and clean library boundaries.

---

## 1. `DeviceFormFactor` Breakpoints (`crates/browser-core/src/device.rs`)

`browser-core::device` classifies logical viewport widths (in CSS pixels) into three form factors via `DeviceFormFactor::from_logical_width(width: u32)`:

| Logical Width (CSS px) | `DeviceFormFactor` | Default `DeviceCapabilities` |
| --- | --- | --- |
| `< 600` (`0..=599`) | `DeviceFormFactor::Phone` | `has_touch: true`, `has_pointer: false`, `has_hardware_keyboard: false`, `supports_multi_window: false` |
| `600..1024` (`600..=1023`) | `DeviceFormFactor::Tablet` | `has_touch: true`, `has_pointer: true`, `has_hardware_keyboard: false`, `supports_multi_window: true` |
| `>= 1024` | `DeviceFormFactor::Desktop` | `has_touch: false`, `has_pointer: true`, `has_hardware_keyboard: true`, `supports_multi_window: true` |

`ViewportSize::new(width, height, scale_factor)` clamps `scale_factor` to a minimum of `1.0`, and `DeviceProfile::from_viewport(viewport)` combines `DeviceFormFactor`, `ViewportSize`, and `DeviceCapabilities`.

---

## 2. Responsive UI Layout Adaptation (`crates/browser-ui/src/layout.rs`)

`browser-ui::layout::ResponsiveLayout::from_viewport(viewport, safe_area)` maps each `DeviceFormFactor` to ergonomic layout, chrome placement, touch target minimums, and mobile `SafeAreaInsets` (notches, rounded corners, gesture bars):

| `DeviceFormFactor` | `LayoutMode` | `ChromePlacement` | `show_tab_sidebar` | `min_touch_target_px` |
| --- | --- | --- | --- | --- |
| `Desktop` | `LayoutMode::DesktopMultiPane` | `ChromePlacement::TopAddressBar` | `true` | `32` |
| `Tablet` | `LayoutMode::TabletSplitView` | `ChromePlacement::TopAddressBar` | `true` | `44` |
| `Phone` | `LayoutMode::PhoneCompactSinglePane` | `ChromePlacement::BottomReachableBar` | `false` | `48` |

`browser-ui::input::InputEvent` unifies pointer clicks, keyboard shortcuts, and touch/swipe gestures (`SwipeDirection`) so higher layers never assume a mouse or hardware keyboard.

---

## 3. Embeddable Library Boundary (`crates/browser-app/Cargo.toml`)

`browser-app` is structured as **both a library (`src/lib.rs`) and a thin desktop CLI binary (`src/main.rs`)**:

- **`BrowserApp`:** Owns the shared `BrowserConfig`, `InMemoryTabManager`, `SharedStateOrchestrator`, `HeadlessUiShell`, `DefaultTaintFirewall`, `PlainTextNormalizer`, `JsonPortableMigrator`, and `MetadataFallbackDescriber`.
- **`AppHostTarget`:** Explicitly identifies the embedding host (`AppHostTarget::Desktop`, `AppHostTarget::Android`, `AppHostTarget::Ios`).
- **Dynamic Viewport & Mode Adaptation:** Host shells call `BrowserApp::handle_viewport_resize(viewport, safe_area)` on window resize or mobile orientation changes, and `BrowserApp::hot_swap_mode(ExecutionMode)` to toggle between `ExecutionMode::Headless` and `ExecutionMode::Gui` without losing open tabs.
- **Planned Mobile Shells (Phase 5):** Android (JNI/NDK) and iOS (Swift/FFI) host shells will embed `browser-app` directly with `--no-default-features`.

---

## 4. Feature-Gated Desktop & Optional Capabilities

Desktop filesystem scraping and heavyweight optional engines are gated behind Cargo features so mobile and minimal builds remain lightweight and portable:

| Crate | Default Features | Feature Gate(s) | Behavior with `--no-default-features` |
| --- | --- | --- | --- |
| [`browser-migrator`](../crates/browser-migrator/Cargo.toml) | `["desktop-profiles"]` | `desktop-profiles` | Disables `browser_migrator::desktop` local profile scraping (`DESKTOP_PROFILES_ENABLED == false`); keeps `JsonPortableMigrator` and `PortableMigrationBundle` fully functional with zero desktop FS/keyring assumptions. |
| [`browser-app`](../crates/browser-app/Cargo.toml) | `["desktop-profiles"]` | `desktop-profiles` -> `browser-migrator/desktop-profiles` | Embeddable mobile/portable runtime with `desktop_profiles_enabled == false`. |
| [`web-engine`](../crates/web-engine/Cargo.toml) | `["js", "layout"]` | `js` (`boa_engine`), `layout` (`taffy`), `adblock` (`adblock`, `MPL-2.0` isolated) | Minimal Pure-Rust `html5ever` DOM + `SemanticGraph` + `DisabledJsRuntime` + `NoopContentBlocker`. |
| [`file-normalizer`](../crates/file-normalizer/Cargo.toml) | `["documents", "pdf", "search", "ocr"]` | `documents` (`yolowdoc`), `pdf` (`yolowpdf`), `search` (`tantivy`), `ocr` (`ocrs`) | Core `PlainTextNormalizer`, `HtmlNormalizer`, and 4-channel bundle types with zero heavy converter dependencies. |

---

## 5. Cross-Device Verification Commands

CI verifies all four portable `--no-default-features` configurations on every PR in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`Cross-Device Portable Checks`):

```bash
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features

cargo check -p web-engine --no-default-features
cargo test -p web-engine --no-default-features

cargo check -p file-normalizer --no-default-features
cargo test -p file-normalizer --no-default-features

cargo check -p browser-app --no-default-features
cargo test -p browser-app --no-default-features
```
