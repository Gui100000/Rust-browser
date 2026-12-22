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

`ViewportSize::new(width, height, scale_factor)` clamps logical dimensions to at least `1` and sanitizes display pixel density `scale_factor` to `[1.0, 10.0]` (replacing non-finite values with `1.0`).

`AccessibilityConfig::clamped_font_scale()` (`crates/browser-core/src/config.rs`) sanitizes text zoom `font_scale` to `[0.5, 3.0]` (supporting 200% text resize for WCAG 2.2 SC 1.4.4). `DeviceProfile::from_viewport(viewport)` combines `DeviceFormFactor`, `ViewportSize`, and `DeviceCapabilities`.

---

## 2. Responsive UI Layout Adaptation & Scale Propagation (`crates/browser-ui` & `crates/web-engine`)

`browser-ui::layout::ResponsiveLayout::from_viewport_and_font_scale(viewport, safe_area, form_factor_override, font_scale)` (with `ResponsiveLayout::from_viewport` preserved as a `font_scale = 1.0` wrapper) maps each `DeviceFormFactor` to ergonomic layout, chrome placement, scaled touch targets, and mobile `SafeAreaInsets` (notches, rounded corners, gesture bars):

| `DeviceFormFactor` | `LayoutMode` | `ChromePlacement` | `show_tab_sidebar` | Base `min_touch_target_px` (`1.0x`) | `min_touch_target_physical_px` (`2.0x` / `3.0x`) |
| --- | --- | --- | --- | --- | --- |
| `Desktop` | `LayoutMode::DesktopMultiPane` | `ChromePlacement::TopAddressBar` | `true` | `32` | `64` / `96` |
| `Tablet` | `LayoutMode::TabletSplitView` | `ChromePlacement::TopAddressBar` | `true` | `44` | `88` / `132` |
| `Phone` | `LayoutMode::PhoneCompactSinglePane` | `ChromePlacement::BottomReachableBar` | `false` | `48` | `96` / `144` |

- **UI Scale Metrics (`LayoutScaleMetrics`):** Every `ResponsiveLayout` carries explicit `scale_metrics` (`scale_factor` in `[1.0, 10.0]`, `font_scale` in `[0.5, 3.0]`, `chrome_font_size_px`, `chrome_bar_height_px`, and `min_touch_target_physical_px`).
  - When `font_scale > 1.0` (including 200% WCAG 2.2 SC 1.4.4 text zoom), logical touch targets (always `>= 24` CSS px for WCAG 2.2 SC 2.5.8), chrome font size, and chrome bar height scale proportionally while keeping all chrome and content rectangles non-overlapping inside `safe_area_rect`. `min_touch_target_physical_px` multiplies the logical target size by `scale_factor`.
- **Immediate Settings Relayout (`HeadlessUiShell`):** `HeadlessUiShell` retains the active `ViewportSize` and `SafeAreaInsets` so calling `HeadlessUiShell::update_settings` with a new `font_scale` immediately recomputes `ResponsiveLayout` and `LayoutScaleMetrics` without requiring a separate `update_viewport` call.
- **Standalone Web-Engine Layout Scaling (`crates/web-engine`):** To keep `web-engine` decoupled from `browser-core`, `web-engine::layout` exposes standalone `LayoutViewport` (`width`, `height`, `scale_factor` in `[1.0, 10.0]`, `font_scale` in `[0.5, 3.0]`) and `compute_layout_with_scale(doc, viewport)` (preserving `compute_layout` as a `1.0x` wrapper).
  - Both the `taffy` (`feature = "layout"`) and `--no-default-features` fallback layout engines scale intrinsic character width, line height, heading height, and interactive control sizes by `font_scale` and snap output coordinates to the `scale_factor` physical pixel grid.
  - `PureRustWebEngine::set_viewport_metrics(width, height, scale_factor, font_scale)` (with `set_viewport` kept backwards compatible) updates cached layout bounds and Set-of-Mark coordinates whenever viewport dimensions, DPI, or text zoom change.

`browser-ui::input::InputEvent` unifies pointer clicks, keyboard shortcuts, and touch/swipe gestures (`SwipeDirection`) so higher layers never assume a mouse or hardware keyboard.

---

## 3. Embeddable Library Boundary (`crates/browser-app` & `crates/browser-app-ffi`)

`browser-app` is structured as **both a library (`src/lib.rs`) and a thin desktop CLI binary (`src/main.rs`)**, paired with the panic-safe C-ABI bridge crate [`crates/browser-app-ffi`](../crates/browser-app-ffi/README.md):

- **`BrowserApp` (`crates/browser-app`):** Owns the shared `BrowserConfig`, `InMemoryTabManager`, `SharedStateOrchestrator`, synchronized `PureRustWebEngine`, `HeadlessUiShell`, `DefaultTaintFirewall`, `PlainTextNormalizer`, `JsonPortableMigrator`, and `MetadataFallbackDescriber`.
- **`AppHostTarget`:** Explicitly identifies the embedding host (`AppHostTarget::Desktop`, `AppHostTarget::Android`, `AppHostTarget::Ios`).
- **Dynamic Viewport, Scale & Mode Adaptation:** `BrowserApp::new`, `BrowserApp::handle_viewport_resize(viewport, safe_area)`, and `BrowserApp::update_settings(settings)` propagate logical viewport dimensions, HiDPI `scale_factor` (`[1.0, 10.0]`), and accessibility `font_scale` (`[0.5, 3.0]`) to `HeadlessUiShell` (`BrowserApp::layout().scale_metrics`) and `PureRustWebEngine` (`PureRustWebEngine::set_viewport_metrics`).
  - Metrics are inspectable via `BrowserApp::engine_viewport_metrics()` and forwardable to external engines via `BrowserApp::sync_web_engine_metrics()`. Host shells also call `BrowserApp::hot_swap_mode(ExecutionMode)` to toggle between `ExecutionMode::Headless` and `ExecutionMode::Gui` without losing open tabs.
- **C-ABI FFI Bridge (`crates/browser-app-ffi`):** Compiles as `rlib`, `staticlib`, and `cdylib` with zero new third-party dependencies and ships a checked-in C99 header at [`crates/browser-app-ffi/include/browser_app_ffi.h`](../crates/browser-app-ffi/include/browser_app_ffi.h). Every `extern "C"` entrypoint validates pointers and enum discriminants, catches Rust panics via `std::panic::catch_unwind`, and returns explicit `int32_t` status codes (`BROWSER_APP_FFI_OK == 0`).
- **Android APK Shell (`android/`) & Remaining Mobile SDK Packaging (Phase 5):** An installable `arm64-v8a` Android `.apk` host shell (`dev.rustbrowser`, `minSdk 26`, `targetSdk 36`, Kotlin + C99 JNI `browser_jni.c` + `AccessibilityNodeProvider`) is implemented on `main` using `browser-app-ffi`. Reusable Android AAR SDK packaging, the iOS Swift/XCFramework host shell wrapper, and store signing remain planned for Phase 5 (`docs/roadmap.md`).

### C-ABI Linking Steps (Android / iOS / Native Hosts)

1. Build the static or dynamic FFI library without desktop-only features:

   ```bash
   cargo build --release -p browser-app-ffi --no-default-features
   ```

2. Include [`crates/browser-app-ffi/include/browser_app_ffi.h`](../crates/browser-app-ffi/include/browser_app_ffi.h) from your C, Swift bridging header, or Android JNI C/C++ shim and link against `libbrowser_app_ffi.a` (`staticlib`) or `libbrowser_app_ffi.so` / `libbrowser_app_ffi.dylib` (`cdylib`).
3. Manage the opaque `BrowserAppHandle` lifecycle with `browser_app_create()` / `browser_app_destroy()`, invoke `browser_app_open_tab()`, `browser_app_close_tab()`, `browser_app_hot_swap_mode()`, and `browser_app_handle_viewport_resize()`, read UTF-8 JSON snapshots via `browser_app_status_summary_json()`, and free returned strings via `browser_app_string_free()`.

---

## 4. Feature-Gated Desktop & Optional Capabilities

Desktop filesystem scraping and heavyweight optional engines are gated behind Cargo features so mobile and minimal builds remain lightweight and portable:

| Crate | Default Features | Feature Gate(s) | Behavior with `--no-default-features` |
| --- | --- | --- | --- |
| [`browser-migrator`](../crates/browser-migrator/Cargo.toml) | `["desktop-profiles"]` | `desktop-profiles` | Disables `browser_migrator::desktop` local profile scraping (`DESKTOP_PROFILES_ENABLED == false`); keeps `JsonPortableMigrator` and `PortableMigrationBundle` functional with zero desktop FS/keyring assumptions. |
| [`browser-app`](../crates/browser-app/Cargo.toml) | `["desktop-profiles", "persistence", "js", "layout", "documents", "pdf", "search", "ocr"]` | `desktop-profiles`, `persistence`, `js`, `layout`, `vector-render`, `gpu-vello`, `wasmi`, `adblock`, `documents`, `pdf`, `search`, `ocr`, `candle`, `accesskit`, `gui-wgpu`, `net`, `desktop-keyring`, `media`, `rmcp-transport`, `cdp-tungstenite`, `updater`, `webauthn` | Portable runtime; `desktop_profiles_enabled == false`, no optional engines. |
| [`browser-app-ffi`](../crates/browser-app-ffi/Cargo.toml) | `[]` | `desktop-profiles`, `net`, `vector-render`, `layout`, `js`, `persistence`, `adblock`, `wasmi`, `updater`, `webauthn` | Panic-safe C-ABI FFI bridge (`rlib`, `staticlib`, `cdylib`) with zero desktop FS scraping or optional heavy engines. |
| [`web-engine`](../crates/web-engine/Cargo.toml) | `["js", "layout", "wasmi", "vector-render"]` | `js` (`boa_engine`), `layout` (`taffy`), `wasmi` (`wasmi`), `vector-render` (`anyrender`/`anyrender_vello_cpu`/`parley`), `gpu-vello` (`anyrender_vello`/`vello`/`wgpu`), `net` (`rustls-rustcrypto`), `adblock` (`MPL-2.0` isolated) | Minimal Pure-Rust `html5ever` DOM + `SemanticGraph` + `DisabledJsRuntime` + `NoopContentBlocker`. |
| [`file-normalizer`](../crates/file-normalizer/Cargo.toml) | `["documents", "pdf", "search", "ocr", "media"]` | `documents` (`yolowdoc`), `pdf` (`yolowpdf`), `search` (`tantivy`), `ocr` (`ocrs`), `media` (`symphonia`) | Core `PlainTextNormalizer`, `HtmlNormalizer`, and 4-channel bundle types with zero heavy converter dependencies. |

---

## 5. Cross-Device & Mobile Cross-Compilation Verification

CI verifies portable `--no-default-features` builds, minimal dependency graphs, and multi-target Android/iOS/ARM64 cross-compilation on every PR in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) (`no-default-features-matrix`, `minimal-dependency-graph`, and `mobile-and-arm64-check`):

```bash
# Minimal portable builds & tests
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features

cargo check -p web-engine --no-default-features
cargo test -p web-engine --no-default-features

cargo check -p file-normalizer --no-default-features
cargo test -p file-normalizer --no-default-features

cargo check -p browser-app --no-default-features
cargo test -p browser-app --no-default-features

cargo check -p browser-app-ffi --no-default-features
cargo test -p browser-app-ffi --no-default-features
cargo build -p browser-app-ffi --no-default-features

# Mobile & ARM64 cross-compilation checks (install target stdlibs first)
for target in \
  aarch64-linux-android \
  armv7-linux-androideabi \
  aarch64-apple-ios \
  aarch64-apple-ios-sim \
  x86_64-apple-ios \
  aarch64-unknown-linux-gnu \
  aarch64-pc-windows-msvc \
  x86_64-apple-darwin; do
  rustup target add "$target"
  cargo check -p browser-app -p browser-app-ffi --no-default-features --target "$target"
done
```
