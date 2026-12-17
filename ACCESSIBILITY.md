# Accessibility Statement & WCAG 2.2 Readiness

This document describes the accessibility capabilities of **Rust-browser** (`Gui100000/Rust-browser`), our **WCAG 2.2** conformance targets, and remaining assistive technology milestones. See [`CHANGELOG.md`](./CHANGELOG.md) for the complete PR-by-PR history.

> **Implemented (Verified on `main`):** Ships persisted WCAG 2.2 preferences, DOM/ARIA extraction (`AriaRole::Group`, inherited HTML `lang`, W3C AccName, `aria-describedby`), CSS `@media` cascades, vector/HiDPI text fixes, unified **AccessKit `0.25.2`** desktop bridging (`gui-wgpu` with contrast fixes and tiered GPU fallback), and panic-safe C-ABI + Android TalkBack (`android/`) with RGBA viewport rendering, JNI hardening, and predictive Back/gesture support.
>
> **Planned (Remaining Phases 4–6):** GPU web viewport composition (`anyrender_vello`/`blitz-dom`), a concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper, and full Phase 6 offline ML media description pipelines remain planned ([`docs/roadmap.md`](./docs/roadmap.md)).

---

## 1. Implemented Accessibility Capabilities (Verified on `main`)

| Area | Crate / File | Implemented Behavior | WCAG 2.2 Reference |
| --- | --- | --- | --- |
| **High-Contrast Mode & Preferences** | `browser-core` (`config.rs`, `AccessibilityConfig`) | Persists `high_contrast_mode`, `prefers_reduced_motion`, and validated BCP 47 `lang` in TOML `BrowserConfig`, mirrored in `browser-ui::GranularSettingsModel`. | SC 1.4.3 / SC 2.3.3 / SC 3.1.1 |
| **CSS `@media` Cascade & C-ABI** | `web-engine` (`dom/media.rs`), `browser-app` (`handoff_ui.rs`), `browser-app-ffi` (`browser_app_ffi.h`) | Evaluates `prefers-color-scheme`, `prefers-contrast`, and `prefers-reduced-motion` in `PureRustWebEngine` and propagates updates end-to-end via `browser_app_set_media_preferences`. | SC 1.4.3 / SC 1.4.11 / SC 2.3.3 |
| **Text Scaling (50%–300%) & HiDPI** | `browser-core` (`config.rs`), `web-engine` (`layout.rs`, `render/vector.rs`) | Clamps `font_scale` to `0.5..=3.0` (non-finite fallback to `1.0`), prevents overlapping text on Android and HiDPI viewports, and preserves inline prose flow, wrapped heading links, and readable padding. | SC 1.4.4 / Technique G178 |
| **DOM / ARIA Tree, `AriaRole::Group` & `lang`** | `web-engine` (`semantic/extract.rs`), `browser-ui` (`accessibility/mod.rs`) | Extracts structured ARIA roles (including `AriaRole::Group`), landmarks, inherited HTML `lang` attributes across `web-engine`, `browser-ui`, and `browser-app`, W3C AccName names, and `aria-describedby` descriptions. | SC 4.1.2 / SC 3.1.1 / SC 3.1.2 |
| **Remappable & Disableable Shortcuts** | `browser-ui` (`input.rs`, `settings.rs`) | `ShortcutMap` and `GranularSettingsModel` let users remap or disable single-key or conflicting keyboard shortcuts for speech and assistive tool compatibility. | SC 2.1.4 Character Key Shortcuts |
| **Responsive Multi-Device Layouts** | `browser-ui` (`layout/mod.rs`, `ResponsiveLayout`) | Adapts breakpoints and Landscape/Portrait ergonomics across Phone (`< 600px`), Tablet (`600..1024px`), and Desktop (`>= 1024px`) with reachable chrome placement and safe-area insets. | SC 1.4.10 Reflow / SC 1.3.4 Orientation |
| **AccessKit `0.25.2` & Desktop `gui-wgpu` Host** | `browser-ui` (`accesskit_bridge.rs`, `wgpu_host/{chrome,keyboard}.rs`) | Unified chrome+viewport AccessKit tree (`NodeId(1..=32)`), `accesskit_winit` event/action dispatch, `Tab`/`Shift+Tab`/`Escape` focus router, chrome contrast fixes, legible icons, non-truncated tab labels, and tiered GPU fallback. | SC 4.1.2 / SC 2.1.1 / SC 2.1.2 / SC 2.4.3 / SC 1.4.3 |
| **Mobile FFI & Android Virtual Tree** | `browser-app-ffi` (`accessibility.rs`), `android/` (`AccessibleViewportView.kt`, `browser_jni.c`) | Exposes `AccessibilitySnapshot`, `browser_app_dispatch_accessibility_action`, and Android's `AccessibilityNodeProvider` virtual tree with RGBA `Bitmap` rendering, JNI bounds/UTF-8 hardening, 2D fling, pinch-zoom C-ABI, async taps, and predictive Back. | SC 4.1.2 / SC 2.1.1 / SC 2.5.1 |

---

## 2. Planned Accessibility Milestones (Remaining Phases 4–6)

As defined in [`docs/roadmap.md`](./docs/roadmap.md):

- **Phase 4 — GPU Web Viewport Composition & Full Desktop Accessibility:**
  - Integrate `anyrender_vello`/`blitz-dom` GPU web viewport rendering into `WgpuEguiUiHost` with live focus indicators (WCAG 2.2 SC 2.4.11 / SC 2.4.13) and accessible announcements for Human <-> AI Handoff state transitions (`WaitingForHuman`, emergency stop).
- **Phase 5 — iOS Host Accessibility Wrapper:**
  - Connect `browser-app-ffi`'s `AccessibilitySnapshot`, `browser_app_dispatch_accessibility_action`, and `browser_app_set_media_preferences` into a concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper matching the shipped Android virtual tree.
- **Phase 6 — Local Offline Media Descriptions:**
  - Expand the opt-in `ocr` (`ocrs`), `candle` (`candle-core`), and `symphonia` seams in `media-describer` and `file-normalizer` into full offline alt-text, OCR transcription, and audio caption pipelines without cloud services.

---

## 3. Known Limitations

- **Default Build Is Headless; Desktop GUI Is Opt-In (`gui-wgpu`):** Default builds run `HeadlessUiShell` without opening a native window. Native desktop chrome and `accesskit_winit` forwarding require `--features gui-wgpu` with an active display server (X11 or Wayland via XWayland).
- **GPU Web Viewport & iOS VoiceOver Wrapper Pending:** Live `anyrender_vello`/`blitz-dom` GPU web viewport composition (Phase 4) and the concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper (Phase 5) are not yet shipped.

---

## 4. Accessibility Feedback

If you identify an accessibility barrier, WCAG 2.2 gap in our semantic extraction or UI models, or an assistive technology regression, please open an issue on `https://github.com/Gui100000/Rust-browser/issues` describing:

- The affected crate or host (`browser-core`, `browser-ui`, `web-engine`, `browser-app`, `browser-app-ffi`, or `android/`).
- The WCAG 2.2 success criterion or assistive technology workflow involved.
- Expected behavior and any reproduction steps.

---

## 5. Related Documentation

- [`docs/roadmap.md`](./docs/roadmap.md) — 6-phase development roadmap and Phase 4–6 accessibility exit gates.
- [`docs/cross-device.md`](./docs/cross-device.md) — PC, Tablet, and Phone responsive breakpoints and input abstractions.
- [`PRIVACY.md`](./PRIVACY.md) — Privacy policy, data-flow disclosure, and external LLM data-sharing boundaries.
- [`SECURITY.md`](./SECURITY.md) — Vulnerability disclosure policy, response SLAs, and supported 9-crate + Android scope.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate inventory.
- [`CHANGELOG.md`](./CHANGELOG.md) — Full PR-by-PR history of shipped accessibility improvements.
