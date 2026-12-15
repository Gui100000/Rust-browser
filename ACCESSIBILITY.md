# Accessibility Statement & WCAG 2.2 Readiness

This document describes the current accessibility capabilities of **Rust-browser** (`Gui100000/Rust-browser`), our **WCAG 2.2** design targets, and the roadmap for native assistive technology support.

> **Current Implementation Status (Phases 1–2 Implemented; Phase 4–5 Accessibility Foundations Merged through PR #239 / `8b7ca84`; GPU Web Viewport & iOS VoiceOver Shell Planned):** Rust-browser ships persisted WCAG 2.2 configuration primitives, DOM/ARIA semantic extraction with HTML `lang` preservation, W3C AccName computation, and `aria-describedby` extraction (PR #233), end-to-end Pure-Rust CSS `@media` preference cascade (`prefers-color-scheme`, `prefers-contrast`, `prefers-reduced-motion`) wired across `web-engine`, `browser-app`, and `browser-app-ffi` (`browser_app_set_media_preferences` C-ABI; PR #140, #147, #160), a unified **AccessKit `0.25.2`** chrome+viewport tree bridge (`AccessKitBridge`, `NodeId(1..=32)`) wired into the opt-in `gui-wgpu` desktop host (`WgpuEguiUiHost` with live `egui` chrome bounds, `accesskit_winit` `WindowEvent`/`ActionRequested` dispatch, and a frame-level `egui` keyboard/focus router; PR #166, #169, #182, #237), adversarial UX/WCAG 2.2/Unicode fuzzing coverage across Desktop/Tablet/Phone Portrait & Landscape (PR #173), panic-safe C-ABI `AccessibilitySnapshot` + assistive action dispatch (`browser_app_dispatch_accessibility_action`), and an Android `AccessibilityNodeProvider` virtual tree (`AccessibleViewportView.kt`) inside the `arm64-v8a` Android `.apk` shell (`android/`; PR #178, #186, #239). GPU web viewport composition (`anyrender_vello`/`blitz-dom`), the iOS VoiceOver (`UIAccessibility`) host shell wrapper, and Phase 6 offline ML media descriptions remain planned ([`docs/roadmap.md`](./docs/roadmap.md)).

---

## 1. Implemented Accessibility Capabilities (through PR #239)

| Area | Crate / File | Implemented Behavior | WCAG 2.2 Reference |
| --- | --- | --- | --- |
| **High-Contrast Mode & Media Preferences** | [`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) (`AccessibilityConfig::high_contrast_mode`, `prefers_reduced_motion`, BCP 47 `lang`) | Persisted in TOML `BrowserConfig` and mirrored in `browser-ui::GranularSettingsModel`. | SC 1.4.3 Contrast (Minimum) / SC 2.3.3 Animation from Interactions / SC 3.1.1 Language of Page |
| **End-to-End CSS `@media` Preference Cascade & C-ABI** | [`crates/web-engine/src/dom/media.rs`](./crates/web-engine/src/dom/media.rs), [`crates/browser-app/src/handoff_ui.rs`](./crates/browser-app/src/handoff_ui.rs), [`crates/browser-app-ffi/include/browser_app_ffi.h`](./crates/browser-app-ffi/include/browser_app_ffi.h) (`browser_app_set_media_preferences`) | Evaluates live responsive & WCAG 2.2 CSS `@media` queries (`prefers-color-scheme`, `prefers-contrast`, `prefers-reduced-motion`) in `PureRustWebEngine` and propagates updates end-to-end through `BrowserApp` and the fail-closed `browser_app_set_media_preferences` C-ABI entrypoint (PR #140, #147, #160). | SC 1.4.3 Contrast / SC 1.4.11 Non-text Contrast / SC 2.3.3 Animation from Interactions |
| **Text Scaling (200%+ Resize) & HiDPI** | [`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) (`AccessibilityConfig::font_scale`, `clamped_font_scale()`) | Persisted scaling factor (defaults to `1.0`) sanitized to `0.5..=3.0` (up to 300%, exceeding the 200% requirement) with non-finite (`NaN`, `±inf`) fallback to `1.0`, propagated alongside HiDPI `scale_factor` across `browser-app`, `browser-ui`, and `web-engine`. | SC 1.4.4 Resize Text / Technique G178 |
| **Remappable & Disableable Shortcuts** | [`crates/browser-ui/src/input.rs`](./crates/browser-ui/src/input.rs) & [`crates/browser-ui/src/settings.rs`](./crates/browser-ui/src/settings.rs) (`ShortcutMap`, `GranularSettingsModel::remap_shortcut`, `disable_shortcut`) | Allows users to remap or disable single-key or conflicting keyboard shortcuts so they do not interfere with assistive tools or speech input. | SC 2.1.4 Character Key Shortcuts |
| **Responsive Multi-Device Layouts** | [`crates/browser-ui/src/layout/mod.rs`](./crates/browser-ui/src/layout/mod.rs) (`ResponsiveLayout`, `ChromePlacement`, `SafeAreaInsets`) | Adapts layout breakpoints and Landscape/Portrait ergonomics across Phone (`< 600px`), Tablet (`600..1024px`), and Desktop (`>= 1024px`) with reachable chrome placement and safe-area insets. | SC 1.4.10 Reflow / SC 1.3.4 Orientation |
| **Unified AccessKit `0.25.2` Bridge & Desktop `gui-wgpu` Host** | [`crates/browser-ui/src/accessibility/mod.rs`](./crates/browser-ui/src/accessibility/mod.rs) (`AccessKitBridge`), [`crates/browser-ui/src/accessibility/accesskit_bridge.rs`](./crates/browser-ui/src/accessibility/accesskit_bridge.rs) (`NodeId(1..=32)`), [`crates/browser-ui/src/wgpu_host/accessibility.rs`](./crates/browser-ui/src/wgpu_host/accessibility.rs), [`crates/browser-ui/src/wgpu_host/runner.rs`](./crates/browser-ui/src/wgpu_host/runner.rs), [`crates/browser-ui/src/wgpu_host/keyboard.rs`](./crates/browser-ui/src/wgpu_host/keyboard.rs) | Builds a unified chrome + viewport AccessKit `0.25.2` tree with interactive chrome actions, live `egui` physical-pixel chrome bounds (with `ResponsiveLayout` fallback), hidden-window-first `accesskit_winit` initialization, `WindowEvent` forwarding, `ActionRequested` dispatch across chrome, tabs, modal safety prompts (fail-closed), and viewport DOM nodes, plus a frame-level desktop keyboard shortcut, `Tab`/`Shift+Tab`, and `Escape` focus router. | SC 4.1.2 Name, Role, Value / SC 2.1.1 Keyboard / SC 2.1.2 No Keyboard Trap / SC 2.4.3 Focus Order |
| **Mobile FFI Assistive Snapshots, Action Dispatch & Android Virtual Tree** | [`crates/browser-app-ffi/src/accessibility.rs`](./crates/browser-app-ffi/src/accessibility.rs) (`AccessibilitySnapshot`, `browser_app_dispatch_accessibility_action`, `browser_app_set_media_preferences`), [`crates/browser-app-ffi/src/tab_context.rs`](./crates/browser-app-ffi/src/tab_context.rs), [`crates/browser-app-ffi/src/translation.rs`](./crates/browser-app-ffi/src/translation.rs), [`android/app/src/main/java/dev/rustbrowser/AccessibleViewportView.kt`](./android/app/src/main/java/dev/rustbrowser/AccessibleViewportView.kt) | Exposes panic-safe C-ABI accessibility snapshots, assistive action dispatch (`browser_app_dispatch_accessibility_action`), WCAG 2.2 media preference setters, and dual-context/pre-auth/translation entrypoints, wired into Android's `AccessibilityNodeProvider` virtual tree (`AccessibleViewportView.kt`) for TalkBack/Switch Access navigation (PR #160, #178, #186, #239). | SC 4.1.2 Name, Role, Value / SC 2.1.1 Keyboard |
| **DOM / ARIA Semantic Tree, `lang` & W3C AccName Extraction** | [`crates/web-engine/src/semantic/extract.rs`](./crates/web-engine/src/semantic/extract.rs), [`crates/web-engine/README.md`](./crates/web-engine/README.md) (`SemanticGraph`, `SemanticNode`) | Extracts structured ARIA roles, landmarks, interactive metadata, inherited HTML `lang` attributes, W3C AccName accessible names (`aria-labelledby`, `aria-label`, `<label>`, `alt`, text content, `title`), and `aria-describedby` descriptions for AI agents and assistive tree bridging (PR #233). | SC 4.1.2 Name, Role, Value / SC 3.1.1 Language of Page / SC 3.1.2 Language of Parts |

---

## 2. Planned Accessibility Milestones (Remaining Phase 4–6)

As defined in [`docs/roadmap.md`](./docs/roadmap.md):

- **Phase 4 — GPU Web Viewport Composition & Full Desktop Accessibility:**
  - Integrate `anyrender_vello`/`blitz-dom` GPU web viewport rendering into `WgpuEguiUiHost` with live focus indicators (WCAG 2.2 SC 2.4.11 / SC 2.4.13) and accessible announcements for Human <-> AI Handoff state transitions (`WaitingForHuman`, emergency stop) in the live event loop.
- **Phase 5 — iOS Host Accessibility Wrapper:**
  - Connect `browser-app-ffi`'s `AccessibilitySnapshot`, `browser_app_dispatch_accessibility_action`, and `browser_app_set_media_preferences` into a concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper (matching the Android `AccessibilityNodeProvider` virtual tree shipped in PR #239).
- **Phase 6 — Local Offline Media Descriptions:**
  - Use local Pure-Rust multimodal models (`candle`, `ocrs`, `symphonia`) in `media-describer` to generate offline alt-text, OCR transcriptions, and audio captions without requiring cloud services.

---

## 3. Known Limitations

- **Default Build Is Headless; Desktop GUI Is Opt-In (`gui-wgpu`):** Default builds run `HeadlessUiShell` without opening a native window. Native desktop chrome and `accesskit_winit` forwarding require `--features gui-wgpu` with an active display server.
- **GPU Web Viewport & iOS VoiceOver Wrapper Pending:** Live `anyrender_vello`/`blitz-dom` GPU web viewport composition (Phase 4) and the concrete iOS VoiceOver (`UIAccessibility`) host shell wrapper (Phase 5) are not yet shipped.

---

## 4. Accessibility Feedback

If you identify an accessibility barrier, WCAG 2.2 gap in our semantic extraction or UI models, or a suggestion for Phase 4 `AccessKit` integration, please open an issue on `https://github.com/Gui100000/Rust-browser/issues` describing:

- The affected crate or component (`browser-core`, `browser-ui`, `web-engine`, `browser-app`).
- The WCAG 2.2 success criterion or assistive technology workflow involved.
- Expected behavior and any reproduction steps.

---

## 5. Related Documentation

- [`docs/roadmap.md`](./docs/roadmap.md) — 6-phase development roadmap (including Phase 4 `AccessKit` entry/exit gates).
- [`docs/cross-device.md`](./docs/cross-device.md) — PC, Tablet, and Phone responsive breakpoints and input abstractions.
- [`PRIVACY.md`](./PRIVACY.md) — Privacy policy and external LLM data-sharing boundaries.
- [`SECURITY.md`](./SECURITY.md) — Vulnerability disclosure policy and response SLAs.
- [`THIRD_PARTY_LICENSES.md`](./THIRD_PARTY_LICENSES.md) — Auto-generated third-party crate inventory.
