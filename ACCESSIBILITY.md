# Accessibility Statement & WCAG 2.2 Readiness

This document describes the current accessibility capabilities of **Rust-browser** (`Gui100000/Rust-browser`), our **WCAG 2.2** design targets, and the roadmap for native assistive technology support.

> **Current Implementation Status (Phases 1–2 Implemented, Phase 4 Planned for Native GUI & `AccessKit`):** Rust-browser currently ships headless/library domain models, DOM/ARIA semantic extraction, and persisted WCAG 2.2 configuration primitives. **No native desktop GUI window or OS screen-reader bridge is shipped yet** — concrete GUI rendering (`iced`/`egui`) and native desktop accessibility (`AccessKit`) are planned for **Phase 4** ([`docs/roadmap.md`](./docs/roadmap.md)).

---

## 1. Implemented Accessibility Capabilities (Phases 1–2)

| Area | Crate / File | Implemented Behavior | WCAG 2.2 Reference |
| --- | --- | --- | --- |
| **High-Contrast Mode Preference** | [`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) (`AccessibilityConfig::high_contrast_mode`) | Persisted in TOML `BrowserConfig` (defaults to `false`) and mirrored in `browser-ui::GranularSettingsModel`. | SC 1.4.3 Contrast (Minimum) / Technique G174 |
| **Text Scaling (200%+ Resize)** | [`crates/browser-core/src/config.rs`](./crates/browser-core/src/config.rs) (`AccessibilityConfig::font_scale`, `clamped_font_scale()`) | Persisted scaling factor (defaults to `1.0`) sanitized to `0.5..=3.0` (up to 300%, exceeding the 200% requirement) with non-finite (`NaN`, `±inf`) fallback to `1.0`. | SC 1.4.4 Resize Text / Technique G178 |
| **Remappable & Disableable Shortcuts** | `crates/browser-ui/src/input.rs` & `crates/browser-ui/src/settings.rs` (`ShortcutMap`, `GranularSettingsModel::remap_shortcut`, `disable_shortcut`) | Allows users to remap or disable single-key or conflicting keyboard shortcuts so they do not interfere with assistive tools or speech input. | SC 2.1.4 Character Key Shortcuts |
| **Responsive Multi-Device Layouts** | [`crates/browser-ui/src/layout/mod.rs`](./crates/browser-ui/src/layout/mod.rs) (`ResponsiveLayout`, `ChromePlacement`, `SafeAreaInsets`) | Adapts layout breakpoints across Phone (`< 600px`), Tablet (`600..1024px`), and Desktop (`>= 1024px`) with reachable chrome placement and safe-area insets. | SC 1.4.10 Reflow / SC 1.3.4 Orientation |
| **DOM / ARIA Semantic Tree Extraction** | [`crates/web-engine/README.md`](./crates/web-engine/README.md) (`SemanticGraph`, `SemanticNode`) | Extracts structured ARIA roles, labels, landmarks, and interactive element metadata from HTML documents for both AI agents and future accessibility tree bridging. | SC 4.1.2 Name, Role, Value |

---

## 2. Planned Accessibility Milestones (Phase 4 & Beyond)

As defined in [`docs/roadmap.md`](./docs/roadmap.md):

- **Phase 4 — Native Desktop Accessibility (`AccessKit`):**
  - Integrate Pure-Rust **`AccessKit`** in `browser-ui` and `browser-app` to expose a live native accessibility tree to platform screen readers (NVDA / Narrator on Windows, VoiceOver on macOS, Orca / AT-SPI on Linux).
  - Bind `AccessibilityConfig::high_contrast_mode` and `AccessibilityConfig::clamped_font_scale()` directly into the concrete `iced`/`egui` GUI theme and `wgpu`/`vello` viewport renderer.
  - Ensure full keyboard navigation, visible focus indicators (WCAG 2.2 SC 2.4.11 / SC 2.4.13), and accessible announcements for Human <-> AI Handoff state transitions (`WaitingForHuman`, emergency stop).
- **Phase 5 — Mobile Host Accessibility:**
  - Bridge semantic roles and focus order into Android (`AccessibilityNodeInfo`) and iOS (`UIAccessibility`) host shells via the embeddable `BrowserApp` library boundary.
- **Phase 6 — Local Offline Media Descriptions:**
  - Use local Pure-Rust multimodal models (`candle`, `ocrs`, `symphonia`) in `media-describer` to generate offline alt-text, OCR transcriptions, and audio captions without requiring cloud services.

---

## 3. Known Limitations (Phases 1–2)

- **No Native GUI or Screen Reader Output Yet:** `browser-app` currently runs as a CLI/library harness (`HeadlessUiShell`) and does not open a native window or emit OS accessibility events.
- **Settings Are Persisted, Not Visually Rendered Yet:** `high_contrast_mode` and `font_scale` are validated and round-tripped through TOML and `GranularSettingsModel`, but visual rendering awaits the Phase 4 GUI toolkit integration.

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
