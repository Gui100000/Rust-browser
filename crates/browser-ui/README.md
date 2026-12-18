# `browser-ui`

Responsive, touch-and-desktop-ready UI architecture for **Desktop**, **Tablet**, and **Phone** targets with toolkit-agnostic headless models by default and an opt-in Pure-Rust `wgpu 30` + `egui 0.38` + `winit 0.30` + `AccessKit 0.25.2` desktop host (`gui-wgpu`, per [ADR 0004](../../docs/adr/0004-gui-gpu-stack-alignment.md)).

> **Status:** Toolkit-agnostic layout, input, browsing, handoff, safety prompts, AI inspector, action-log viewer, media editor, metadata inspector, accessibility (`AccessKitBridge`), and the opt-in `wgpu_host` desktop GUI (`gui-wgpu`) are **Implemented on `main`**. The default build (`default = []`) stays toolkit-free so mobile FFI and headless targets remain lightweight.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)

## Cargo Features

`default = []` (toolkit-free headless UI models by default).

| Feature | Default | Description |
| --- | --- | --- |
| `accesskit` | No | Enables `AccessKitBridge` (`accesskit 0.25.2`) for native screen-reader tree updates. |
| `gui-wgpu` | No | Enables `accesskit` and the `wgpu_host` module (`egui 0.38`, `egui-wgpu`, `egui-winit`, `wgpu 30`, `winit 0.30`, `accesskit_winit`). |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `accessibility` | `AccessibilityBridge`, `AccessKitBridge` (`accesskit`), `AccessibilitySnapshot`, `FocusState`, `ChromeFocusTarget`, `ViewportAccessibilitySubtree` | Toolkit-agnostic WCAG 2.2 accessibility roles, focus state, live announcements, and viewport semantic projection. |
| `action_log_ui` | `ActionLogViewerModel`, `ActionLogCommand` | Segmented human/AI/LLM action-log viewer, error-analysis badges, and export/import models. |
| `ai_inspector` | `AiInspectorModel`, `AiInspectorCommand`, `AgentActivityEntry`, `AgentCheckpointSummary`, `ChatModerationCommand` | Live AI inspector, multi-agent bridge stream, moderation controls, and step-by-step rollback UI models. |
| `browsing` | `BrowserControlCommand`, `TabNavigationState`, `BookmarksDrawerModel`, `HistoryDrawerModel`, `DownloadsDrawerModel` | Core browsing controls (Back/Forward/Reload/Stop/NewTab) and Bookmarks/History/Downloads drawers. |
| `handoff_ui` | `HandoffSwitchState`, `HandoffWorkspaceSummaryModel`, `HandoffPacketSummaryItem` | View model for the Human <-> AI Handoff switch, status badge, and session handoff summary. |
| `host` | `UiHost`, `HeadlessUiHost`, `HostBridgeState`, `HostCommand`, `HostEvent` | Main-thread `UiHost` boundary and thread-safe `HostBridgeState` for `Headless <-> Gui` hot-swap. |
| `input` | `InputEvent`, `InputOutcome`, `UiCommand`, `PointerButton`, `SwipeDirection` | Unified pointer, touch/swipe, keyboard, and remappable shortcut input abstractions. |
| `layout` | `ResponsiveLayout`, `LayoutMode`, `ChromePlacement`, `SafeAreaInsets` | Maps `ViewportSize` and `SafeAreaInsets` to `DesktopMultiPane`, `TabletSplitView`, or `PhoneCompactSinglePane`. |
| `media_editor_ui` | `MediaEditorPanelModel`, `MediaEditorCommand` | Post-Capture Screenshot & Video Editor + Universal Export UI models, commands, and layout. |
| `metadata_inspector_ui` | `MetadataInspectorPanelModel`, `MetadataInspectorCommand` | Universal File Metadata & Properties Inspector UI models, spoofing warnings, and commands. |
| `safety_prompt` | `SafetyPromptModel`, `SafetyPromptDecision`, `SafetyPromptKind` | Accessible Human-in-the-Loop safety confirmation prompt models for taint and handoff gates. |
| `settings` | `GranularSettingsModel`, `AgentAutonomyLevel` | Granular user-facing settings model bridging `browser-ui` and `browser_core::BrowserConfig`. |
| `shell` | `UiShell`, `HeadlessUiShell` | Toolkit-agnostic UI shell trait and state-only headless implementation for tests and CLI/mobile hosts. |
| `tab_context_ui` | `TabContextPanelModel`, `TabContextCommand` | Per-tab Dual/Secondary Browser Context controls, selective copy UI, and sandbox invariant badges. |
| `translation_ui` | `TranslationOverrideModel`, `TranslationOverrideCommand` | Human-facing AI agent translation override controls (`DefaultEnglish`, `OriginalLanguage`, BCP-47 overrides). |
| `wgpu_host` (`gui-wgpu`) | `WgpuEguiUiHost`, `ChromeRenderAction`, `DesktopWindowConfig` | Feature-gated main-thread `wgpu` + `egui` + `winit` + `AccessKit` desktop GUI host. |

## Verification Commands

```bash
cargo check -p browser-ui
cargo test -p browser-ui
cargo check -p browser-ui --features gui-wgpu
cargo clippy -p browser-ui --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-ui --no-deps
```

## Related Documentation

- [`docs/adr/0004-gui-gpu-stack-alignment.md`](../../docs/adr/0004-gui-gpu-stack-alignment.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
