# `browser-ui`

Responsive, touch-and-desktop-ready UI architecture boundaries for **Desktop**, **Tablet**, and **Phone** targets.

`browser-ui` is intentionally decoupled from concrete GUI frameworks (`iced`/`egui`, planned for Phase 4) so responsive layout breakpoints, unified touch/pointer/keyboard input events, Handoff switch view models, and granular settings remain testable and portable across all targets.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `layout` | `ResponsiveLayout`, `LayoutMode`, `ChromePlacement`, `SafeAreaInsets` | Maps `ViewportSize` and `SafeAreaInsets` to `DesktopMultiPane`, `TabletSplitView`, or `PhoneCompactSinglePane` with ergonomic `TopAddressBar` / `BottomReachableBar` chrome placement. |
| `input` | `InputEvent`, `PointerButton`, `SwipeDirection` | Unified pointer, keyboard, and touch/swipe input abstraction. |
| `handoff_ui` | `HandoffSwitchState` | View model for the physical Human <-> AI Handoff switch and status badge. |
| `settings` | `GranularSettingsModel`, `AgentAutonomyLevel` | UI model backing granular TOML browser and agent settings. |
| `shell` | `UiShell`, `HeadlessUiShell` | UI shell trait and headless implementation for tests and CLI/server runtimes. |

## Verification Commands

```bash
cargo check -p browser-ui
cargo test -p browser-ui
cargo clippy -p browser-ui --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-ui --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
