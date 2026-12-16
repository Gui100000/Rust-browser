# `browser-app-ffi`

Pure-Rust, panic-safe **C-ABI FFI bridge** for embedding [`browser-app`](../browser-app/README.md) in Desktop, Android (JNI/NDK), and iOS (Swift/Objective-C) host shells.

> **Status:** Exposes `rlib`, `staticlib`, and `cdylib` library artifacts alongside a checked-in C99 header at [`include/browser_app_ffi.h`](./include/browser_app_ffi.h) with zero additional third-party dependencies. Full Kotlin/AAR and Swift/XCFramework packaging remains planned for Phase 5.

## Internal Workspace Dependencies

- [`browser-app`](../browser-app/README.md) (`default-features = false`)
- [`browser-core`](../browser-core/README.md)
- [`browser-ui`](../browser-ui/README.md)

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | No | Opts into `browser-app/desktop-profiles` for desktop embeddings. Omit (or pass `--no-default-features`) on Android and iOS builds. |
| `net` | No | Opts into `browser-app/net` (`PureRustHttpFetcher` with `rustls-rustcrypto`) so `browser_app_create` attaches live HTTP/HTTPS fetching. |
| `vector-render` | No | Opts into `browser-app/vector-render` (`vello_cpu` + `parley`) for anti-aliased RGBA viewport rasterization. |
| `layout` | No | Opts into `browser-app/layout` (`taffy`) for CSS Flexbox/Grid layout computation. |

## Exported C-ABI Entrypoints

All functions are declared in [`include/browser_app_ffi.h`](./include/browser_app_ffi.h), validate pointer and enum arguments, catch Rust panics with `std::panic::catch_unwind`, and return explicit `int32_t` status codes (`BROWSER_APP_FFI_OK == 0`):

| Symbol | Responsibility |
| --- | --- |
| `browser_app_create` | Allocates an opaque `BrowserAppHandle` for `Desktop` (`0`), `Android` (`1`), or `Ios` (`2`). |
| `browser_app_destroy` | Destroys a `BrowserAppHandle` created by `browser_app_create`. |
| `browser_app_hot_swap_mode` | Hot-swaps between `Headless` (`0`) and `Gui` (`1`) without losing tabs. |
| `browser_app_handle_viewport_resize` | Updates logical viewport dimensions, scale factor, and mobile `SafeAreaInsets`. |
| `browser_app_update_viewport_geometry_json` | Validates and updates viewport dimensions, DPR, safe-area insets (`top/right/bottom/left`), and orientation (`Portrait`/`Landscape`), returning computed responsive layout geometry JSON. |
| `browser_app_open_tab` | Validates a UTF-8 URL against `NavigationPolicy` and opens a new tab. |
| `browser_app_navigate_tab` | Validates a UTF-8 URL against `NavigationPolicy` and navigates an existing tab. |
| `browser_app_switch_tab` | Switches the active tab across the tab manager, orchestrator, and UI shell. |
| `browser_app_close_tab` | Closes an open tab by numeric tab ID. |
| `browser_app_tab_count` | Queries the current open tab count. |
| `browser_app_submit_omnibox_url` | Normalizes bare domains, enforces `NavigationPolicy`, and navigates the active tab via `BrowserApp::submit_omnibox_url`. |
| `browser_app_go_back` | Navigates the active tab one step backward in its per-tab history stack. |
| `browser_app_go_forward` | Navigates the active tab one step forward in its per-tab history stack. |
| `browser_app_reload_active_tab` | Reloads the active tab and synchronizes engine/UI loading state. |
| `browser_app_active_tab_json` | Serializes active tab metadata, navigation flags (`can_go_back`, `can_go_forward`, `is_loading`), tab count, and open tab list as UTF-8 JSON. |
| `browser_app_dispatch_touch_tap` | Dispatches a bounds/finiteness-validated touch tap event and returns outcome JSON. |
| `browser_app_dispatch_touch_swipe` | Dispatches a directional touch swipe/scroll gesture and returns outcome JSON. |
| `browser_app_dispatch_pointer_click` | Dispatches a bounds/finiteness-validated pointer click event and returns outcome JSON. |
| `browser_app_dismiss_overlay` | Dismisses an active modal safety prompt or open phone tab drawer (backdrop dismissal). |
| `browser_app_handoff_mode` | Queries the current handoff control mode (`Human`, `AiAgent`, `Collaborative`, `WaitingForHuman`). |
| `browser_app_handoff_state_json` | Serializes full handoff control state, status badge, and token-emission status as UTF-8 JSON. |
| `browser_app_emergency_stop` | Triggers instant Emergency Stop ("Stop Agent / Take Control") under Zero-Token Sleep. |
| `browser_app_submit_preauth_decision` | Submits granular human safety/pre-authorization decisions (`Deny`, `AllowOnce`, `AllowTimes(n)`, `AllowForSession`, `AllowPermanently`). |
| `browser_app_submit_preauth_decision_with_message` | Submits granular human pre-authorization decisions paired with an optional sanitized 1,000-char Human -> Agent message. |
| `browser_app_active_tab_context_mode` | Queries the active tab's `TabContextMode` (`DualIsolated` default ON vs `UnifiedShared`). |
| `browser_app_tab_context_summary_json` | Serializes a redacted, metadata-only `TabContextInspection` JSON snapshot for the active tab. |
| `browser_app_set_tab_context_mode` | Switches a tab's `TabContextMode` under `UserDirect` provenance (enforcing explicit risk acknowledgment for `UnifiedShared`). |
| `browser_app_selective_copy_to_agent` | Performs selective Human -> Agent copy (`Setting`, `CookiePartitionEntry`, `OAuthHandleRef`, `StorageEntry`) and returns a redacted audit record JSON. |
| `browser_app_set_agent_translation_override` | Sets the active tab's `AgentTranslationOverride` (`DefaultEnglish`, `OriginalLanguage`, or validated BCP-47 `UserRequestedLanguage`). |
| `browser_app_get_agent_translation_override_json` | Queries the active tab's `AgentTranslationOverride` discriminant and structured JSON snapshot. |
| `browser_app_accessibility_snapshot_json` | Serializes the WCAG 2.2 accessibility tree and mounted semantic nodes as UTF-8 JSON for Android TalkBack and iOS VoiceOver hosts. |
| `browser_app_set_media_preferences` | Synchronizes WCAG 2.2 user media preferences (`prefers-color-scheme`, `prefers-contrast`, `prefers-reduced-motion`). |
| `browser_app_status_summary_json` | Serializes `AppStatusSummary` as a heap-allocated UTF-8 JSON C string. |
| `browser_app_render_viewport_rgba` | Rasterizes the active tab's viewport into tightly packed RGBA8 pixels for direct native bitmap presentation. |
| `browser_app_bytes_free` | Frees a heap-allocated byte buffer returned by `browser_app_render_viewport_rgba`. |
| `browser_app_scroll_viewport` | Scrolls the active tab's rendered viewport by `(delta_x, delta_y)` in logical CSS pixels. |
| `browser_app_string_free` | Frees any heap-allocated UTF-8 JSON C string returned by `browser_app_*` FFI functions. |

## Header Maintenance Note

`include/browser_app_ffi.h` is maintained directly as a checked-in C99 header and verified against the Rust exports by `tests/c_header_sync.rs`. If contributors run `cbindgen` externally to inspect or regenerate bindings, keep it strictly outside `Cargo.toml` so its `MPL-2.0` license never enters the Cargo dependency graph.

## Verification Commands

```bash
cargo check -p browser-app-ffi --no-default-features
cargo test -p browser-app-ffi --no-default-features
cargo build -p browser-app-ffi --no-default-features
cargo clippy -p browser-app-ffi --all-targets --no-default-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-app-ffi --no-deps
```

## Related Documentation

- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
