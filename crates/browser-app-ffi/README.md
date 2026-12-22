# `browser-app-ffi`

Pure-Rust, panic-safe **C-ABI FFI bridge** for embedding [`browser-app`](../browser-app/README.md) in Desktop, Android (JNI/NDK), and iOS (Swift/Objective-C) host shells.

> **Status:** Exposes `rlib`, `staticlib`, and `cdylib` library artifacts alongside a checked-in C99 header at [`include/browser_app_ffi.h`](./include/browser_app_ffi.h) and the Android JNI/APK shell under `android/` on `main` with zero additional third-party dependencies. Swift/XCFramework packaging remains planned.

## Internal Workspace Dependencies

- [`browser-app`](../browser-app/README.md) (`default-features = false`)
- [`browser-core`](../browser-core/README.md)
- [`browser-ui`](../browser-ui/README.md)

## Cargo Features

`default = []` (all features are opt-in so mobile/FFI artifacts keep minimal dependency graphs).

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | No | Opts into `browser-app/desktop-profiles` for desktop embeddings. Omit on Android and iOS builds. |
| `net` | No | Opts into `browser-app/net` (`PureRustHttpFetcher` with `rustls-rustcrypto`) for live HTTP/HTTPS fetching. |
| `vector-render` | No | Opts into `browser-app/vector-render` (`vello_cpu` + `parley`) for anti-aliased RGBA viewport rasterization. |
| `layout` | No | Opts into `browser-app/layout` (`taffy`) for CSS Flexbox/Grid layout computation. |
| `js` | No | Opts into `browser-app/js` (`boa_engine`) for Pure-Rust JavaScript execution. |
| `persistence` | No | Opts into `browser-app/persistence` (`redb`) for persistent tab, audit, and unified profile (`profile.redb`) stores. |
| `adblock` | No | Opts into `browser-app/adblock` (isolated `MPL-2.0` content blocker). |
| `wasmi` | No | Opts into `browser-app/wasmi` (`wasmi 2.0` W^X-safe Pure-Rust WebAssembly runtime). |
| `updater` | No | Opts into `browser-app/updater` for Ed25519 signed self-update manifest checks and verified APK downloads (returns `FfiStatus::Unsupported` / `BROWSER_APP_FFI_ERR_UNSUPPORTED = 11` when omitted under `--no-default-features`). |
| `webauthn` | No | Opts into `browser-app/webauthn` (`passkey 0.6.0` Pure-Rust `rust-crypto`) for taint-gated Passkeys and WebAuthn authentication. |

## Exported C-ABI Entrypoints

All 71 functions are declared in [`include/browser_app_ffi.h`](./include/browser_app_ffi.h), validate pointer and enum arguments, catch Rust panics with `std::panic::catch_unwind`, and return explicit `int32_t` status codes (`BROWSER_APP_FFI_OK == 0`):

| Symbol | Responsibility |
| --- | --- |
| `browser_app_create` | Allocates an opaque `BrowserAppHandle` for `Desktop` (`0`), `Android` (`1`), or `Ios` (`2`). |
| `browser_app_create_with_profile` | Allocates a `BrowserAppHandle` backed by a validated profile directory (`config.toml`, `tabs.redb`, `audit.redb`, `profile.redb`), or in-memory when `profile_dir_utf8` is `NULL`. |
| `browser_app_destroy` | Destroys a `BrowserAppHandle` created by `browser_app_create`. |
| `browser_app_enable_experimental_tls` | Explicitly opts a handle into experimental Pure-Rust TLS on non-production builds compiled with `net` (ADR 0005 fail-closed). |
| `browser_app_hot_swap_mode` | Hot-swaps between `Headless` (`0`) and `Gui` (`1`) without losing tabs. |
| `browser_app_handle_viewport_resize` | Updates logical viewport dimensions, scale factor, and mobile `SafeAreaInsets`. |
| `browser_app_update_viewport_geometry_json` | Validates and updates viewport dimensions, DPR, safe-area insets, and orientation, returning layout geometry JSON. |
| `browser_app_open_tab` | Validates a UTF-8 URL against `NavigationPolicy` and opens a new tab. |
| `browser_app_navigate_tab` | Validates a UTF-8 URL against `NavigationPolicy` and navigates an existing tab. |
| `browser_app_switch_tab` | Switches the active tab across the tab manager, orchestrator, and UI shell. |
| `browser_app_close_tab` | Closes an open tab by numeric tab ID. |
| `browser_app_tab_count` | Queries the current open tab count. |
| `browser_app_submit_omnibox_url` | Normalizes bare domains, enforces `NavigationPolicy`, and navigates the active tab. |
| `browser_app_go_back` | Navigates the active tab one step backward in its per-tab history stack. |
| `browser_app_go_forward` | Navigates the active tab one step forward in its per-tab history stack. |
| `browser_app_reload_active_tab` | Reloads the active tab and synchronizes engine/UI loading state. |
| `browser_app_active_tab_json` | Serializes active tab metadata, navigation flags (`can_go_back`, `can_go_forward`, `is_loading`), and open tab list as JSON. |
| `browser_app_dispatch_touch_tap` | Dispatches a bounds/finiteness-validated touch tap event and returns outcome JSON. |
| `browser_app_dispatch_viewport_text_input` | Dispatches UTF-8 IME/keyboard text commits and backspace deletions to the focused editable webpage `ViewportNode` and returns outcome JSON. |
| `browser_app_dispatch_touch_swipe` | Dispatches a directional touch swipe/scroll gesture and returns outcome JSON. |
| `browser_app_dispatch_pointer_click` | Dispatches a bounds/finiteness-validated pointer click event and returns outcome JSON. |
| `browser_app_dismiss_overlay` | Dismisses an active modal safety prompt or open phone tab drawer (backdrop dismissal). |
| `browser_app_handoff_mode` | Queries the current handoff control mode (`Human`, `AiAgent`, `Collaborative`, `WaitingForHuman`). |
| `browser_app_handoff_state_json` | Serializes full handoff control state, status badge, and token-emission status as UTF-8 JSON. |
| `browser_app_emergency_stop` | Triggers instant Emergency Stop ("Stop Agent / Take Control") under Zero-Token Sleep. |
| `browser_app_submit_preauth_decision` | Submits granular human pre-authorization decisions (`Deny`, `AllowOnce`, `AllowTimes(n)`, `AllowForSession`, `AllowPermanently`). |
| `browser_app_submit_preauth_decision_with_message` | Submits granular human pre-authorization decisions paired with an optional sanitized 1,000-char Human -> Agent message. |
| `browser_app_active_tab_context_mode` | Queries the active tab's `TabContextMode` (`DualIsolated` default ON vs `UnifiedShared`). |
| `browser_app_tab_context_summary_json` | Serializes a redacted, metadata-only `TabContextInspection` JSON snapshot for the active tab. |
| `browser_app_set_tab_context_mode` | Switches a tab's `TabContextMode` under `UserDirect` provenance (enforcing explicit risk acknowledgment for `UnifiedShared`). |
| `browser_app_selective_copy_to_agent` | Performs selective Human -> Agent copy (`Setting`, `CookiePartitionEntry`, `OAuthHandleRef`, `StorageEntry`) and returns audit JSON. |
| `browser_app_set_agent_translation_override` | Sets the active tab's `AgentTranslationOverride` (`DefaultEnglish`, `OriginalLanguage`, or BCP-47 `UserRequestedLanguage`). |
| `browser_app_get_agent_translation_override_json` | Queries the active tab's `AgentTranslationOverride` discriminant and structured JSON snapshot. |
| `browser_app_accessibility_snapshot_json` | Serializes the WCAG 2.2 accessibility tree and mounted semantic nodes as JSON for Android TalkBack and iOS VoiceOver hosts. |
| `browser_app_dispatch_accessibility_action` | Dispatches an assistive-technology action (`BROWSER_APP_A11Y_ACTION_*`) against a target node ID and returns outcome JSON. |
| `browser_app_set_media_preferences` | Synchronizes WCAG 2.2 user media preferences (`prefers-color-scheme`, `prefers-contrast`, `prefers-reduced-motion`). |
| `browser_app_set_font_scale` | Synchronizes the host OS accessibility font-scale factor (clamped to `0.5..=3.0`), recomputing web viewport metrics and bumping the accessibility snapshot revision. |
| `browser_app_set_adblock_enabled` | Enables or disables the live Pure-Rust Ad & Tracker Blocker (`1`/`0`), persisting to `config.toml` when a profile is attached and failing closed when the `adblock` feature is absent. |
| `browser_app_set_privacy_signals` | Updates live Global Privacy Control (`Sec-GPC: 1` / `navigator.globalPrivacyControl`) and Do Not Track (`DNT: 1` / `navigator.doNotTrack`) flags (`1`/`0`) in place without rebuilding the HTTP fetcher or losing cookie/TLS state. |
| `browser_app_status_summary_json` | Serializes `AppStatusSummary` as a heap-allocated UTF-8 JSON C string. |
| `browser_app_ui_snapshot_json` | Serializes a coalesced UI chrome snapshot (tabs, navigation flags, handoff, and optional accessibility revision delta) as JSON. |
| `browser_app_inspect_file_metadata_json` | Inspects file bytes via `FileMetadataInspector`, updates UI/audit state, and returns the `FileMetadataReport` JSON string. |
| `browser_app_edit_captured_media_json` | Applies post-capture screenshot/video edits (zoom/crop, resize, FPS retiming) and universal export from a JSON request. |
| `browser_app_render_viewport_rgba` | Rasterizes the active tab's viewport into tightly packed RGBA8 pixels for direct native bitmap presentation. |
| `browser_app_bytes_free` | Frees a heap-allocated byte buffer returned by `browser_app_render_viewport_rgba`. |
| `browser_app_scroll_viewport` | Scrolls the active tab's rendered viewport by `(delta_x, delta_y)` in logical CSS pixels. |
| `browser_app_set_viewport_zoom` | Updates the active tab's rendered viewport zoom factor (clamped to valid bounds). |
| `browser_app_pending_preauth_json` | Serializes the currently pending pre-authorization prompt details (if any) as UTF-8 JSON. |
| `browser_app_list_preauth_grants_json` | Serializes all active pre-authorization grants as UTF-8 JSON. |
| `browser_app_revoke_preauth_grant` | Revokes an active pre-authorization grant by ID along with any bound cookies. |
| `browser_app_ai_inspector_snapshot_json` | Synchronizes active-tab checkpoints and serializes the Live AI Inspector snapshot (pause/handoff state, activity stream, checkpoints, chat policy) as JSON. |
| `browser_app_ai_inspector_pause` | Pauses autonomous agent execution with a mandatory non-empty human reason and returns outcome JSON. |
| `browser_app_ai_inspector_resume` | Resumes paused autonomous agent execution and returns outcome JSON. |
| `browser_app_ai_inspector_inject_directive` | Injects a mandatory non-empty human steering directive into the Live AI Inspector and returns outcome JSON. |
| `browser_app_rollback_agent_steps` | Rolls back `N >= 1` recorded agent steps on the active tab with a mandatory non-empty human reason and returns `RollbackReceipt` JSON. |
| `browser_app_restore_checkpoint` | Restores the active tab to a specific `checkpoint_id` with a mandatory non-empty human reason and returns `RollbackReceipt` JSON. |
| `browser_app_action_log_query_json` | Queries the segmented Action Log filtered by actor segment (`BROWSER_APP_ACTION_LOG_SEGMENT_*`) and optional search query, returning entries and automated error-analysis JSON. |
| `browser_app_action_log_delete_ids` | Deletes specific action log entries by their 64-bit entry IDs and optionally reports the removed count. |
| `browser_app_action_log_clear_all` | Clears all user-facing action log entries while preserving the non-pausable compliance audit sink. |
| `browser_app_action_log_export` | Exports filtered action log entries in JSON or NDJSON format (`BROWSER_APP_ACTION_LOG_FORMAT_*`). |
| `browser_app_action_log_import` | Imports action log entries from a JSON or NDJSON payload (`BROWSER_APP_ACTION_LOG_IMPORT_*`) and returns `ImportReport` JSON. |
| `browser_app_browsing_drawers_json` | Serializes browsing drawers (bookmarks, history, downloads, active-tab bookmark state, and adblock privacy status) with optional search filtering as JSON. |
| `browser_app_toggle_bookmark` | Toggles the bookmark state for the active tab's URL in an optional folder and returns result JSON. |
| `browser_app_remove_bookmark` | Removes a bookmark by numeric `bookmark_id`. |
| `browser_app_remove_history_entry` | Removes a browsing history entry by numeric `history_id`. |
| `browser_app_clear_history` | Clears all browsing history entries and optionally reports the cleared count. |
| `browser_app_cancel_download` | Cancels an active tracked download by numeric `download_id` and returns updated `DownloadItem` JSON. |
| `browser_app_remove_download` | Removes a tracked download by numeric `download_id`. |
| `browser_app_check_update_json` | Checks a signed update manifest for `BROWSER_APP_UPDATE_CHANNEL_*` (`STABLE = 0`, `PRERELEASE = 1`) against `UpdateKeyRing::default_pinned()` and returns outcome JSON; requires `updater` (`FfiStatus::Unsupported` / `BROWSER_APP_FFI_ERR_UNSUPPORTED = 11` under `--no-default-features`). |
| `browser_app_download_verified_update_apk` | Downloads an update APK over strict HTTPS with streaming byte-length and SHA-256 verification and `.apk.part` cleanup on mismatch; requires `updater` (`FfiStatus::Unsupported` / `BROWSER_APP_FFI_ERR_UNSUPPORTED = 11` under `--no-default-features`). |
| `browser_app_find_in_page_json` | Runs a bounded Find-in-Page search (`MAX_FIND_QUERY_CHARS = 512`, `MAX_FIND_MATCHES = 1_000`) on the active tab, scrolls the first match into view, and returns structured JSON state (`counter_label`, `announcement`, match bounds). |
| `browser_app_find_in_page_step_json` | Steps forward (`1`) or backward (`0`) through active-tab Find-in-Page matches with wrap-around, scrolls the active match into view, and returns updated JSON state. |
| `browser_app_find_in_page_close` | Closes the active Find-in-Page session and clears cached match state. |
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
