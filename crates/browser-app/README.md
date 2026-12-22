# `browser-app`

Unified Headless + GUI composition root structured as an **embeddable library (`src/lib.rs`)** for Desktop, Android, and iOS host shells plus a **thin desktop CLI binary (`src/main.rs`)**.

> **Status:** Wires `PureRustWebEngine`, `HtmlNormalizer`, `UniversalNormalizer`, `PostCaptureMediaEditor`, `FileMetadataInspector`, `HeadlessUiShell`, `HostBridgeState`, `SharedStateOrchestrator`, `DefaultTaintFirewall`, `JsonPortableMigrator`, `MetadataFallbackDescriber`, live loopback MCP/CDP transports, optional `wgpu`/`egui`/`winit` desktop GUI (`desktop_host` under `gui-wgpu`), signed self-updates (`updater`), and `redb` persistence (`persistence`) — all **Implemented on `main`**.

## Allowed Internal Workspace Dependencies

- All 7 other workspace crates: [`agent-mcp`](../agent-mcp/README.md), [`browser-core`](../browser-core/README.md), [`browser-migrator`](../browser-migrator/README.md), [`browser-ui`](../browser-ui/README.md), [`file-normalizer`](../file-normalizer/README.md), [`media-describer`](../media-describer/README.md), and [`web-engine`](../web-engine/README.md)

## Cargo Features

`default = ["desktop-profiles", "persistence", "js", "layout", "documents", "pdf", "search", "ocr"]`. Pass `--no-default-features` for minimal mobile/FFI builds.

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | Yes | Forwards `browser-migrator/desktop-profiles` and enables `FileAuditSink` and desktop terminal runner. |
| `persistence` | Yes | Forwards `browser-core/persistence` (`redb` persistent `tabs.redb` and `audit.redb` stores). |
| `js` | Yes | Forwards `web-engine/js` (`boa_engine` Pure-Rust JavaScript runtime and `--js-worker` subprocess). |
| `layout` | Yes | Forwards `web-engine/layout` (`taffy` CSS Flexbox/Grid layout computation). |
| `documents` | Yes | Forwards `file-normalizer/documents` (`yolowdoc` Office/ODF/EPUB/CSV conversion). |
| `pdf` | Yes | Forwards `file-normalizer/pdf` (`yolowpdf` Pure-Rust PDF extraction). |
| `search` | Yes | Forwards `file-normalizer/search` (`tantivy` local BM25 chunk indexing). |
| `ocr` | Yes | Forwards `file-normalizer/ocr`, `media-describer/ocr`, and `dep:ocrs` (`ocrs` Pure-Rust OCR and `OcrsMediaDescriber` host helpers). |
| `candle` | No | Forwards `media-describer/candle` (opt-in Pure-Rust `candle-core` captioning seam and `CandleCaptioningSeam` host helpers). |
| `vector-render` | No | Forwards `web-engine/vector-render` (`anyrender` + `anyrender_vello_cpu` + `parley` vector viewport rasterization). |
| `gpu-vello` | No | Forwards `vector-render` and `web-engine/gpu-vello` (`anyrender_vello` + `vello 0.12.0` offscreen `wgpu 30` GPU viewport rendering with automatic `CpuRgba` fallback). |
| `wasmi` | No | Forwards `web-engine/wasmi` and `agent-mcp/wasmi` (Pure-Rust Wasm/WASI sandbox). |
| `rmcp-transport` | No | Forwards `agent-mcp/rmcp-transport` (opt-in Pure-Rust `rmcp` + `tokio` async MCP stdio and Streamable-HTTP transport shell). |
| `cdp-tungstenite` | No | Forwards `agent-mcp/cdp-tungstenite` (opt-in Pure-Rust `tungstenite` RFC 6455 WebSocket backend for loopback CDP). |
| `adblock` | No | Forwards `web-engine/adblock` (isolated `MPL-2.0` content blocker). |
| `accesskit` | No | Forwards `browser-ui/accesskit` (`AccessKitBridge` native accessibility tree). |
| `gui-wgpu` | No | Forwards `browser-ui/gui-wgpu` and enables the `desktop_host` module (`wgpu`/`egui`/`winit` desktop window). |
| `net` | No | Forwards `web-engine/net` (live Pure-Rust HTTP/HTTPS fetching with `rustls-rustcrypto`). |
| `desktop-keyring` | No | Forwards `browser-core/desktop-keyring` (OS keyring credential vault backend). |
| `media` | No | Forwards `file-normalizer/media` (`symphonia` Pure-Rust audio decoding). |
| `updater` | No | Forwards `browser-core/updater` + `serde_json` for Ed25519 signed desktop self-updates. |
| `webauthn` | No | Forwards `browser-core/webauthn` (opt-in Pure-Rust `passkey` WebAuthn provider with encrypted `redb` storage). |

## Key Public Modules, Types & Entrypoints

| Module / Target | Key Exports | Responsibility |
| --- | --- | --- |
| `src/lib.rs` | `BrowserApp`, `AppHostTarget` (`Desktop`, `Android`, `Ios`), `AppStatusSummary`, `FileAuditSink` (`desktop-profiles`) | Embeddable application facade uniting engine, orchestrator, UI shell, browsing stores, normalizer, media editor, and metadata inspector. |
| `desktop_host` (`gui-wgpu`, non-mobile) | Desktop event-loop bridge and `ChromeRenderAction` handler | Wires `WgpuEguiUiHost` to `BrowserApp` with background navigation offload and Headless <-> GUI hot-swap. |
| `desktop_hotswap` (`gui-wgpu`, non-mobile) | `ActiveLoopbackBridge`, detach/reattach helpers, and headless-to-GUI attach trigger | Manages authenticated per-detach loopback bridges with owner-only (`0600`) token files, `UiHostEvent::SurfaceAttached` teardown and viewport sync, and main-thread GUI attach from headless mode. |
| `tls_policy` | ADR 0005 TLS policy helpers | Enforces audited Pure-Rust TLS build and release channel policy. |
| `viewport_hit_test` | `ViewportHitTarget`, `ViewportTextInputOutcome`, `hit_test_viewport_interactive_node`, `resolve_href_against_base`, `apply_focused_viewport_text_input` | Shared scroll/zoom-aware `SemanticGraph` hit-testing, fail-closed relative `href` resolution, and focused webpage form text input for desktop and FFI hosts. |
| `webauthn_host` | `BrowserWebAuthnHost`, `default_webauthn_provider`, `open_persistent_webauthn_provider` (`webauthn`) | Bridges `web-engine`'s `JsWebAuthnHost` callbacks to `browser-core`'s taint-gated `WebAuthnProvider` (`PasskeyWebAuthnProvider` when `webauthn` is enabled, `DisabledWebAuthnProvider` otherwise). |
| `src/main.rs` | CLI binary (`browser-app`) | Thin desktop CLI parsing all 20 runtime, transport, migration, worker, and self-update flags. |

## CLI Flags (`src/main.rs`)

| Flag | Description |
| --- | --- |
| `--gui` | Launch in desktop GUI mode (default; requires `--features gui-wgpu`). |
| `--headless` | Launch in Headless Grounding mode. |
| `--offline` | Disable live HTTP/HTTPS fetching and use offline fallback pages. |
| `--experimental-pure-rust-tls` | Explicitly opt into experimental Pure-Rust TLS (`rustls-rustcrypto`) on non-production builds compiled with `net` (fail-closed in production under ADR 0005). |
| `--dry-run` | Initialize `BrowserApp` without entering GUI or transport server loops. |
| `--url <URL>` | Open a startup URL on launch (repeatable; also accepts positional `[--] [URL...]`). |
| `--profile-dir <PATH>` | Use a custom profile directory for `config.toml`, `tabs.redb`, and `audit.redb` (requires `persistence`). |
| `--mcp-stdio` | Serve MCP `2026-07-28` JSON-RPC 2.0 over `stdin`/`stdout` (combinable with `--gui`, `--mcp-http`, and `--remote-debugging-port`). |
| `--mcp-framing <MODE>` | Wire framing for `--mcp-stdio`: `auto` (default), `ndjson`, or `content-length`. |
| `--mcp-http <ADDR>` | Serve loopback Streamable-HTTP MCP `2026-07-28` on `<ADDR>` (e.g. `127.0.0.1:8787`). |
| `--remote-debugging-port <PORT>` | Serve loopback CDP discovery & WebSocket on `127.0.0.1:<PORT>` (`1..=65535`). |
| `--transport-trust-ceiling <LEVEL>` | Opt-in wire transport trust ceiling: `untrusted` (default), `external`, or `user-direct` (`trusted-system` is rejected fail-closed). |
| `--js-worker` | Run the isolated Pure-Rust `boa_engine` JS worker loop over `stdin`/`stdout`. |
| `--terminal-workdir <PATH>` | Opt-in desktop HITL terminal allowlisted working directory (requires `desktop-profiles`). |
| `--export-bookmarks <PATH>` | Export bookmarks from the active profile to a Netscape `.html` or RFC 4180 `.csv` file and exit. |
| `--import-bookmarks <PATH>` | Import bookmarks from a Netscape `.html` or RFC 4180 `.csv` file into the active profile and exit. |
| `--check-update` | Check for a signed update manifest on the selected channel (requires `updater,net`). |
| `--apply-update` | Download, verify, stage, and atomically apply a signed desktop update (requires `updater,net`). |
| `--rollback-update` | Restore the previous desktop binary backup (`<exe>.old`) and clear any pending-upgrade marker. |
| `--update-channel <CHANNEL>` | Release channel for updates: `stable` (default) or `prerelease`. |
| `--version` (`-V`) | Print version and target triple and exit. |
| `--help` (`-h`) | Print CLI usage help and exit. |

## Verification Commands

```bash
cargo check -p browser-app
cargo test -p browser-app
cargo check -p browser-app --no-default-features
cargo test -p browser-app --no-default-features
cargo run -p browser-app -- --dry-run
cargo run -p browser-app -- --headless --dry-run
cargo clippy -p browser-app --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-app --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
