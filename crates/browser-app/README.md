# `browser-app`

Unified Headless + GUI composition root structured as an **embeddable library (`src/lib.rs`)** for Desktop, Android, and iOS host shells plus a **thin desktop CLI binary (`src/main.rs`)**.

> **Status:** Currently wires `MockWebEngine`, `PlainTextNormalizer`, `HeadlessUiShell`, `InMemoryTabManager`, `SharedStateOrchestrator`, `DefaultTaintFirewall`, `JsonPortableMigrator`, and `MetadataFallbackDescriber` with Headless <-> GUI state hot-swap. Full `PureRustWebEngine`/`HtmlNormalizer` wiring, native GUI windows, and mobile host FFI shells are **Planned for Phases 4–5**.

## Allowed Internal Workspace Dependencies

- All 7 other workspace crates: [`agent-mcp`](../agent-mcp/README.md), [`browser-core`](../browser-core/README.md), [`browser-migrator`](../browser-migrator/README.md), [`browser-ui`](../browser-ui/README.md), [`file-normalizer`](../file-normalizer/README.md), [`media-describer`](../media-describer/README.md), and [`web-engine`](../web-engine/README.md)

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | Yes | Forwards `browser-migrator/desktop-profiles` for desktop builds. Disable via `--no-default-features` for Android/iOS host embedding. |

## Key Public Types & Entrypoints

| Target | Key Exports | Responsibility |
| --- | --- | --- |
| `src/lib.rs` | `BrowserApp`, `AppHostTarget` (`Desktop`, `Android`, `Ios`), `AppStatusSummary` | Embeddable application facade supporting `hot_swap_mode()`, `handle_viewport_resize()`, `open_tab()`, `close_tab()`, `normalize_document()`, `export_portable_bundle()`, `taint_firewall()`, `media_describer()`, and `status_summary()`. |
| `src/main.rs` | CLI binary (`browser-app`) | Supports default (`ExecutionMode::Gui`) and `--headless` (`ExecutionMode::Headless`) modes and prints a structured initialization status line. |

## Verification Commands

```bash
cargo check -p browser-app
cargo test -p browser-app
cargo check -p browser-app --no-default-features
cargo test -p browser-app --no-default-features
cargo run -p browser-app
cargo run -p browser-app -- --headless
cargo clippy -p browser-app --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-app --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
