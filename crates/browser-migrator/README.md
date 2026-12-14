# `browser-migrator`

Bidirectional browser migration interfaces split cleanly into an always-available portable JSON bundle API (safe for Desktop, Android, and iOS) and a feature-gated desktop local profile scraping module (`desktop-profiles`).

> **Status:** Portable JSON bundles (`JsonPortableMigrator`) and desktop scraping scaffolding (`StubDesktopProfileScraper`) are **Implemented on `main`**. Concrete top 25–30 desktop browser scrapers, TOML bundle serialization, and OS keyring decryption with `zeroize` are **Planned for Phase 5**.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | Yes | Enables the `desktop` module for local Linux/Windows/macOS profile scraping (`DESKTOP_PROFILES_ENABLED == true`). Disable via `--no-default-features` on Android/iOS targets. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `portable` | `PortableMigrator`, `JsonPortableMigrator`, `PortableMigrationBundle`, `PortableBookmark`, `PortableHistoryEntry`, `PortableSettings`, `MigrationError` | Cross-platform JSON import/export with zero desktop filesystem or OS keyring dependencies. |
| `desktop` (`desktop-profiles`) | `DesktopProfileScraper`, `StubDesktopProfileScraper`, `DesktopBrowserKind`, `DesktopProfileLocation` | Feature-gated desktop local browser profile discovery and scraping interface. |
| Crate root | `DESKTOP_PROFILES_ENABLED` | Compile-time boolean indicating whether `desktop-profiles` is active. |

## Verification Commands

```bash
cargo check -p browser-migrator
cargo test -p browser-migrator
cargo check -p browser-migrator --no-default-features
cargo test -p browser-migrator --no-default-features
cargo clippy -p browser-migrator --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p browser-migrator --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
