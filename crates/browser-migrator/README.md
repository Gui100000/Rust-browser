# `browser-migrator`

Bidirectional Pure-Rust browser migration interfaces split cleanly into always-available cross-platform APIs (portable JSON bundles, Argon2id+XChaCha20Poly1305 encrypted exports, Netscape HTML/RFC 4180 CSV bookmarks & history, and a zero-dependency read-only SQLite 3 B-tree reader) plus a feature-gated desktop local profile scraping module (`desktop-profiles`).

> **Status:** Portable JSON bundles (`JsonPortableMigrator`), encrypted portable exports (`EncryptedPortableBundle`), Netscape HTML & RFC 4180 CSV (`formats`), zero-dependency read-only SQLite 3 B-tree parsing (`sqlite_reader`), and local desktop profile discovery/scraping (`LocalDesktopProfileScraper` under `desktop-profiles`) are **Implemented on `main`**.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md)

## Cargo Features

`default = ["desktop-profiles"]`. Disable via `--no-default-features` on Android/iOS targets.

| Feature | Default | Description |
| --- | --- | --- |
| `desktop-profiles` | Yes | Enables the `desktop` module for local Linux/Windows/macOS profile discovery and scraping (`DESKTOP_PROFILES_ENABLED == true`). |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `desktop` (`desktop-profiles`) | `DesktopProfileScraper`, `LocalDesktopProfileScraper`, `StubDesktopProfileScraper`, `DesktopBrowserKind`, `DesktopProfileLocation`, `ProfileScrapeAuthorization` | Feature-gated desktop local browser profile discovery, path/authorization validation, and read-only SQLite scraping. |
| `formats` | `import_bookmarks_html`, `export_bookmarks_html`, `import_bookmarks_csv`, `export_bookmarks_csv`, `import_history_csv`, `export_history_csv` | Always-available Pure-Rust Netscape HTML bookmark and RFC 4180 CSV import/export. |
| `portable` | `PortableMigrator`, `JsonPortableMigrator`, `PortableMigrationBundle`, `EncryptedPortableBundle`, `ExportSelection`, `PortableBookmark`, `MigrationError` | Cross-platform JSON and Argon2id+XChaCha20Poly1305 encrypted import/export with zero desktop FS or OS keyring dependencies. |
| `sqlite_reader` | `SqliteReader`, `SqliteHeader`, `SqliteRow`, `SqliteSchemaEntry`, `SqliteValue`, `decode_varint` | `#![forbid(unsafe_code)]`, zero-dependency read-only SQLite 3 B-tree page, WAL, and record parser. |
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
