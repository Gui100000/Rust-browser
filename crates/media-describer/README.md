# `media-describer`

Pure-Rust object-safe async `MediaDescriber` trait and lightweight `MetadataFallbackDescriber` scaffolding for `Image`, `Video`, and `Audio` assets.

Designed as a zero-heavy-dependency boundary so Phase 6 local Pure-Rust multimodal ML backends (`candle` + `symphonia`) can plug in cleanly without changing upstream crates.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md) (for `TrustLevel`, `TaintedValue`, and `NavigationPolicy` URI validation)

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `describer` | `MediaDescriber`, `MetadataFallbackDescriber`, `BoxFuture`, `MediaError` | Object-safe async media description trait and Phase 1 metadata/alt-text fallback backend. |
| `metadata` | `MediaKind`, `MediaMetadata`, `MediaDescription` | Media asset classification (`Image`, `Video`, `Audio`), input metadata, and structured textual description output. |

## Verification Commands

```bash
cargo check -p media-describer
cargo test -p media-describer
cargo clippy -p media-describer --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p media-describer --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
