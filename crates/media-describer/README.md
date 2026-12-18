# `media-describer`

Pure-Rust object-safe async `MediaDescriber` trait, `MetadataFallbackDescriber`, optional Pure-Rust OCR (`OcrsMediaDescriber`) and local `candle-core` captioning seam (`CandleCaptioningSeam`), plus modular functional/visual web page descriptions (`FunctionalVisualSiteDescriber`) with taint provenance.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md) (for `TrustLevel`, `TaintedValue`, and `NavigationPolicy` URI validation)

## Cargo Features

`default = []` (heavy OCR and ML runtimes remain opt-in).

| Feature | Default | Description |
| --- | --- | --- |
| `ocr` | No | Enables `OcrsMediaDescriber` backed by Pure-Rust `ocrs` for local image text transcription. |
| `candle` | No | Enables `CandleCaptioningSeam` backed by Pure-Rust `candle-core` for local multimodal tensor preparation. |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `describer` | `MediaDescriber`, `MetadataFallbackDescriber`, `OcrsMediaDescriber` (`ocr`), `CandleCaptioningSeam` (`candle`), `BoxFuture`, `MediaError` | Object-safe async media description trait, metadata/alt-text fallback, and opt-in OCR/Candle backends. |
| `metadata` | `MediaKind`, `MediaMetadata`, `MediaDescription`, `MediaPayload`, `MediaPayloadFormat`, `MAX_MEDIA_PAYLOAD_BYTES` | Media asset classification (`Image`, `Video`, `Audio`), bounded payload envelopes, and structured description outputs. |
| `site_description` | `FunctionalVisualSiteDescriber`, `SiteDescriptionInput`, `SiteDescriptionReport`, `SiteDescriptionAudience`, `SpatialRegion` | Functional and visual web page description generator tailored for humans, AI agents, and LLMs. |

## Verification Commands

```bash
cargo check -p media-describer
cargo test -p media-describer
cargo test -p media-describer --all-features
cargo clippy -p media-describer --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p media-describer --no-deps
```

## Related Documentation

- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
