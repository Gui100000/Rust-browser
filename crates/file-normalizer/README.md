# `file-normalizer`

Pure-Rust two-layer 4-channel document normalization (see [ADR 0002](../../docs/adr/0002-four-channel-bundle-contract.md)), 100% code indentation preservation across Markdown, HTML, CSS `white-space`, and monospace web editors, optional Pure-Rust document/PDF/OCR converters (`yolowdoc`, `yolowpdf`, `ocrs`), and local BM25 chunk indexing (`tantivy`).

## Two-Layer 4-Channel Bundle Contract

`file-normalizer` separates on-disk persistence from in-memory grounding enrichment (formalized in [`docs/adr/0002-four-channel-bundle-contract.md`](../../docs/adr/0002-four-channel-bundle-contract.md)):

1. **Layer 1 — On-Disk 4-Channel Directory Layout (`FourChannelBundle`, `FourChannelBundleDir`, `FourChannelManifests`):**
   - `content.md` (from `NormalizedBundle::markdown`)
   - `images_manifest.json` + `images/` (from `NormalizedBundle::images` / `FourChannelManifests::images`)
   - `video_manifest.json` + `video/` (from `NormalizedBundle::videos` / `FourChannelManifests::videos`)
   - `audio_manifest.json` + `audio/` (from `NormalizedBundle::audios` / `FourChannelManifests::audios`)
2. **Layer 2 — In-Memory `NormalizedBundle` Enrichment & Projection:**
   - Adds in-memory enrichment fields (`raw`, `semantic_graph`, `code_blocks`) omitted from the 4-channel directory layout.
   - Supports selective projection via `ChannelSelection` (`all()`, `llm_compact()`) and `ProjectedNormalizedBundle` (`NormalizedBundle::project`, `DocumentNormalizer::normalize_projected`) so unselected channels are omitted from JSON payloads.

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md) (for `TrustLevel`, `TaintedValue`, and `NavigationPolicy` URI validation)
- [`web-engine`](../web-engine/README.md)

## Cargo Features

| Feature | Default | Description |
| --- | --- | --- |
| `documents` | Yes | Enables `YolowDocNormalizer` (`yolowdoc`: Office, ODF, EPUB, CSV, archives -> Markdown). |
| `pdf` | Yes | Enables `YolowPdfNormalizer` (`yolowpdf`: Pure-Rust PDF layout & formula extraction). |
| `search` | Yes | Enables `Bm25ChunkIndex` (`tantivy` local BM25 full-text chunk indexing). |
| `ocr` | Yes | Enables `OcrsTranscriber` (`ocrs` Pure-Rust OCR via `rten`). |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `normalizer` | `DocumentNormalizer`, `PlainTextNormalizer`, `NormalizationInput`, `NormalizerError` | Core normalization trait and `text/plain` / `text/markdown` normalizer (`CodeSourceStyle::FencedMarkdown`). |
| `html` | `HtmlNormalizer` | `text/html` and `application/xhtml+xml` normalizer preserving 100% code indentation across `<pre>`, `<code>`, CSS `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace editors (GitHub, Monaco, CodeMirror, Colab). |
| `bundle` | `NormalizedBundle`, `ChannelSelection`, `ProjectedNormalizedBundle`, `FourChannelBundle`, `FourChannelBundleDir`, `FourChannelManifests`, `RawChannel`, `CodeBlock`, `CodeSourceStyle`, `ImageManifestEntry`, `VideoManifestEntry`, `AudioManifestEntry`, `MediaManifestEntry` | Two-layer 4-channel bundle directory, manifest, and selective projection data structures. |
| `converters` | `UniversalNormalizer`, `OcrTranscriber`, `NoopOcrTranscriber`, `YolowDocNormalizer` (`documents`), `YolowPdfNormalizer` (`pdf`), `OcrsTranscriber` (`ocr`) | Unified MIME/extension dispatch across Pure-Rust converters and OCR. |
| `search` | `Bm25ChunkIndex`, `DocumentChunk`, `SearchHit`, `slice_markdown_into_chunks` | Bounded Markdown chunking and local BM25 search to prevent LLM token overflow. |

## Verification Commands

```bash
cargo check -p file-normalizer
cargo test -p file-normalizer
cargo check -p file-normalizer --no-default-features
cargo test -p file-normalizer --no-default-features
cargo clippy -p file-normalizer --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p file-normalizer --no-deps
```

## Related Documentation

- [`docs/adr/0002-four-channel-bundle-contract.md`](../../docs/adr/0002-four-channel-bundle-contract.md)
- [`docs/architecture.md`](../../docs/architecture.md)
- [`docs/roadmap.md`](../../docs/roadmap.md)
- [`docs/cross-device.md`](../../docs/cross-device.md)
