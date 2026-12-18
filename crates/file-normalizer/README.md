# `file-normalizer`

Pure-Rust two-layer 4-channel document normalization (see [ADR 0002](../../docs/adr/0002-four-channel-bundle-contract.md)), 100% code indentation preservation across Markdown, HTML, CSS `white-space`, and monospace editors, exact copy/artifact export, bidirectional format conversion, post-capture media editing, universal file metadata inspection, audio/video extraction, optional document/PDF/OCR converters (`yolowdoc`, `yolowpdf`, `ocrs`, `symphonia`), and local BM25 indexing (`tantivy`).

## Two-Layer 4-Channel Bundle Contract

`file-normalizer` separates on-disk persistence from in-memory grounding enrichment (formalized in [`docs/adr/0002-four-channel-bundle-contract.md`](../../docs/adr/0002-four-channel-bundle-contract.md)):

1. **Layer 1 — On-Disk 4-Channel Directory Layout (`FourChannelBundle`, `FourChannelBundleDir`, `FourChannelManifests`):**
   - `content.md` (from `NormalizedBundle::markdown`)
   - `images_manifest.json` + `images/` (from `NormalizedBundle::images` / `FourChannelManifests::images`)
   - `video_manifest.json` + `video/` (from `NormalizedBundle::videos` / `FourChannelManifests::videos`)
   - `audio_manifest.json` + `audio/` (from `NormalizedBundle::audios` / `FourChannelManifests::audios`)
2. **Layer 2 — In-Memory `NormalizedBundle` Enrichment & Projection:**
   - Adds in-memory enrichment fields (`raw`, `semantic_graph`, `code_blocks`) omitted from the 4-channel directory layout.
   - Supports selective projection via `ChannelSelection` (`all()`, `llm_compact()`) and `ProjectedNormalizedBundle` (`NormalizedBundle::project`, `DocumentNormalizer::normalize_projected`).

## Allowed Internal Workspace Dependencies

- [`browser-core`](../browser-core/README.md) (for `TrustLevel`, `TaintedValue`, `RightsMetadata`, and `NavigationPolicy`)
- [`web-engine`](../web-engine/README.md)

## Cargo Features

`default = ["documents", "pdf", "search", "ocr", "media"]`. Disable all default features with `--no-default-features` for minimal or mobile builds.

| Feature | Default | Description |
| --- | --- | --- |
| `documents` | Yes | Enables `YolowDocNormalizer` (`yolowdoc`: Office, ODF, EPUB, CSV, archives -> Markdown). |
| `pdf` | Yes | Enables `YolowPdfNormalizer` (`yolowpdf`: Pure-Rust PDF layout & formula extraction). |
| `search` | Yes | Enables `Bm25ChunkIndex` (`tantivy` local BM25 full-text chunk indexing). |
| `ocr` | Yes | Enables `OcrsTranscriber` (`ocrs` Pure-Rust OCR via `rten`). |
| `media` | Yes | Enables `SymphoniaAudioDecoder` (`symphonia`, isolated `MPL-2.0` Pure-Rust audio/media demuxing & decoding). |

## Key Public Modules, Traits & Types

| Module | Key Exports | Responsibility |
| --- | --- | --- |
| `audio` | `AudioDecoder`, `SymphoniaAudioDecoder` (`media`), `WavFallbackAudioDecoder`, `DecodedAudioInfo`, `DecodedAudioPcm` | Pure-Rust audio decoding and metadata extraction with bounded input/PCM caps. |
| `bundle` | `NormalizedBundle`, `ChannelSelection`, `ProjectedNormalizedBundle`, `FourChannelBundle`, `FourChannelBundleDir`, `CodeBlock` | Two-layer 4-channel bundle directory, manifest, and selective projection data structures. |
| `converter` | `BidirectionalFormatConverter`, `ConversionRequest`, `ConversionResult`, `ConversionRoute`, `MediaFormat`, `DeviceClass` | 100% Pure-Rust bidirectional media and file format conversion pipeline. |
| `converters` | `UniversalNormalizer`, `OcrTranscriber`, `NoopOcrTranscriber`, `YolowDocNormalizer` (`documents`), `YolowPdfNormalizer` (`pdf`), `OcrsTranscriber` (`ocr`) | Unified MIME/extension dispatch across Pure-Rust converters and OCR. |
| `diagnostics` | DRM/encryption and legacy binary OLE2 Office scanners | Bounded Pure-Rust scanners for DRM-protected/encrypted PDFs and legacy binary Office files. |
| `exact_copy` | `ExactCopyDocument`, `AgentCopyPayload`, `extract_exact_copy_from_html`, `prepare_agent_copy_payload`, `annotate_non_rendering_chars` | Exact copy/selection extraction with 100% indentation preservation and untruncated artifact export above 10,000 chars. |
| `html` | `HtmlNormalizer` | `text/html` and `application/xhtml+xml` normalizer preserving code indentation across `<pre>`, `<code>`, CSS `white-space`, and monospace editors. |
| `media_editor` | `PostCaptureMediaEditor`, `MediaEditRequest`, `MediaEditResult`, `CropRect`, `ZoomAdjustment`, `ResizeSpec`, `FpsAdjustment` | Pure-Rust post-capture screenshot/video editing (zoom/crop, resize, FPS retiming) and universal export. |
| `metadata` | `FileMetadataInspector`, `FileMetadataReport`, `MediaProperties`, `MetadataInspectionConfig`, `sha256_hex` | Universal file metadata inspector with magic-byte spoofing detection, SHA-256 digests, and redacted embedded metadata. |
| `normalizer` | `DocumentNormalizer`, `PlainTextNormalizer`, `NormalizationInput`, `NormalizationHeaders`, `NormalizerError` | Core normalization trait and `text/plain` / `text/markdown` normalizer (`CodeSourceStyle::FencedMarkdown`). |
| `search` | `Bm25ChunkIndex`, `DocumentChunk`, `SearchHit`, `slice_markdown_into_chunks` | Bounded Markdown chunking and local BM25 search to prevent LLM token overflow. |
| `slicer` | `Bm25Slicer`, `SlicedChunk` | Query-ranked BM25 document slicing for token-efficient agent grounding. |
| `video` | `VideoNormalizer`, `VideoManifest`, `VideoKeyframeExtractor`, `extract_html_videos`, `inspect_video_container` | HTML/container video metadata, caption track, and keyframe manifest extraction with untrusted provenance. |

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
