# ADR 0002: Two-Layer 4-Channel Normalization Bundle Contract

- **Status:** Accepted
- **Date:** 2026-12-14
- **Deciders:** Gui100000 / Rust-browser Architecture Team

---

## Context

`crates/file-normalizer` normalizes web pages, plain text, Markdown, Office/PDF documents, and OCR output into a portable structure consumed by both local filesystem tooling and headless LLM web-grounding endpoints (`crates/agent-mcp`).

Previously, repository documentation and rustdoc comments contained a naming ambiguity:

- The **on-disk 4-channel bundle specification** defines four persisted channels in an output directory: `content.md`, `images_manifest.json` (+ `images/`), `video_manifest.json` (+ `video/`), and `audio_manifest.json` (+ `audio/`).
- The **in-memory `NormalizedBundle` struct** in [`crates/file-normalizer/src/bundle.rs`](../../crates/file-normalizer/src/bundle.rs) declares seven fields (`raw`, `markdown`, `semantic_graph`, `code_blocks`, `images`, `videos`, `audios`), yet earlier docs and comments described `NormalizedBundle` as a "4-channel bundle (`raw`, `markdown`, `semantic_graph`, `code_blocks`)".

With Phase 2 (`HtmlNormalizer`, `FourChannelBundle`, `FourChannelManifests`, `FourChannelBundleDir`, and `ChannelSelection` / `ProjectedNormalizedBundle` projection) implemented on `main` and Phase 3 (`agent-mcp` `GroundingResponse` and `SharedStateOrchestrator`) building directly on `NormalizedBundle`, contributors need a single authoritative contract that separates on-disk persistence from in-memory enrichment without breaking existing Rust interfaces.

## Decision

We formalize a **two-layer 4-channel bundle contract** in [`crates/file-normalizer`](../../crates/file-normalizer/README.md) that preserves all existing public types, field names, and `serde` layouts in [`crates/file-normalizer/src/bundle.rs`](../../crates/file-normalizer/src/bundle.rs):

### Layer 1: On-Disk 4-Channel Directory Layout

The canonical persisted representation of a normalized document is a directory containing **four channels** (four top-level files plus three companion media asset directories), represented by `FourChannelBundleDir` and written via `NormalizedBundle::write_four_channel_dir`, `NormalizedBundle::write_four_channel_dir_with_manifests`, or `FourChannelBundle::write_to_dir`:

```text
<output_dir>/
├── content.md
├── images_manifest.json
├── images/
├── video_manifest.json
├── video/
├── audio_manifest.json
└── audio/
```

| Channel | On-Disk Artifact(s) | `NormalizedBundle` Source Field | `FourChannelManifests` Rich Field |
| --- | --- | --- | --- |
| **1. Text / Markdown** | `content.md` | `markdown: String` | _(written directly from `NormalizedBundle::markdown`)_ |
| **2. Images** | `images_manifest.json`, `images/` | `images: Vec<MediaManifestEntry>` | `images: Vec<ImageManifestEntry>` |
| **3. Video** | `video_manifest.json`, `video/` | `videos: Vec<MediaManifestEntry>` | `videos: Vec<VideoManifestEntry>` |
| **4. Audio** | `audio_manifest.json`, `audio/` | `audios: Vec<MediaManifestEntry>` | `audios: Vec<AudioManifestEntry>` |

- Every channel manifest file is always created as valid pretty-printed UTF-8 JSON (`[]` when no entries exist for that media type), and `images/`, `video/`, and `audio/` directories are always created so downstream consumers can rely on a uniform layout.
- `NormalizedBundle::default_manifests()` lifts the lightweight `MediaManifestEntry` vectors (`images`, `videos`, `audios`) into `FourChannelManifests` (`ImageManifestEntry`, `VideoManifestEntry`, `AudioManifestEntry`) when rich metadata (dimensions, OCR text, duration, keyframes, local asset paths) is not already supplied via `FourChannelBundle`.

### Layer 2: In-Memory `NormalizedBundle` Enrichment & Projection

In memory, `NormalizedBundle` carries the four Layer 1 channel fields (`markdown`, `images`, `videos`, `audios`) alongside **three in-memory enrichment fields** that support provenance, DOM/ARIA grounding, and 100% code indentation preservation:

| Field | Type | In-Memory Role | On-Disk 4-Channel Persistence |
| --- | --- | --- | --- |
| `raw` | `RawChannel` | Preserves original `source_uri`, `mime_type`, and unmodified source `content` for auditing and re-normalization. | Omitted from the 4-channel directory layout. |
| `semantic_graph` | `web_engine::SemanticGraph` | Structured DOM/ARIA accessibility graph for agentic navigation and Merkle diffing. | Omitted from the 4-channel directory layout. |
| `code_blocks` | `Vec<CodeBlock>` | Extracted code blocks with `language`, `content`, `indentation_preserved`, and `source_style` (`PreTag`, `CodeTag`, `CssWhiteSpacePre`, `MonospaceEditor`, `FencedMarkdown`). | Omitted from the 4-channel directory layout (fenced representations remain inside `content.md`). |

- **Serialization Rule for Enrichment Fields:** `write_four_channel_dir` and `write_four_channel_dir_with_manifests` intentionally omit `raw`, `semantic_graph`, and `code_blocks` so the on-disk directory remains strictly 4-channel. If future tooling needs to persist enrichment metadata, it **must** write optional sidecar files without altering the names or schemas of the four canonical files.
- **Channel Projection (`ChannelSelection` & `ProjectedNormalizedBundle`):**
  - Callers that transmit `NormalizedBundle` over IPC, MCP, or LLM grounding endpoints (such as `crates/agent-mcp`) should project only the required channels using `ChannelSelection` (`raw`, `markdown`, `semantic_graph`, `code_blocks`, `media_manifests`).
  - `ChannelSelection::all()` (the `Default`) selects all fields; `ChannelSelection::llm_compact()` selects only `markdown` (since fenced code blocks are already preserved verbatim inside `markdown` with 100% indentation), while `ChannelSelection::llm_compact_with_code_blocks()` selects both `markdown` and structured `code_blocks` for callers that explicitly need parsed `CodeBlock` entries.
  - `NormalizedBundle::project(selection)` and `DocumentNormalizer::normalize_projected(input, selection)` return a `ProjectedNormalizedBundle` whose unselected fields are `None` and annotated with `#[serde(default, skip_serializing_if = "Option::is_none")]`, eliminating payload amplification and reducing LLM token consumption.

### Serializer Contract, Manifest Schemas & Deterministic Path Rules

#### 1. Lightweight In-Memory Schema (`MediaManifestEntry`)

`NormalizedBundle::{images, videos, audios}` store `MediaManifestEntry`:

```json
{
  "uri": "https://example.org/assets/diagram.png",
  "mime_type": "image/png",
  "alt_text": "Architecture diagram"
}
```

| Field | Rust Type | JSON Type | Notes |
| --- | --- | --- | --- |
| `uri` | `String` | `string` | Source URI or reference extracted from the document. |
| `mime_type` | `String` | `string` | Normalized media MIME type (e.g., `image/png`, `video/mp4`, `audio/mpeg`). |
| `alt_text` | `Option<String>` | `string \| null` | Accessible alternative text or caption; mapped to `ImageManifestEntry::alt_text` and `AudioManifestEntry::title` in `default_manifests()`. |

#### 2. On-Disk Rich Manifest Schemas (`FourChannelManifests`)

Each on-disk manifest file contains a JSON array of its corresponding entry type from [`crates/file-normalizer/src/bundle.rs`](../../crates/file-normalizer/src/bundle.rs):

- **`images_manifest.json` (`Vec<ImageManifestEntry>`):**
  `id: String`, `uri: String`, `local_path: Option<String>`, `mime_type: String`, `width: Option<u32>`, `height: Option<u32>`, `alt_text: Option<String>`, `ocr_text: Option<String>`.
- **`video_manifest.json` (`Vec<VideoManifestEntry>`):**
  `id: String`, `uri: String`, `local_path: Option<String>`, `mime_type: String`, `poster: Option<String>`, `duration_secs: Option<f64>`, `keyframes: Vec<String>`.
- **`audio_manifest.json` (`Vec<AudioManifestEntry>`):**
  `id: String`, `uri: String`, `local_path: Option<String>`, `mime_type: String`, `duration_secs: Option<f64>`, `title: Option<String>`.

#### 3. Deterministic ID & Path Rules

- **Deterministic IDs:** Entries are assigned sequential 1-based IDs in document traversal order — `img_1`, `img_2`, … for images; `vid_1`, `vid_2`, … for videos; `aud_1`, `aud_2`, … for audio — as implemented in `NormalizedBundle::default_manifests()` and `HtmlNormalizer`.
- **Canonical Relative Paths:** When a media extractor materializes binary assets into the bundle directory, `local_path` (and any `poster` or `keyframes` local paths) **must** be a canonical forward-slash (`/`) relative path rooted at `<output_dir>`:
  - Images: `images/<sanitized_id>.<ext>`
  - Video: `video/<sanitized_id>.<ext>` (and keyframes under `video/<sanitized_id>_kf_<index>.<ext>`)
  - Audio: `audio/<sanitized_id>.<ext>`
- **Sanitization & Safety:**
  - Paths **must never** be absolute, start with `/` or a drive prefix, use backslashes (`\`), or contain `.` / `..` traversal segments.
  - Filenames **must** use only lowercase ASCII alphanumerics, `_`, `-`, and `.`, derived deterministically from the entry `id` (or a lowercase hex content-hash prefix when deduplicating identical assets) plus a safe extension inferred from `mime_type`.
  - When media bytes are not materialized locally (the default in `HtmlNormalizer` and `NormalizedBundle::default_manifests()`), `local_path` is `null` (`None`) and `uri` preserves the original reference.

## Consequences

### Positive
- Eliminates documentation drift between the 4-channel on-disk layout (`content.md` + 3 media manifests) and the 7-field in-memory `NormalizedBundle` struct.
- Preserves 100% backwards compatibility for all existing callers in `crates/file-normalizer`, `crates/agent-mcp`, and `crates/browser-app` — no struct fields, types, or `serde` formats change.
- Gives Phase 3 `agent-mcp` grounding contributors clear guidance on when to use `NormalizedBundle` vs. `ProjectedNormalizedBundle` (`ChannelSelection::llm_compact()`) and how on-disk manifests map to in-memory fields.
- Establishes safe, deterministic, path-traversal-free naming rules for future binary media extraction.

### Negative / Trade-offs
- Contributors must keep the distinction between Layer 1 (on-disk 4-channel persistence) and Layer 2 (in-memory enrichment & projection) in mind when adding new normalizers or manifest fields.
- Optional sidecar metadata for persisting `raw`, `semantic_graph`, or `code_blocks` is deferred to future work if/when offline replay requires it.

## Verification

- `cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- check-docs-sync`
- `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- `cargo test -p file-normalizer --no-default-features`
