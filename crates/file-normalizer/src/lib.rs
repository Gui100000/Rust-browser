//! Pure-Rust 4-channel document normalization (`raw`, `markdown`, `semantic_graph`, `code_blocks`),
//! optional Pure-Rust document/PDF/OCR converters (`yolowdoc`, `yolowpdf`, `ocrs`), and local
//! BM25 chunk indexing (`tantivy`).
//!
//! - [`PlainTextNormalizer`] handles `text/plain` and `text/markdown`, extracting fenced
//!   Markdown code blocks ([`CodeSourceStyle::FencedMarkdown`]) with 100% indentation preservation.
//! - [`HtmlNormalizer`] handles `text/html` and `application/xhtml+xml`, preserving 100% code
//!   indentation across `<pre>` ([`CodeSourceStyle::PreTag`]), `<code>` ([`CodeSourceStyle::CodeTag`]),
//!   CSS `white-space: pre`/`pre-wrap`/`break-spaces` ([`CodeSourceStyle::CssWhiteSpacePre`]), and
//!   monospace web editors such as GitHub, Monaco, CodeMirror, and Google Colab
//!   ([`CodeSourceStyle::MonospaceEditor`]).
//! - Optional Cargo features (`documents`, `pdf`, `ocr`, `search`, `media`) enable Pure-Rust
//!   converters, audio/video demuxing (`symphonia`), and local [`Bm25ChunkIndex`] search.
//!
//! # Example
//!
//! ```rust
//! use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
//!
//! let input = NormalizationInput {
//!     source_uri: "https://example.org/snippet.md".to_owned(),
//!     mime_type: "text/markdown".to_owned(),
//!     content: "```rust\nfn answer() -> u32 {\n    42\n}\n```\n".to_owned(),
//! };
//!
//! let bundle = PlainTextNormalizer
//!     .normalize(&input)
//!     .expect("markdown normalization should succeed");
//! assert_eq!(bundle.code_blocks.len(), 1);
//! assert!(bundle.code_blocks[0].content.contains("    42"));
//! ```

#![warn(missing_docs)]

/// Pure-Rust audio decoding and metadata extraction via [`AudioDecoder`].
pub mod audio;
/// Two-layer 4-channel bundle, channel projection, and on-disk manifest types.
pub mod bundle;
/// 100% Pure-Rust bidirectional media and file format conversion pipeline.
pub mod converter;
pub mod converters;
/// Bounded Pure-Rust scanners for DRM-protected/encrypted PDFs and legacy binary OLE2 Office files.
pub mod diagnostics;
/// Exact copy/selection extraction with 100% indentation preservation, explicit non-rendering
/// character markers, and automatic untruncated artifact export above 10,000 characters.
pub mod exact_copy;
pub(crate) mod format_sniff;
pub mod html;
pub(crate) mod image_ocr;
/// 100% Pure-Rust post-capture screenshot & video editing (zoom/crop, resize, FPS retiming) and
/// universal format export pipeline.
pub mod media_editor;
/// 100% Pure-Rust universal file metadata & properties inspector with format spoofing detection,
/// SHA-256 digests, and bounded/redacted embedded metadata extraction.
pub mod metadata;
/// Core [`DocumentNormalizer`] trait, [`NormalizationInput`], [`NormalizerError`], and
/// [`PlainTextNormalizer`].
pub mod normalizer;
pub mod search;
pub mod slicer;
pub mod video;

#[cfg(feature = "media")]
pub use audio::SymphoniaAudioDecoder;
pub use audio::{
    AudioDecodeLimits, AudioDecoder, DEFAULT_MAX_AUDIO_INPUT_BYTES, DEFAULT_MAX_DECODED_PCM_BYTES,
    DecodedAudioInfo, DecodedAudioPcm, WavFallbackAudioDecoder, default_audio_decoder,
};
pub use browser_core::RightsMetadata;
pub use bundle::{
    AudioManifestEntry, ChannelSelection, CodeBlock, CodeSourceStyle, FourChannelBundle,
    FourChannelBundleDir, FourChannelManifests, ImageManifestEntry, MediaManifestEntry,
    NormalizedBundle, ProjectedNormalizedBundle, RawChannel, VideoManifestEntry,
    serialize_video_manifests_json, write_video_manifests_json,
};
pub use converter::{
    BidirectionalFormatConverter, ConversionDirection, ConversionError, ConversionLimits,
    ConversionRequest, ConversionResult, ConversionRoute, DeviceClass, ExtractedMediaFrame,
    MAX_CONVERSION_INPUT_BYTES, MAX_CONVERSION_OUTPUT_BYTES, MAX_CSV_COLUMNS, MAX_CSV_ROWS,
    MAX_EXTERNAL_FORMAT_LEN, MAX_IMAGE_DIMENSION, MAX_MEDIA_FRAMES, MAX_WAV_CHANNELS,
    MAX_WAV_SAMPLE_RATE, MIN_WAV_SAMPLE_RATE, MediaFormat, MediaMetadata, ParsedWav, WavHeader,
    decode_wav_pcm, encode_wav_pcm,
};
#[cfg(feature = "ocr")]
pub use converters::OcrsTranscriber;
#[cfg(feature = "documents")]
pub use converters::YolowDocNormalizer;
#[cfg(feature = "pdf")]
pub use converters::YolowPdfNormalizer;
pub use converters::{NoopOcrTranscriber, OcrTranscriber, UniversalNormalizer};
pub use exact_copy::{
    AgentCopyPayload, DEFAULT_EXPORT_PREVIEW_CHARS, ExactCopyDocument, ExactCopyExportConfig,
    ExactCopyScope, ExactCopyStats, ExportedCopyArtifact, MAX_INLINE_AGENT_COPY_CHARS,
    NonRenderingCharKind, NonRenderingCharSummary, annotate_non_rendering_chars,
    annotate_non_rendering_chars_with_options, build_exact_copy, classify_non_rendering_char,
    extract_exact_copy_from_dom, extract_exact_copy_from_html, prepare_agent_copy_payload,
    prepare_agent_copy_payload_default,
};
pub use html::HtmlNormalizer;
pub use media_editor::{
    CropRect, FocalAnchor, FpsAdjustment, MAX_EDIT_DIMENSION, MAX_EDIT_FPS, MAX_EDIT_TOTAL_PIXELS,
    MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS, MIN_ZOOM_OUT_FACTOR, MediaEditError, MediaEditRequest,
    MediaEditResult, PostCaptureMediaEditor, ResampleFilter, ResizeMode, ResizeSpec,
    ZoomAdjustment,
};
pub use metadata::{
    ArchiveMetadata, AudioMetadata, DEFAULT_METADATA_EMBEDDED_ENTRIES,
    DEFAULT_METADATA_EMBEDDED_SCAN_BYTES, DEFAULT_METADATA_KEY_LEN, DEFAULT_METADATA_VALUE_LEN,
    DocumentMetadata, EmbeddedMetadataEntry, FileMetadataInspector, FileMetadataReport,
    ImageMetadata, MAX_METADATA_EMBEDDED_ENTRIES, MAX_METADATA_EMBEDDED_SCAN_BYTES,
    MAX_METADATA_KEY_LEN, MAX_METADATA_VALUE_LEN, MediaProperties, MetadataInspectionConfig,
    VideoMetadata, sha256_bytes, sha256_hex,
};
pub use normalizer::{
    DocumentNormalizer, NormalizationHeaders, NormalizationInput, NormalizerError,
    PlainTextNormalizer,
};
pub use search::{Bm25ChunkIndex, DocumentChunk, SearchHit, slice_markdown_into_chunks};
pub use slicer::{Bm25Slicer, SlicedChunk};
pub use video::{
    DEFAULT_MAX_CAPTION_BYTES, DEFAULT_MAX_POSTER_BYTES, DEFAULT_MAX_VIDEO_FILE_BYTES,
    MetadataOnlyKeyframeExtractor, UNTRUSTED_VIDEO_PROVENANCE, VideoAudioTrackInfo,
    VideoCaptionTrack, VideoContainerFormat, VideoDiagnostic, VideoDiagnosticCode,
    VideoExtractionLimits, VideoKeyframe, VideoKeyframeExtractor, VideoManifest, VideoNormalizer,
    VideoSourceCandidate, VideoTrackInfo, extract_caption_text, extract_html_videos,
    extract_html_videos_from_dom, inspect_video_container,
};
