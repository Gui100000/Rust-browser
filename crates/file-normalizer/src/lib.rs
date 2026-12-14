//! Pure-Rust 4-channel document normalization bundle types, HTML/CSS code-indentation-preserving
//! normalizer, Pure-Rust document/PDF/OCR converters (`yolowdoc`, `yolowpdf`, `ocrs`), and local
//! BM25 chunk indexing (`tantivy`).
//!
//! Ensures 100% code indentation preservation across `<pre>`, `<code>`, CSS
//! `white-space: pre`/`pre-wrap`/`break-spaces`, and monospace web editors
//! (GitHub, Monaco, CodeMirror, Google Colab).

pub mod bundle;
pub mod converters;
pub mod html;
pub mod normalizer;
pub mod search;

pub use bundle::{
    AudioManifestEntry, CodeBlock, CodeSourceStyle, FourChannelBundle, FourChannelBundleDir,
    FourChannelManifests, ImageManifestEntry, MediaManifestEntry, NormalizedBundle, RawChannel,
    VideoManifestEntry,
};
#[cfg(feature = "ocr")]
pub use converters::OcrsTranscriber;
#[cfg(feature = "documents")]
pub use converters::YolowDocNormalizer;
#[cfg(feature = "pdf")]
pub use converters::YolowPdfNormalizer;
pub use converters::{NoopOcrTranscriber, OcrTranscriber, UniversalNormalizer};
pub use html::HtmlNormalizer;
pub use normalizer::{DocumentNormalizer, NormalizationInput, NormalizerError, PlainTextNormalizer};
pub use search::{Bm25ChunkIndex, DocumentChunk, SearchHit, slice_markdown_into_chunks};
