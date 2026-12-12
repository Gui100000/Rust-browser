//! Pure-Rust 4-channel document normalization bundle types and normalizer traits.
//!
//! Ensures 100% code indentation preservation across `<pre>`, `<code>`, CSS
//! `white-space: pre`/`pre-wrap`, and monospace web editors.

pub mod bundle;
pub mod normalizer;

pub use bundle::{
    CodeBlock, CodeSourceStyle, MediaManifestEntry, NormalizedBundle, RawChannel,
};
pub use normalizer::{DocumentNormalizer, NormalizationInput, NormalizerError, PlainTextNormalizer};
