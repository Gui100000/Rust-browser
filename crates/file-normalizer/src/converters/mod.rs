//! Pure-Rust document converters (`yolowdoc`, `yolowpdf`), optional image OCR (`ocrs`),
//! and unified `file://` / byte-stream dispatcher ([`UniversalNormalizer`]).

#![forbid(unsafe_code)]

mod dispatch;
#[cfg(any(feature = "documents", feature = "pdf"))]
mod documents;
mod mime;
mod ocr;
mod universal;

#[cfg(test)]
mod tests;

#[cfg(feature = "documents")]
pub use self::documents::YolowDocNormalizer;
#[cfg(feature = "pdf")]
pub use self::documents::YolowPdfNormalizer;
#[cfg(feature = "ocr")]
pub use self::ocr::OcrsTranscriber;
pub use self::ocr::{NoopOcrTranscriber, OcrTranscriber};
pub use self::universal::{DEFAULT_MAX_INGESTION_BYTES, UniversalNormalizer};
