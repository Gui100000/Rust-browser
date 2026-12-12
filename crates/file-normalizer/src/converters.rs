//! Pure-Rust document converters (`yolowdoc`, `yolowpdf`), optional image OCR (`ocrs`),
//! and unified `file://` / byte-stream dispatcher ([`UniversalNormalizer`]).

use std::path::Path;

use crate::bundle::{FourChannelBundle, NormalizedBundle};
use crate::html::HtmlNormalizer;
use crate::normalizer::{
    DocumentNormalizer, NormalizationInput, NormalizerError, PlainTextNormalizer,
};

/// Modular OCR transcription trait for populating `ImageManifestEntry::ocr_text`.
pub trait OcrTranscriber: Send + Sync {
    /// Extracts text from an RGB8 image buffer `(width, height, rgb_bytes)`.
    fn transcribe_rgb8(&self, width: u32, height: u32, rgb: &[u8]) -> Result<String, NormalizerError>;
}

/// Default no-op OCR transcriber used when no OCR models are loaded or `ocr` feature is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopOcrTranscriber;

impl OcrTranscriber for NoopOcrTranscriber {
    fn transcribe_rgb8(
        &self,
        _width: u32,
        _height: u32,
        _rgb: &[u8],
    ) -> Result<String, NormalizerError> {
        Ok(String::new())
    }
}

/// Pure-Rust OCR transcriber backed by `ocrs` (`rten`), zero C/C++ dependencies.
#[cfg(feature = "ocr")]
pub struct OcrsTranscriber {
    engine: ocrs::OcrEngine,
}

#[cfg(feature = "ocr")]
impl OcrsTranscriber {
    /// Creates an [`OcrsTranscriber`] from pre-loaded `ocrs::OcrEngineParams`.
    pub fn from_params(params: ocrs::OcrEngineParams) -> Result<Self, NormalizerError> {
        let engine = ocrs::OcrEngine::new(params)
            .map_err(|e| NormalizerError::ConversionFailed(format!("ocrs init failed: {e}")))?;
        Ok(Self { engine })
    }
}

#[cfg(feature = "ocr")]
impl OcrTranscriber for OcrsTranscriber {
    fn transcribe_rgb8(
        &self,
        width: u32,
        height: u32,
        rgb: &[u8],
    ) -> Result<String, NormalizerError> {
        let img_source = ocrs::ImageSource::from_bytes(rgb, (width, height)).map_err(|e| {
            NormalizerError::ConversionFailed(format!("invalid RGB image for ocrs: {e}"))
        })?;
        let ocr_input = self.engine.prepare_input(img_source).map_err(|e| {
            NormalizerError::ConversionFailed(format!("ocrs prepare_input failed: {e}"))
        })?;
        self.engine
            .get_text(&ocr_input)
            .map_err(|e| NormalizerError::ConversionFailed(format!("ocrs recognition failed: {e}")))
    }
}

/// Pure-Rust Office/CSV/EPUB/RTF/ODF document normalizer backed by `yolowdoc`.
#[cfg(feature = "documents")]
#[derive(Debug, Default, Clone, Copy)]
pub struct YolowDocNormalizer;

#[cfg(feature = "documents")]
impl YolowDocNormalizer {
    /// Converts raw document bytes (DOCX, XLSX, PPTX, CSV, RTF, ODF, EPUB, etc.) to a [`NormalizedBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let format = yolowdoc::Format::detect(bytes, filename_hint, Some(mime_type))
            .ok_or_else(|| NormalizerError::UnsupportedMimeType(mime_type.to_owned()))?;
        let doc = yolowdoc::convert(bytes, format, &yolowdoc::Options::default())
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowdoc error: {e}")))?;

        let md_input = NormalizationInput {
            source_uri: source_uri.to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: doc.markdown,
        };
        let mut bundle = PlainTextNormalizer.normalize(&md_input)?;
        bundle.raw.mime_type = mime_type.to_owned();
        Ok(bundle)
    }
}

/// Pure-Rust PDF normalizer backed by `yolowpdf` (multi-column layout reconstruction & math).
#[cfg(feature = "pdf")]
#[derive(Debug, Default, Clone, Copy)]
pub struct YolowPdfNormalizer;

#[cfg(feature = "pdf")]
impl YolowPdfNormalizer {
    /// Converts raw PDF bytes into a [`NormalizedBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let doc = yolowpdf::extract(bytes)
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowpdf error: {e}")))?;

        let md_input = NormalizationInput {
            source_uri: source_uri.to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: doc.markdown,
        };
        let mut bundle = PlainTextNormalizer.normalize(&md_input)?;
        bundle.raw.mime_type = "application/pdf".to_owned();
        Ok(bundle)
    }
}

/// Unified Pure-Rust dispatcher normalizing HTML, Markdown/plain text, Office/CSV (`yolowdoc`),
/// PDF (`yolowpdf`), and `file://` local files into 4-channel bundles.
#[derive(Debug, Default, Clone, Copy)]
pub struct UniversalNormalizer;

impl UniversalNormalizer {
    /// Normalizes a local filesystem path (or `file://` URI) by inferring its MIME type.
    pub fn normalize_file(&self, path: &Path) -> Result<FourChannelBundle, NormalizerError> {
        let bytes = std::fs::read(path).map_err(|e| {
            NormalizerError::ConversionFailed(format!("failed to read {}: {e}", path.display()))
        })?;
        let uri = format!("file://{}", path.display());
        let filename = path.file_name().and_then(|s| s.to_str());
        let mime = infer_mime_from_path(path);
        self.normalize_bytes(&uri, filename, &mime, &bytes)
    }

    /// Normalizes arbitrary raw bytes with a MIME type into a [`FourChannelBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<FourChannelBundle, NormalizerError> {
        let clean_mime = mime_type
            .split(';')
            .next()
            .unwrap_or(mime_type)
            .trim()
            .to_ascii_lowercase();

        if HtmlNormalizer.supports_mime(&clean_mime) {
            let content = String::from_utf8_lossy(bytes).into_owned();
            return HtmlNormalizer.normalize_four_channel(&NormalizationInput {
                source_uri: source_uri.to_owned(),
                mime_type: clean_mime,
                content,
            });
        }

        if PlainTextNormalizer.supports_mime(&clean_mime) {
            let content = String::from_utf8_lossy(bytes).into_owned();
            let bundle = PlainTextNormalizer.normalize(&NormalizationInput {
                source_uri: source_uri.to_owned(),
                mime_type: clean_mime,
                content,
            })?;
            let manifests = bundle.default_manifests();
            return Ok(FourChannelBundle { bundle, manifests });
        }

        #[cfg(feature = "pdf")]
        if clean_mime == "application/pdf" {
            let bundle = YolowPdfNormalizer.normalize_bytes(source_uri, bytes)?;
            let manifests = bundle.default_manifests();
            return Ok(FourChannelBundle { bundle, manifests });
        }

        #[cfg(feature = "documents")]
        {
            if let Ok(bundle) =
                YolowDocNormalizer.normalize_bytes(source_uri, filename_hint, &clean_mime, bytes)
            {
                let manifests = bundle.default_manifests();
                return Ok(FourChannelBundle { bundle, manifests });
            }
        }

        let _ = filename_hint;
        Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()))
    }
}

impl DocumentNormalizer for UniversalNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        let lower = mime_type
            .split(';')
            .next()
            .unwrap_or(mime_type)
            .trim()
            .to_ascii_lowercase();
        HtmlNormalizer.supports_mime(&lower)
            || PlainTextNormalizer.supports_mime(&lower)
            || lower == "text/csv"
            || lower == "application/pdf"
            || lower.contains("officedocument")
            || lower == "application/rtf"
            || lower == "application/epub+zip"
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        Ok(self
            .normalize_bytes(
                &input.source_uri,
                None,
                &input.mime_type,
                input.content.as_bytes(),
            )?
            .bundle)
    }
}

fn infer_mime_from_path(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html".to_owned(),
        Some("xhtml") => "application/xhtml+xml".to_owned(),
        Some("md" | "markdown") => "text/markdown".to_owned(),
        Some("txt" | "rs" | "py" | "yaml" | "yml" | "toml" | "json") => "text/plain".to_owned(),
        Some("csv") => "text/csv".to_owned(),
        Some("pdf") => "application/pdf".to_owned(),
        Some("docx") => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned()
        }
        Some("xlsx") => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_owned()
        }
        Some("pptx") => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_owned()
        }
        Some("rtf") => "application/rtf".to_owned(),
        Some("epub") => "application/epub+zip".to_owned(),
        _ => "application/octet-stream".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "documents")]
    #[test]
    fn yolowdoc_normalizes_csv_into_markdown_table() {
        let csv = b"name,status\nRust,pure\n";
        let fc = UniversalNormalizer
            .normalize_bytes("file:///stats.csv", Some("stats.csv"), "text/csv", csv)
            .expect("csv should normalize via yolowdoc");
        assert!(
            fc.bundle.markdown.contains("| name | status |"),
            "unexpected markdown: {}",
            fc.bundle.markdown
        );
        assert!(fc.bundle.markdown.contains("| Rust | pure |"));
    }

    #[test]
    fn universal_normalizer_handles_local_file_path() {
        let path = std::env::temp_dir().join(format!(
            "rust_browser_local_doc_{}.html",
            std::process::id()
        ));
        std::fs::write(
            &path,
            "<html><body><h1>Local File</h1><pre><code>  indented()</code></pre></body></html>",
        )
        .unwrap();

        let fc = UniversalNormalizer
            .normalize_file(&path)
            .expect("local html file should normalize");
        assert!(fc.bundle.markdown.contains("# Local File"));
        assert_eq!(fc.bundle.code_blocks.len(), 1);
        assert_eq!(fc.bundle.code_blocks[0].content, "  indented()");

        let _ = std::fs::remove_file(&path);
    }
}
