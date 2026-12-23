//! Pure-Rust Office/CSV/EPUB/RTF/ODF (`yolowdoc`) and PDF (`yolowpdf`) document normalizers.

use crate::bundle::NormalizedBundle;
#[cfg(feature = "pdf")]
use crate::diagnostics;
#[cfg(feature = "pdf")]
use crate::metadata::DEFAULT_METADATA_EMBEDDED_SCAN_BYTES;
use crate::normalizer::{NormalizerError, PlainTextNormalizer, validate_source_uri};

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
        let validated_uri = validate_source_uri(source_uri)?;
        self.normalize_bytes_with_provenance(validated_uri, filename_hint, mime_type, bytes)
    }

    pub(crate) fn normalize_bytes_with_provenance(
        &self,
        provenance: String,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let format = yolowdoc::Format::detect(bytes, filename_hint, Some(mime_type))
            .ok_or_else(|| NormalizerError::UnsupportedMimeType(mime_type.to_owned()))?;
        let doc = yolowdoc::convert(bytes, format, &yolowdoc::Options::default())
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowdoc error: {e}")))?;

        let mut bundle = PlainTextNormalizer.normalize_with_provenance(
            provenance,
            "text/markdown",
            &doc.markdown,
        )?;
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
        let validated_uri = validate_source_uri(source_uri)?;
        self.normalize_bytes_with_provenance(validated_uri, bytes)
    }

    pub(crate) fn normalize_bytes_with_provenance(
        &self,
        provenance: String,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        if diagnostics::has_pdf_encrypt_dictionary(bytes, DEFAULT_METADATA_EMBEDDED_SCAN_BYTES) {
            return Err(diagnostics::pdf_encrypted_error());
        }
        let doc = yolowpdf::extract(bytes)
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowpdf error: {e}")))?;

        let mut bundle = PlainTextNormalizer.normalize_with_provenance(
            provenance,
            "text/markdown",
            &doc.markdown,
        )?;
        bundle.raw.mime_type = "application/pdf".to_owned();
        Ok(bundle)
    }
}
