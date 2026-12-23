//! Modular OCR transcription trait and Pure-Rust implementations (`NoopOcrTranscriber`, `ocrs`).

use crate::normalizer::NormalizerError;

/// Modular OCR transcription trait for populating `ImageManifestEntry::ocr_text`.
pub trait OcrTranscriber: Send + Sync {
    /// Extracts text from an RGB8 image buffer `(width, height, rgb_bytes)`.
    fn transcribe_rgb8(
        &self,
        width: u32,
        height: u32,
        rgb: &[u8],
    ) -> Result<String, NormalizerError>;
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
impl std::fmt::Debug for OcrsTranscriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OcrsTranscriber").finish_non_exhaustive()
    }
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
