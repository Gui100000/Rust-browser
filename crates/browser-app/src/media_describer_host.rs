//! Runtime [`MediaDescriber`] injection and async media description helpers for [`BrowserApp`].

use std::sync::Arc;

#[cfg(feature = "candle")]
use media_describer::CandleCaptioningSeam;
#[cfg(feature = "ocr")]
use media_describer::OcrsMediaDescriber;
use media_describer::{
    BoxFuture, MediaDescriber, MediaDescription, MediaError, MediaMetadata, MediaPayload,
};

use crate::BrowserApp;

impl BrowserApp {
    /// Configures a custom [`MediaDescriber`] implementation during [`BrowserApp`] construction,
    /// replacing the default [`media_describer::MetadataFallbackDescriber`].
    ///
    /// Hosts can enable `browser-app`'s forwarded `ocr` or `candle` features and use the
    /// feature-gated helpers (`with_default_ocrs_media_describer`, `with_ocrs_media_describer`,
    /// `with_candle_captioning_seam`), or inject any custom `Arc<dyn MediaDescriber>`:
    ///
    /// ```rust,ignore
    /// use std::sync::Arc;
    /// use browser_app::{AppHostTarget, BrowserApp, CandleCaptioningSeam};
    /// use browser_core::{BrowserConfig, ViewportSize};
    ///
    /// let app = BrowserApp::new(
    ///     AppHostTarget::Desktop,
    ///     BrowserConfig::default(),
    ///     ViewportSize::new(1440, 900, 1.0),
    /// )
    /// .with_media_describer(Arc::new(CandleCaptioningSeam::new_cpu()));
    /// ```
    #[must_use]
    pub fn with_media_describer(mut self, describer: Arc<dyn MediaDescriber>) -> Self {
        self.media_describer = describer;
        self
    }

    /// Replaces the configured [`MediaDescriber`] at runtime.
    ///
    /// Subsequent calls to [`Self::media_describer`], [`Self::describe_media`], and
    /// [`Self::describe_media_with_payload`] immediately route to `describer`.
    pub fn set_media_describer(&mut self, describer: Arc<dyn MediaDescriber>) {
        self.media_describer = describer;
    }

    /// Configures a pre-built Pure-Rust [`OcrsMediaDescriber`] during [`BrowserApp`] construction.
    #[cfg(feature = "ocr")]
    #[must_use]
    pub fn with_ocrs_media_describer(self, describer: OcrsMediaDescriber) -> Self {
        self.with_media_describer(Arc::new(describer))
    }

    /// Replaces the active [`MediaDescriber`] with a pre-built Pure-Rust [`OcrsMediaDescriber`].
    #[cfg(feature = "ocr")]
    pub fn set_ocrs_media_describer(&mut self, describer: OcrsMediaDescriber) {
        self.set_media_describer(Arc::new(describer));
    }

    /// Builds and installs an [`OcrsMediaDescriber`] from caller-supplied `ocrs::OcrEngineParams`.
    ///
    /// # Errors
    /// Returns [`MediaError::OcrFailed`] if `ocrs::OcrEngine::new` fails to initialize.
    #[cfg(feature = "ocr")]
    pub fn with_ocrs_media_describer_from_params(
        self,
        params: ocrs::OcrEngineParams,
    ) -> Result<Self, MediaError> {
        let describer = OcrsMediaDescriber::from_params(params)?;
        Ok(self.with_ocrs_media_describer(describer))
    }

    /// Builds and installs an [`OcrsMediaDescriber`] with default `ocrs::OcrEngineParams`
    /// (requiring no model weights on disk).
    ///
    /// # Errors
    /// Returns [`MediaError::OcrFailed`] if `ocrs::OcrEngine::new` fails to initialize.
    #[cfg(feature = "ocr")]
    pub fn with_default_ocrs_media_describer(self) -> Result<Self, MediaError> {
        self.with_ocrs_media_describer_from_params(ocrs::OcrEngineParams::default())
    }

    /// Configures a CPU-backed Pure-Rust [`CandleCaptioningSeam`] during [`BrowserApp`]
    /// construction.
    #[cfg(feature = "candle")]
    #[must_use]
    pub fn with_candle_captioning_seam(self) -> Self {
        self.with_candle_media_describer(CandleCaptioningSeam::new_cpu())
    }

    /// Replaces the active [`MediaDescriber`] with a CPU-backed Pure-Rust [`CandleCaptioningSeam`].
    #[cfg(feature = "candle")]
    pub fn set_candle_captioning_seam(&mut self) {
        self.set_candle_media_describer(CandleCaptioningSeam::new_cpu());
    }

    /// Configures a caller-supplied [`CandleCaptioningSeam`] during [`BrowserApp`] construction.
    #[cfg(feature = "candle")]
    #[must_use]
    pub fn with_candle_media_describer(self, describer: CandleCaptioningSeam) -> Self {
        self.with_media_describer(Arc::new(describer))
    }

    /// Replaces the active [`MediaDescriber`] with a caller-supplied [`CandleCaptioningSeam`].
    #[cfg(feature = "candle")]
    pub fn set_candle_media_describer(&mut self, describer: CandleCaptioningSeam) {
        self.set_media_describer(Arc::new(describer));
    }

    /// Configures the orchestrator's [`file_normalizer::UniversalNormalizer`] with a custom
    /// [`file_normalizer::OcrTranscriber`] while preserving the normalizer's default ingestion
    /// limits.
    #[must_use]
    pub fn with_ocr_transcriber(
        mut self,
        transcriber: Arc<dyn file_normalizer::OcrTranscriber>,
    ) -> Self {
        let normalizer =
            file_normalizer::UniversalNormalizer::new().with_ocr_transcriber(transcriber);
        self.orchestrator.set_normalizer_boxed(Box::new(normalizer));
        self
    }

    /// Exposes the async [`MediaDescriber`] boundary.
    #[must_use]
    pub fn media_describer(&self) -> &dyn MediaDescriber {
        self.media_describer.as_ref()
    }

    /// Returns a diagnostic future for a media asset using the configured [`MediaDescriber`].
    pub fn describe_media<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        self.media_describer.describe(metadata)
    }

    /// Returns a diagnostic future for a media asset and optional byte-bearing [`MediaPayload`]
    /// using the configured [`MediaDescriber`].
    pub fn describe_media_with_payload<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
        payload: Option<&'a MediaPayload>,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        self.media_describer
            .describe_with_payload(metadata, payload)
    }
}
