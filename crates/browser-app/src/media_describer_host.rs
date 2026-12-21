//! Runtime [`MediaDescriber`] injection and async media description helpers for [`BrowserApp`].

use std::sync::Arc;

use media_describer::{
    BoxFuture, MediaDescriber, MediaDescription, MediaError, MediaMetadata, MediaPayload,
};

use crate::BrowserApp;

impl BrowserApp {
    /// Configures a custom [`MediaDescriber`] implementation during [`BrowserApp`] construction,
    /// replacing the default [`media_describer::MetadataFallbackDescriber`].
    ///
    /// Downstream hosts can enable `media-describer`'s optional Pure-Rust backends directly in
    /// their own `Cargo.toml` (`media-describer = { ..., features = ["ocr"] }` or
    /// `features = ["candle"]`) and inject `OcrsMediaDescriber`, `CandleCaptioningSeam`, or any
    /// custom `Arc<dyn MediaDescriber>`:
    ///
    /// ```rust,ignore
    /// use std::sync::Arc;
    /// use browser_app::{AppHostTarget, BrowserApp};
    /// use browser_core::{BrowserConfig, ViewportSize};
    /// use media_describer::OcrsMediaDescriber; // requires `media-describer/ocr` in host Cargo.toml
    ///
    /// let app = BrowserApp::new(
    ///     AppHostTarget::Desktop,
    ///     BrowserConfig::default(),
    ///     ViewportSize::new(1440, 900, 1.0),
    /// )
    /// .with_media_describer(Arc::new(OcrsMediaDescriber::default()));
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
