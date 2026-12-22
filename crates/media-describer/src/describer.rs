use std::future::Future;
use std::pin::Pin;

use browser_core::{NavigationPolicy, TrustLevel};
use thiserror::Error;

#[cfg(any(feature = "ocr", feature = "candle"))]
use crate::metadata::MediaPayloadFormat;
use crate::metadata::{MediaDescription, MediaKind, MediaMetadata, MediaPayload};
#[cfg(feature = "ocr")]
use crate::site_description::sanitize_multiline;
use crate::site_description::sanitize_single_line;

/// Boxed `Send` future alias keeping [`MediaDescriber`] object-safe with zero external runtime deps.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned while describing media assets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaError {
    /// The media asset's URI was empty or contained only whitespace.
    #[error("media URI cannot be empty")]
    EmptyUri,

    /// The media asset's URI uses a disallowed scheme or failed URL validation.
    #[error("invalid media URI: {0}")]
    InvalidUri(String),

    /// The requested media modality is not supported by this describer backend.
    #[error("unsupported media modality: {0}")]
    UnsupportedKind(MediaKind),

    /// The supplied media payload exceeded the configured byte-size cap.
    #[error("media payload too large: {size} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge {
        /// Actual byte length of the rejected payload.
        size: usize,
        /// Maximum permitted byte length.
        max: usize,
    },

    /// The supplied media payload failed format or dimension validation.
    #[error("invalid media payload: {0}")]
    InvalidPayload(String),

    /// The Pure-Rust OCR engine failed to initialize or transcribe the image payload.
    #[error("OCR processing failed: {0}")]
    OcrFailed(String),

    /// The local `candle-core` multimodal captioning seam failed during tensor preparation.
    #[error("captioning processing failed: {0}")]
    CaptioningFailed(String),
}

/// Async trait boundary for generating accessible and AI-ready media descriptions.
///
/// # Examples
///
/// ```
/// use std::task::{Context, Poll, Waker};
/// use media_describer::{
///     MediaDescriber, MediaKind, MediaMetadata, MetadataFallbackDescriber,
/// };
///
/// let describer = MetadataFallbackDescriber;
/// let metadata = MediaMetadata {
///     uri: "https://example.org/logo.png".to_owned(),
///     kind: MediaKind::Image,
///     mime_type: "image/png".to_owned(),
///     width: Some(256),
///     height: Some(256),
///     duration_ms: None,
///     alt_text: Some("Rust Browser Logo".to_owned()),
/// };
///
/// let mut fut = describer.describe(&metadata);
/// let mut cx = Context::from_waker(Waker::noop());
/// let poll = fut.as_mut().poll(&mut cx);
/// let description = match poll {
///     Poll::Ready(res) => res.expect("metadata fallback should succeed"),
///     Poll::Pending => panic!("metadata fallback future resolves immediately"),
/// };
/// assert_eq!(description.summary, "Rust Browser Logo");
/// ```
pub trait MediaDescriber: Send + Sync {
    /// Produces a structured [`MediaDescription`] for the given [`MediaMetadata`].
    fn describe<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>>;

    /// Produces a structured [`MediaDescription`] for the given [`MediaMetadata`] and optional
    /// byte-bearing [`MediaPayload`].
    ///
    /// Defaults to delegating to [`Self::describe`] so metadata-only implementations remain
    /// 100% backwards-compatible.
    fn describe_with_payload<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
        _payload: Option<&'a MediaPayload>,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        self.describe(metadata)
    }
}

/// Validates `metadata.uri` via [`NavigationPolicy`] and builds the baseline metadata/alt-text
/// [`MediaDescription`] tagged with [`TrustLevel::UntrustedWebContent`].
fn describe_metadata_fallback(metadata: &MediaMetadata) -> Result<MediaDescription, MediaError> {
    if metadata.uri.trim().is_empty() {
        return Err(MediaError::EmptyUri);
    }

    let policy = NavigationPolicy {
        allow_about_blank: false,
        ..NavigationPolicy::default()
    };
    let validated_uri = policy
        .validate_url(&metadata.uri)
        .map_err(|err| MediaError::InvalidUri(err.to_string()))?;

    let valid_alt = metadata
        .alt_text
        .as_deref()
        .map(sanitize_single_line)
        .filter(|s| !s.is_empty());

    let sanitized_mime = sanitize_single_line(&metadata.mime_type);
    let mime = if sanitized_mime.is_empty() {
        "application/octet-stream"
    } else {
        sanitized_mime.as_str()
    };

    let has_alt = valid_alt.is_some();
    let summary = match valid_alt {
        Some(alt) => alt,
        None => match (metadata.kind, metadata.width, metadata.height) {
            (MediaKind::Image, Some(w), Some(h)) if w > 0 && h > 0 => {
                format!("Image ({w}x{h}, {mime})")
            }
            (MediaKind::Video, Some(w), Some(h)) if w > 0 && h > 0 => {
                format!("Video ({w}x{h}, {mime})")
            }
            (MediaKind::Audio, _, _) => format!("Audio ({mime})"),
            (MediaKind::Image, _, _) => format!("Image ({mime})"),
            (MediaKind::Video, _, _) => format!("Video ({mime})"),
        },
    };

    Ok(MediaDescription {
        summary,
        ocr_text: None,
        confidence: if has_alt { 0.9 } else { 0.4 },
        trust: TrustLevel::UntrustedWebContent,
        provenance: sanitize_single_line(&validated_uri.into_inner()),
    })
}

/// Pure-Rust metadata/alt-text fallback describer used in Phase 1 and offline/low-power modes.
#[derive(Debug, Default, Clone, Copy)]
pub struct MetadataFallbackDescriber;

impl MediaDescriber for MetadataFallbackDescriber {
    fn describe<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move { describe_metadata_fallback(metadata) })
    }

    fn describe_with_payload<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
        payload: Option<&'a MediaPayload>,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move {
            let description = describe_metadata_fallback(metadata)?;
            if let Some(media_payload) = payload {
                media_payload.validate()?;
            }
            Ok(description)
        })
    }
}

/// Opt-in Pure-Rust OCR describer backed by `ocrs` (`rten`), zero C/C++ dependencies.
///
/// Enforces [`NavigationPolicy`] URI validation and [`TrustLevel::UntrustedWebContent`] taint
/// provenance on every call. When [`MediaDescriber::describe_with_payload`] is invoked for
/// [`MediaKind::Image`] with a validated [`MediaPayloadFormat::Rgb8`] buffer, runs `ocrs`
/// and populates [`MediaDescription::ocr_text`].
#[cfg(feature = "ocr")]
pub struct OcrsMediaDescriber {
    engine: ocrs::OcrEngine,
}

#[cfg(feature = "ocr")]
impl std::fmt::Debug for OcrsMediaDescriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OcrsMediaDescriber").finish_non_exhaustive()
    }
}

#[cfg(feature = "ocr")]
impl OcrsMediaDescriber {
    /// Initializes an [`OcrsMediaDescriber`] from pre-loaded `ocrs::OcrEngineParams`.
    ///
    /// # Errors
    /// Returns [`MediaError::OcrFailed`] if `ocrs::OcrEngine::new` fails.
    pub fn from_params(params: ocrs::OcrEngineParams) -> Result<Self, MediaError> {
        let engine = ocrs::OcrEngine::new(params)
            .map_err(|err| MediaError::OcrFailed(format!("ocrs engine init failed: {err}")))?;
        Ok(Self { engine })
    }

    /// Runs `ocrs` over a validated [`MediaPayloadFormat::Rgb8`] image payload and returns
    /// trimmed non-empty OCR text, if any.
    ///
    /// # Errors
    /// Returns [`MediaError::PayloadTooLarge`] / [`MediaError::InvalidPayload`] if the payload
    /// fails validation or is not RGB8, or [`MediaError::OcrFailed`] if `ocrs` returns an error.
    pub fn extract_text_from_payload(
        &self,
        payload: &MediaPayload,
    ) -> Result<Option<String>, MediaError> {
        payload.validate()?;
        let MediaPayloadFormat::Rgb8 { width, height } = payload.format else {
            return Err(MediaError::InvalidPayload(
                "OcrsMediaDescriber requires decoded MediaPayloadFormat::Rgb8 image bytes"
                    .to_owned(),
            ));
        };

        let img_source =
            ocrs::ImageSource::from_bytes(&payload.bytes, (width, height)).map_err(|err| {
                MediaError::InvalidPayload(format!("invalid RGB8 image for ocrs: {err}"))
            })?;
        let ocr_input = self
            .engine
            .prepare_input(img_source)
            .map_err(|err| MediaError::OcrFailed(format!("ocrs prepare_input failed: {err}")))?;
        let text = self
            .engine
            .get_text(&ocr_input)
            .map_err(|err| MediaError::OcrFailed(format!("ocrs recognition failed: {err}")))?;
        let sanitized = sanitize_multiline(&text);
        if sanitized.is_empty() {
            Ok(None)
        } else {
            Ok(Some(sanitized))
        }
    }
}

#[cfg(feature = "ocr")]
impl MediaDescriber for OcrsMediaDescriber {
    fn describe<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move { describe_metadata_fallback(metadata) })
    }

    fn describe_with_payload<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
        payload: Option<&'a MediaPayload>,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move {
            // Always validate URI and taint provenance first before touching untrusted bytes.
            let mut description = describe_metadata_fallback(metadata)?;
            if let Some(media_payload) = payload {
                media_payload.validate()?;
                if metadata.kind == MediaKind::Image
                    && let Some(ocr_text) = self.extract_text_from_payload(media_payload)?
                {
                    description.ocr_text = Some(ocr_text);
                    description.confidence = description.confidence.max(0.75);
                }
            }
            Ok(description)
        })
    }
}

/// Opt-in Pure-Rust `candle-core` local multimodal captioning seam reserved for Phase 6 models.
///
/// Validates URIs via [`NavigationPolicy`], enforces [`crate::MAX_MEDIA_PAYLOAD_BYTES`], prepares
/// normalized `[height, width, 3]` CPU `F32` tensors via `candle-core`, and fails closed with
/// [`MediaError::CaptioningFailed`] when asked to caption an image payload without a loaded model.
#[cfg(feature = "candle")]
#[derive(Debug, Clone)]
pub struct CandleCaptioningSeam {
    device: candle_core::Device,
}

#[cfg(feature = "candle")]
impl Default for CandleCaptioningSeam {
    fn default() -> Self {
        Self::new_cpu()
    }
}

#[cfg(feature = "candle")]
impl CandleCaptioningSeam {
    /// Creates a CPU-backed [`CandleCaptioningSeam`] (100% Pure Rust, zero GPU/C++ FFI).
    #[must_use]
    pub fn new_cpu() -> Self {
        Self {
            device: candle_core::Device::Cpu,
        }
    }

    /// Returns a reference to the underlying `candle_core::Device`.
    #[must_use]
    pub const fn device(&self) -> &candle_core::Device {
        &self.device
    }

    /// Converts a validated [`MediaPayloadFormat::Rgb8`] payload into a normalized
    /// `[height, width, 3]` `F32` tensor in `0.0..=1.0` on [`Self::device`].
    ///
    /// # Errors
    /// Returns [`MediaError::PayloadTooLarge`] / [`MediaError::InvalidPayload`] if payload
    /// validation fails or is not RGB8, or [`MediaError::CaptioningFailed`] if tensor
    /// construction fails.
    pub fn prepare_rgb8_tensor(
        &self,
        payload: &MediaPayload,
    ) -> Result<candle_core::Tensor, MediaError> {
        payload.validate()?;
        let MediaPayloadFormat::Rgb8 { width, height } = payload.format else {
            return Err(MediaError::InvalidPayload(
                "CandleCaptioningSeam requires decoded MediaPayloadFormat::Rgb8 image bytes"
                    .to_owned(),
            ));
        };

        let raw = candle_core::Tensor::from_slice(
            &payload.bytes,
            (height as usize, width as usize, 3usize),
            &self.device,
        )
        .map_err(|err| MediaError::CaptioningFailed(format!("tensor creation failed: {err}")))?;

        let float_tensor = raw
            .to_dtype(candle_core::DType::F32)
            .map_err(|err| MediaError::CaptioningFailed(format!("tensor cast failed: {err}")))?;

        (float_tensor / 255.0)
            .map_err(|err| MediaError::CaptioningFailed(format!("tensor normalize failed: {err}")))
    }
}

#[cfg(feature = "candle")]
impl MediaDescriber for CandleCaptioningSeam {
    fn describe<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move { describe_metadata_fallback(metadata) })
    }

    fn describe_with_payload<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
        payload: Option<&'a MediaPayload>,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move {
            let description = describe_metadata_fallback(metadata)?;
            if let Some(media_payload) = payload {
                media_payload.validate()?;
                if metadata.kind == MediaKind::Image {
                    let _tensor = self.prepare_rgb8_tensor(media_payload)?;
                    return Err(MediaError::CaptioningFailed(
                        "no local captioning model is loaded; image captioning is unavailable"
                            .to_owned(),
                    ));
                }
            }
            Ok(description)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Wake, Waker};
    use std::thread::{self, Thread};

    use super::*;

    struct ThreadWaker(Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
        let mut cx = Context::from_waker(&waker);
        let mut pinned = Box::pin(fut);
        loop {
            let poll = pinned.as_mut().poll(&mut cx);
            match poll {
                Poll::Ready(val) => return val,
                Poll::Pending => thread::park(),
            }
        }
    }

    #[test]
    fn block_on_resolves_pending_futures_via_thread_parking_waker() {
        struct PendingOnce {
            ready: Arc<AtomicBool>,
            spawned: bool,
        }

        impl Future for PendingOnce {
            type Output = &'static str;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.ready.load(Ordering::Acquire) {
                    return Poll::Ready("resolved-after-pending");
                }
                if !self.spawned {
                    self.spawned = true;
                    let ready = Arc::clone(&self.ready);
                    let waker = cx.waker().clone();
                    thread::spawn(move || {
                        ready.store(true, Ordering::Release);
                        waker.wake();
                    });
                }
                Poll::Pending
            }
        }

        let output = block_on(PendingOnce {
            ready: Arc::new(AtomicBool::new(false)),
            spawned: false,
        });
        assert_eq!(output, "resolved-after-pending");
    }

    #[test]
    fn describes_image_using_alt_text_or_dimension_fallback() {
        let describer = MetadataFallbackDescriber;
        let with_alt = MediaMetadata {
            uri: "https://example.org/logo.png".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(256),
            height: Some(256),
            duration_ms: None,
            alt_text: Some("Rust Browser Logo".to_owned()),
        };

        let desc = block_on(describer.describe(&with_alt)).expect("should describe image");
        assert_eq!(desc.summary, "Rust Browser Logo");
        assert!((desc.confidence - 0.9).abs() < f32::EPSILON);

        let without_alt = MediaMetadata {
            alt_text: None,
            ..with_alt
        };
        let fallback = block_on(describer.describe(&without_alt)).expect("fallback should succeed");
        assert_eq!(fallback.summary, "Image (256x256, image/png)");
        assert!((fallback.confidence - 0.4).abs() < f32::EPSILON);
    }

    #[test]
    fn rejects_empty_and_whitespace_only_uri() {
        let describer = MetadataFallbackDescriber;
        for uri in ["", "   \t\n "] {
            let meta = MediaMetadata {
                uri: uri.to_owned(),
                kind: MediaKind::Image,
                mime_type: "image/png".to_owned(),
                width: Some(100),
                height: Some(100),
                duration_ms: None,
                alt_text: None,
            };
            assert_eq!(
                block_on(describer.describe(&meta)),
                Err(MediaError::EmptyUri)
            );
        }
    }

    #[test]
    fn whitespace_alt_text_uses_fallback_summary_and_low_confidence() {
        let describer = MetadataFallbackDescriber;
        let meta = MediaMetadata {
            uri: "https://example.org/banner.webp".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/webp".to_owned(),
            width: Some(800),
            height: Some(200),
            duration_ms: None,
            alt_text: Some("   \t\n  ".to_owned()),
        };

        let desc = block_on(describer.describe(&meta)).expect("should fall back");
        assert_eq!(desc.summary, "Image (800x200, image/webp)");
        assert!((desc.confidence - 0.4).abs() < f32::EPSILON);
    }

    #[test]
    fn empty_mime_type_and_zero_dimensions_are_sanitized() {
        let describer = MetadataFallbackDescriber;
        for (width, height) in [
            (Some(0), Some(256)),
            (Some(256), Some(0)),
            (Some(0), Some(0)),
        ] {
            let meta = MediaMetadata {
                uri: "https://example.org/blob".to_owned(),
                kind: MediaKind::Image,
                mime_type: "   ".to_owned(),
                width,
                height,
                duration_ms: None,
                alt_text: None,
            };
            let desc = block_on(describer.describe(&meta)).expect("should succeed");
            assert_eq!(desc.summary, "Image (application/octet-stream)");
            assert!((desc.confidence - 0.4).abs() < f32::EPSILON);
        }
    }

    #[test]
    fn describes_video_and_audio_modalities() {
        let describer = MetadataFallbackDescriber;

        let video = MediaMetadata {
            uri: "https://example.org/clip.mp4".to_owned(),
            kind: MediaKind::Video,
            mime_type: "video/mp4".to_owned(),
            width: Some(1920),
            height: Some(1080),
            duration_ms: Some(12_000),
            alt_text: None,
        };
        let video_desc = block_on(describer.describe(&video)).expect("video should succeed");
        assert_eq!(video_desc.summary, "Video (1920x1080, video/mp4)");
        assert!((video_desc.confidence - 0.4).abs() < f32::EPSILON);

        let zero_dim_video = MediaMetadata {
            width: Some(0),
            ..video
        };
        let zero_video_desc =
            block_on(describer.describe(&zero_dim_video)).expect("video fallback");
        assert_eq!(zero_video_desc.summary, "Video (video/mp4)");

        let audio = MediaMetadata {
            uri: "https://example.org/podcast.mp3".to_owned(),
            kind: MediaKind::Audio,
            mime_type: String::new(),
            width: None,
            height: None,
            duration_ms: Some(60_000),
            alt_text: None,
        };
        let audio_desc = block_on(describer.describe(&audio)).expect("audio should succeed");
        assert_eq!(audio_desc.summary, "Audio (application/octet-stream)");
        assert!((audio_desc.confidence - 0.4).abs() < f32::EPSILON);
        assert_eq!(audio_desc.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(audio_desc.provenance, "https://example.org/podcast.mp3");
    }

    #[test]
    fn rejects_disallowed_schemes_and_tags_valid_descriptions_with_taint_provenance() {
        let describer = MetadataFallbackDescriber;

        for bad_uri in [
            "file:///etc/hosts",
            "FILE:///etc/passwd",
            "javascript:alert(1)",
            "data:image/png;base64,AAAA",
            "about:blank",
            "ftp://example.org/image.png",
            "http://127.0.0.1/secret.png",
            "http://169.254.169.254/latest/meta-data/",
            "not-a-uri",
        ] {
            let meta = MediaMetadata {
                uri: bad_uri.to_owned(),
                kind: MediaKind::Image,
                mime_type: "image/png".to_owned(),
                width: Some(64),
                height: Some(64),
                duration_ms: None,
                alt_text: Some("INERT_PROMPT_MARKER".to_owned()),
            };
            let err = block_on(describer.describe(&meta))
                .expect_err(&format!("expected disallowed URI '{bad_uri}' to fail"));
            assert!(
                matches!(err, MediaError::InvalidUri(_)),
                "expected MediaError::InvalidUri for '{bad_uri}', got {err:?}"
            );
        }

        let valid = MediaMetadata {
            uri: "  https://cdn.example.org/asset.png  ".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(64),
            height: Some(64),
            duration_ms: None,
            alt_text: Some("Diagram".to_owned()),
        };
        let desc = block_on(describer.describe(&valid)).expect("valid https URI should succeed");
        assert_eq!(desc.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(desc.provenance, "https://cdn.example.org/asset.png");

        let tainted = desc.clone().into_tainted();
        assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
        assert_eq!(tainted.provenance(), "https://cdn.example.org/asset.png");
        assert_eq!(tainted.value(), &desc);
    }

    #[test]
    fn media_kind_display_and_unsupported_kind_error_omit_debug_syntax() {
        let cases = [
            (MediaKind::Image, "image"),
            (MediaKind::Video, "video"),
            (MediaKind::Audio, "audio"),
        ];
        for (kind, expected) in cases {
            assert_eq!(kind.to_string(), expected);
            let err_msg = MediaError::UnsupportedKind(kind).to_string();
            assert_eq!(err_msg, format!("unsupported media modality: {expected}"));
            assert!(!err_msg.contains("MediaKind"));
            assert!(!err_msg.contains("Image"));
            assert!(!err_msg.contains("Video"));
            assert!(!err_msg.contains("Audio"));
        }
    }

    #[cfg(feature = "candle")]
    #[test]
    fn candle_captioning_seam_validates_uri_and_payload_then_fails_closed_on_images() {
        let seam = CandleCaptioningSeam::new_cpu();
        let valid_rgb = MediaPayload::rgb8(2, 2, vec![128; 2 * 2 * 3]).expect("valid 2x2 rgb8");

        // 1. URI validation runs before payload/tensor validation.
        let bad_uri_meta = MediaMetadata {
            uri: "http://127.0.0.1/internal.png".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(2),
            height: Some(2),
            duration_ms: None,
            alt_text: None,
        };
        let uri_err = block_on(seam.describe_with_payload(&bad_uri_meta, Some(&valid_rgb)))
            .expect_err("disallowed URI must fail before tensor preparation");
        assert!(matches!(uri_err, MediaError::InvalidUri(_)));

        // 2. Payload / tensor format validation runs before the unloaded-model error.
        let valid_meta = MediaMetadata {
            uri: "https://example.org/photo.png".to_owned(),
            kind: MediaKind::Image,
            mime_type: "image/png".to_owned(),
            width: Some(2),
            height: Some(2),
            duration_ms: None,
            alt_text: Some("Sample photo".to_owned()),
        };
        let encoded = MediaPayload::encoded(vec![0x89, b'P', b'N', b'G']).expect("valid encoded");
        let payload_err = block_on(seam.describe_with_payload(&valid_meta, Some(&encoded)))
            .expect_err("non-RGB8 image payload must fail with InvalidPayload");
        assert!(matches!(payload_err, MediaError::InvalidPayload(_)));

        // 3. Valid image payload fails closed with a plain-language CaptioningFailed error.
        let cap_err = block_on(seam.describe_with_payload(&valid_meta, Some(&valid_rgb)))
            .expect_err("image payload without loaded model must fail closed");
        match cap_err {
            MediaError::CaptioningFailed(msg) => {
                assert!(
                    msg.contains("no local captioning model is loaded"),
                    "unexpected plain-language error: {msg}"
                );
            }
            other => panic!("expected MediaError::CaptioningFailed, got {other:?}"),
        }

        // 4. Metadata-only describe (and describe_with_payload with None) still succeeds.
        let meta_desc = block_on(seam.describe_with_payload(&valid_meta, None))
            .expect("metadata-only describe_with_payload should succeed");
        assert_eq!(meta_desc.summary, "Sample photo");
        assert_eq!(meta_desc.trust, TrustLevel::UntrustedWebContent);
    }
}
