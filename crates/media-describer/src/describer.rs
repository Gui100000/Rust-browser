use std::future::Future;
use std::pin::Pin;

use browser_core::{NavigationPolicy, TrustLevel};
use thiserror::Error;

use crate::metadata::{MediaDescription, MediaKind, MediaMetadata};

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
    #[error("unsupported media modality: {0:?}")]
    UnsupportedKind(MediaKind),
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
}

/// Pure-Rust metadata/alt-text fallback describer used in Phase 1 and offline/low-power modes.
#[derive(Debug, Default, Clone, Copy)]
pub struct MetadataFallbackDescriber;

impl MediaDescriber for MetadataFallbackDescriber {
    fn describe<'a>(
        &'a self,
        metadata: &'a MediaMetadata,
    ) -> BoxFuture<'a, Result<MediaDescription, MediaError>> {
        Box::pin(async move {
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
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mime = match metadata.mime_type.trim() {
                "" => "application/octet-stream",
                non_empty => non_empty,
            };

            let summary = match valid_alt {
                Some(alt) => alt.to_owned(),
                None => match (metadata.kind, metadata.width, metadata.height) {
                    (MediaKind::Image, Some(w), Some(h)) if w > 0 && h > 0 => {
                        format!("Image ({w}x{h}, {mime})")
                    }
                    (MediaKind::Video, Some(w), Some(h)) if w > 0 && h > 0 => {
                        format!("Video ({w}x{h}, {mime})")
                    }
                    (MediaKind::Audio, _, _) => format!("Audio ({mime})"),
                    (kind, _, _) => format!("{kind:?} ({mime})"),
                },
            };

            Ok(MediaDescription {
                summary,
                ocr_text: None,
                confidence: if valid_alt.is_some() { 0.9 } else { 0.4 },
                trust: TrustLevel::UntrustedWebContent,
                provenance: validated_uri.into_inner(),
            })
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
}
