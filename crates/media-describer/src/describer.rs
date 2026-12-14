use std::future::Future;
use std::pin::Pin;

use thiserror::Error;

use crate::metadata::{MediaDescription, MediaKind, MediaMetadata};

/// Boxed `Send` future alias keeping [`MediaDescriber`] object-safe with zero external runtime deps.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned while describing media assets.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum MediaError {
    #[error("media URI cannot be empty")]
    EmptyUri,

    #[error("unsupported media modality: {0:?}")]
    UnsupportedKind(MediaKind),
}

/// Async trait boundary for generating accessible and AI-ready media descriptions.
pub trait MediaDescriber: Send + Sync {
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
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use super::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut pinned = Box::pin(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("Phase 1 metadata fallback future should resolve immediately"),
        }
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

        let desc = block_on_ready(describer.describe(&with_alt)).expect("should describe image");
        assert_eq!(desc.summary, "Rust Browser Logo");
        assert!((desc.confidence - 0.9).abs() < f32::EPSILON);

        let without_alt = MediaMetadata {
            alt_text: None,
            ..with_alt
        };
        let fallback =
            block_on_ready(describer.describe(&without_alt)).expect("fallback should succeed");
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
                block_on_ready(describer.describe(&meta)),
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

        let desc = block_on_ready(describer.describe(&meta)).expect("should fall back");
        assert_eq!(desc.summary, "Image (800x200, image/webp)");
        assert!((desc.confidence - 0.4).abs() < f32::EPSILON);
    }

    #[test]
    fn empty_mime_type_and_zero_dimensions_are_sanitized() {
        let describer = MetadataFallbackDescriber;
        for (width, height) in [(Some(0), Some(256)), (Some(256), Some(0)), (Some(0), Some(0))] {
            let meta = MediaMetadata {
                uri: "https://example.org/blob".to_owned(),
                kind: MediaKind::Image,
                mime_type: "   ".to_owned(),
                width,
                height,
                duration_ms: None,
                alt_text: None,
            };
            let desc = block_on_ready(describer.describe(&meta)).expect("should succeed");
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
        let video_desc = block_on_ready(describer.describe(&video)).expect("video should succeed");
        assert_eq!(video_desc.summary, "Video (1920x1080, video/mp4)");
        assert!((video_desc.confidence - 0.4).abs() < f32::EPSILON);

        let zero_dim_video = MediaMetadata {
            width: Some(0),
            ..video
        };
        let zero_video_desc =
            block_on_ready(describer.describe(&zero_dim_video)).expect("video fallback");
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
        let audio_desc = block_on_ready(describer.describe(&audio)).expect("audio should succeed");
        assert_eq!(audio_desc.summary, "Audio (application/octet-stream)");
        assert!((audio_desc.confidence - 0.4).abs() < f32::EPSILON);
    }
}
