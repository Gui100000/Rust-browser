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

            let summary = match &metadata.alt_text {
                Some(alt) if !alt.trim().is_empty() => alt.trim().to_owned(),
                _ => match (metadata.kind, metadata.width, metadata.height) {
                    (MediaKind::Image, Some(w), Some(h)) => {
                        format!("Image ({w}x{h}, {})", metadata.mime_type)
                    }
                    (MediaKind::Video, Some(w), Some(h)) => {
                        format!("Video ({w}x{h}, {})", metadata.mime_type)
                    }
                    (MediaKind::Audio, _, _) => format!("Audio ({})", metadata.mime_type),
                    (kind, _, _) => format!("{kind:?} ({})", metadata.mime_type),
                },
            };

            Ok(MediaDescription {
                summary,
                ocr_text: None,
                confidence: if metadata.alt_text.is_some() { 0.9 } else { 0.4 },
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

        let without_alt = MediaMetadata {
            alt_text: None,
            ..with_alt
        };
        let fallback =
            block_on_ready(describer.describe(&without_alt)).expect("fallback should succeed");
        assert_eq!(fallback.summary, "Image (256x256, image/png)");
    }
}
