use crate::normalizer::NormalizerError;

use super::super::helpers::infer_image_mime;
use super::super::{VideoDiagnostic, VideoDiagnosticCode, VideoKeyframe, VideoManifest};

/// Pluggable trait for extracting sampled keyframes from video streams or metadata.
///
/// Implementations must be `Send + Sync` and Pure Rust without requiring an async runtime.
/// By default, [`VideoNormalizer`](super::VideoNormalizer) uses [`MetadataOnlyKeyframeExtractor`],
/// which preserves poster/cover metadata and emits
/// [`VideoDiagnosticCode::RawFrameDecodingDisabled`].
pub trait VideoKeyframeExtractor: Send + Sync {
    /// Extracts keyframes and any associated diagnostics from raw video bytes and parsed metadata.
    fn extract_keyframes(
        &self,
        input: &[u8],
        manifest: &VideoManifest,
    ) -> Result<(Vec<VideoKeyframe>, Vec<VideoDiagnostic>), NormalizerError>;
}

/// Default [`VideoKeyframeExtractor`] that preserves poster/cover metadata without decoding
/// raw video bitstreams and records [`VideoDiagnosticCode::RawFrameDecodingDisabled`].
#[derive(Debug, Default, Clone, Copy)]
pub struct MetadataOnlyKeyframeExtractor;

impl VideoKeyframeExtractor for MetadataOnlyKeyframeExtractor {
    fn extract_keyframes(
        &self,
        _input: &[u8],
        manifest: &VideoManifest,
    ) -> Result<(Vec<VideoKeyframe>, Vec<VideoDiagnostic>), NormalizerError> {
        let mut keyframes = Vec::new();
        if let Some(poster_path) = manifest
            .poster_local_path
            .clone()
            .or_else(|| manifest.poster_uri.clone())
        {
            keyframes.push(VideoKeyframe {
                timestamp_secs: 0.0,
                mime_type: infer_image_mime(&poster_path),
                path: Some(poster_path),
                width: manifest.width,
                height: manifest.height,
                description: Some("poster".to_owned()),
                is_poster: true,
            });
        }

        let diagnostics = vec![VideoDiagnostic {
            code: VideoDiagnosticCode::RawFrameDecodingDisabled,
            message:
                "Raw video frame decoding is disabled; using poster and container metadata only."
                    .to_owned(),
            codec: manifest
                .video_tracks
                .first()
                .and_then(|track| track.codec.clone()),
        }];

        Ok((keyframes, diagnostics))
    }
}
