mod captions;
mod container;
mod html;
mod keyframe;

pub use self::captions::extract_caption_text;
pub use self::container::inspect_video_container;
pub use self::html::{extract_html_videos, extract_html_videos_from_dom};
pub use self::keyframe::{MetadataOnlyKeyframeExtractor, VideoKeyframeExtractor};

use std::fmt;

use browser_core::TrustLevel;

use crate::audio::DecodedAudioInfo;
#[cfg(feature = "media")]
use crate::audio::{AudioDecodeLimits, SymphoniaAudioDecoder};
use crate::normalizer::NormalizerError;

use self::container::infer_audio_track_mime;
use super::helpers::truncate_utf8_to_max_bytes;
use super::{
    UNTRUSTED_VIDEO_PROVENANCE, VideoCaptionTrack, VideoDiagnostic, VideoDiagnosticCode,
    VideoExtractionLimits, VideoManifest,
};

/// Coordinator combining container header demuxing, HTML `<video>` extraction, caption parsing,
/// and a pluggable [`VideoKeyframeExtractor`].
///
/// # Examples
///
/// ```
/// use file_normalizer::VideoNormalizer;
///
/// let html = r#"
///   <video poster="https://example.org/poster.jpg" width="1280" height="720">
///     <source src="https://example.org/demo.mp4" type="video/mp4">
///     <track kind="subtitles" srclang="en" label="English" src="https://example.org/en.vtt">
///   </video>
/// "#;
///
/// let manifests = VideoNormalizer::new()
///     .normalize_html("https://example.org/watch", html)
///     .expect("HTML video extraction should succeed");
///
/// assert_eq!(manifests.len(), 1);
/// assert_eq!(manifests[0].source_uri, "https://example.org/demo.mp4");
/// assert!(manifests[0].untrusted_source);
/// ```
pub struct VideoNormalizer {
    limits: VideoExtractionLimits,
    keyframe_extractor: Box<dyn VideoKeyframeExtractor>,
}

impl fmt::Debug for VideoNormalizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VideoNormalizer")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Default for VideoNormalizer {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoNormalizer {
    /// Creates a [`VideoNormalizer`] with default [`VideoExtractionLimits`] and
    /// [`MetadataOnlyKeyframeExtractor`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            limits: VideoExtractionLimits::default(),
            keyframe_extractor: Box::new(MetadataOnlyKeyframeExtractor),
        }
    }

    /// Configures resource limits for container, caption, and poster processing.
    #[must_use]
    pub fn with_limits(mut self, limits: VideoExtractionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Installs a custom [`VideoKeyframeExtractor`] plugin.
    #[must_use]
    pub fn with_keyframe_extractor(mut self, extractor: Box<dyn VideoKeyframeExtractor>) -> Self {
        self.keyframe_extractor = extractor;
        self
    }

    /// Returns the active [`VideoExtractionLimits`].
    #[must_use]
    pub const fn limits(&self) -> &VideoExtractionLimits {
        &self.limits
    }

    /// Inspects raw video container bytes (MP4, WebM, or Matroska), runs the configured
    /// [`VideoKeyframeExtractor`], enriches non-DRM `symphonia_handoff_ready` audio tracks when
    /// `feature = "media"` is enabled, and returns a [`VideoManifest`] without panicking.
    pub fn normalize_container_bytes(
        &self,
        source_uri: &str,
        mime_hint: Option<&str>,
        bytes: &[u8],
    ) -> Result<VideoManifest, NormalizerError> {
        let mut manifest = inspect_video_container(source_uri, mime_hint, bytes, &self.limits);
        #[cfg(feature = "media")]
        if !manifest.is_drm_protected()
            && manifest
                .audio_tracks
                .iter()
                .any(|track| track.symphonia_handoff_ready)
        {
            let limits = AudioDecodeLimits {
                max_input_bytes: self.limits.max_file_bytes,
                ..AudioDecodeLimits::default()
            };
            if let Ok(probed_tracks) =
                SymphoniaAudioDecoder.probe_tracks(bytes, mime_hint, source_uri, limits)
            {
                for (track, probed) in manifest.audio_tracks.iter_mut().zip(probed_tracks.iter()) {
                    if !track.symphonia_handoff_ready {
                        continue;
                    }
                    if track.sample_rate_hz.is_none() && probed.sample_rate > 0 {
                        track.sample_rate_hz = Some(probed.sample_rate);
                    }
                    if track.channels.is_none() && probed.channels > 0 {
                        track.channels = Some(probed.channels);
                    }
                    if track.duration_secs.is_none() {
                        track.duration_secs = probed.duration_secs;
                    }
                    if track.codec.is_none() {
                        track.codec = probed.codec.clone();
                    }
                }
            }
        }
        let (keyframes, diagnostics) = self
            .keyframe_extractor
            .extract_keyframes(bytes, &manifest)?;
        manifest.keyframes.extend(keyframes);
        manifest.diagnostics.extend(diagnostics);
        manifest.untrusted_source = true;
        if manifest.provenance.is_empty() {
            manifest.provenance = UNTRUSTED_VIDEO_PROVENANCE.to_owned();
        }
        Ok(manifest)
    }

    /// Extracts metadata for non-DRM audio tracks embedded in a video container for handoff into
    /// `audio_manifest.json`.
    ///
    /// DRM-protected containers ([`VideoManifest::is_drm_protected`]) are always skipped without
    /// invoking Symphonia demuxing.
    #[must_use]
    pub fn extract_handoff_audio_tracks(
        &self,
        bytes: &[u8],
        manifest: &VideoManifest,
    ) -> Vec<DecodedAudioInfo> {
        if manifest.is_drm_protected() {
            return Vec::new();
        }
        let handoff_tracks: Vec<_> = manifest
            .audio_tracks
            .iter()
            .filter(|track| track.symphonia_handoff_ready)
            .collect();
        if handoff_tracks.is_empty() {
            return Vec::new();
        }

        #[cfg(feature = "media")]
        {
            let limits = AudioDecodeLimits {
                max_input_bytes: self.limits.max_file_bytes,
                ..AudioDecodeLimits::default()
            };
            if let Ok(probed) = SymphoniaAudioDecoder.probe_tracks(
                bytes,
                Some(manifest.mime_type.as_str()),
                &manifest.source_uri,
                limits,
            ) && !probed.is_empty()
            {
                return probed;
            }
        }

        #[cfg(not(feature = "media"))]
        let _ = bytes;

        let provenance = if manifest.source_uri.trim().is_empty() {
            UNTRUSTED_VIDEO_PROVENANCE.to_owned()
        } else {
            manifest.source_uri.clone()
        };
        handoff_tracks
            .into_iter()
            .map(|track| DecodedAudioInfo {
                mime_type: infer_audio_track_mime(track.codec.as_deref(), &manifest.mime_type),
                codec: track.codec.clone(),
                sample_rate: track.sample_rate_hz.unwrap_or(0),
                channels: track.channels.unwrap_or(0),
                bits_per_sample: 16,
                duration_secs: track.duration_secs.or(manifest.duration_secs),
                title: None,
                trust: TrustLevel::UntrustedWebContent,
                provenance: provenance.clone(),
            })
            .collect()
    }

    /// Extracts all HTML `<video>` elements from `html` and runs the configured
    /// [`VideoKeyframeExtractor`] on each entry.
    pub fn normalize_html(
        &self,
        source_uri: &str,
        html: &str,
    ) -> Result<Vec<VideoManifest>, NormalizerError> {
        let mut manifests = extract_html_videos(source_uri, html, &self.limits);
        for manifest in &mut manifests {
            let (keyframes, diagnostics) = self
                .keyframe_extractor
                .extract_keyframes(html.as_bytes(), manifest)?;
            manifest.keyframes.extend(keyframes);
            manifest.diagnostics.extend(diagnostics);
            manifest.untrusted_source = true;
        }
        Ok(manifests)
    }

    /// Extracts clean plain text from a WebVTT or SRT payload into `track.extracted_text`,
    /// enforcing [`VideoExtractionLimits::max_caption_bytes`].
    pub fn parse_caption_track(
        &self,
        track: &mut VideoCaptionTrack,
        raw_caption: &str,
    ) -> Vec<VideoDiagnostic> {
        let mut diagnostics = Vec::new();
        let bounded = if raw_caption.len() > self.limits.max_caption_bytes {
            diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::SizeLimitExceeded,
                message: format!(
                    "Caption payload ({} bytes) exceeded max_caption_bytes ({} bytes); truncated.",
                    raw_caption.len(),
                    self.limits.max_caption_bytes
                ),
                codec: None,
            });
            truncate_utf8_to_max_bytes(raw_caption, self.limits.max_caption_bytes)
        } else {
            raw_caption
        };

        let extracted = extract_caption_text(bounded);
        track.extracted_text = if extracted.is_empty() {
            None
        } else {
            Some(extracted)
        };
        track.untrusted_source = true;
        diagnostics
    }
}
