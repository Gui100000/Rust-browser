//! Pure-Rust video container demuxing, HTML `<video>` metadata extraction, WebVTT/SRT caption
//! parsing, and pluggable [`VideoKeyframeExtractor`] trait.
//!
//! This module implements the typed [`VideoManifest`] contract for `video_manifest.json` using
//! 100% Pure Rust with zero external video/C/C++ dependencies:
//!
//! - **ISO BMFF / MP4** header inspection (`ftyp`, `moov`, `mvhd`, `trak`, `tkhd`, `mdhd`,
//!   `hdlr`, `stsd` codec FourCCs, plus DRM `pssh`/`encv`/`enca` detection).
//! - **EBML / WebM / Matroska** header inspection (`0x1A45DFA3`, `DocType`, `Info`, `Tracks`,
//!   `TrackEntry`, and `ContentEncryption` DRM detection).
//! - **HTML `<video>` extraction** (`src`, `<source>`, `poster`, and `<track>` attributes) via
//!   [`web_engine::DomDocument`].
//! - **WebVTT / SRT caption extraction** producing clean plain text suitable for
//!   [`crate::Bm25ChunkIndex`] and [`crate::Bm25Slicer`].
//! - **Pluggable [`VideoKeyframeExtractor`]** trait with default [`MetadataOnlyKeyframeExtractor`].
//! - **Untrusted content provenance**: every [`VideoManifest`] and [`VideoCaptionTrack`] is
//!   tagged as untrusted (`untrusted_source = true`, `provenance`) to preserve the
//!   anti-prompt-injection boundary.

use std::fmt;

use serde::{Deserialize, Serialize};
use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{DomDocument, DomNodeData, DomNodeId};

use crate::bundle::VideoManifestEntry;
use crate::normalizer::NormalizerError;

/// Default provenance tag marking video metadata and captions as untrusted external content.
pub const UNTRUSTED_VIDEO_PROVENANCE: &str = "UntrustedData::VideoContent";

/// Default maximum container byte size inspected by [`VideoExtractionLimits`] (64 MiB).
pub const DEFAULT_MAX_VIDEO_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Default maximum caption payload size in bytes (2 MiB).
pub const DEFAULT_MAX_CAPTION_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum poster image download size in bytes (8 MiB).
pub const DEFAULT_MAX_POSTER_BYTES: usize = 8 * 1024 * 1024;

const MAX_CONTAINER_DEPTH: usize = 16;
const MAX_CONTAINER_ELEMENTS: usize = 4096;

fn default_true() -> bool {
    true
}

fn default_provenance() -> String {
    UNTRUSTED_VIDEO_PROVENANCE.to_owned()
}

/// Video container or source format detected during normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoContainerFormat {
    /// ISO Base Media File Format (`.mp4`, `.m4v`, `.mov`).
    Mp4,
    /// EBML container with `webm` DocType (`.webm`).
    WebM,
    /// EBML container with `matroska` DocType (`.mkv`).
    Matroska,
    /// HTML `<video>` element extracted from a web page.
    HtmlEmbedded,
    /// Unrecognized or unsupported container format.
    #[default]
    Unknown,
}

/// Machine-readable diagnostic codes emitted during video inspection and keyframe extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoDiagnosticCode {
    /// Raw software video frame decoding is disabled; only poster/container metadata was used.
    RawFrameDecodingDisabled,
    /// Container references a video or audio codec that cannot be decoded natively.
    UnsupportedCodec,
    /// Container carries DRM or encryption metadata (e.g. MP4 `pssh`/`encv` or MKV `ContentEncryption`).
    DrmProtected,
    /// Container framing or header structure was truncated or malformed.
    MalformedContainer,
    /// Input exceeded configured [`VideoExtractionLimits`].
    SizeLimitExceeded,
}

/// Structured compatibility or safety diagnostic recorded in [`VideoManifest::diagnostics`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoDiagnostic {
    /// Machine-readable diagnostic classification.
    pub code: VideoDiagnosticCode,
    /// Human-readable explanation of the diagnostic condition.
    pub message: String,
    /// Optional codec identifier (FourCC or CodecID) related to this diagnostic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
}

/// Metadata for a single video track extracted from a container header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoTrackInfo {
    /// Container-assigned numeric track identifier.
    pub track_id: u32,
    /// Detected video codec identifier (e.g. `"avc1"`, `"V_VP9"`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// Coded video frame width in pixels, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Coded video frame height in pixels, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Track duration in seconds, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    /// ISO 639 language tag for the track, if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
}

/// Metadata for an audio track demuxed from a video container (ready for Symphonia handoff).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoAudioTrackInfo {
    /// Container-assigned numeric track identifier.
    pub track_id: u32,
    /// Detected audio codec identifier (e.g. `"mp4a"`, `"A_OPUS"`), if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// Audio sample rate in Hertz, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_rate_hz: Option<u32>,
    /// Number of audio channels, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels: Option<u16>,
    /// Track duration in seconds, if present in container metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    /// ISO 639 language tag for the track, if declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Indicates whether this audio track can be handed off to an audio pipeline (e.g. Symphonia).
    pub symphonia_handoff_ready: bool,
}

/// Subtitle or caption track extracted from HTML `<track>` or container metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoCaptionTrack {
    /// Track kind (e.g. `"subtitles"`, `"captions"`, `"descriptions"`).
    pub kind: String,
    /// Optional BCP-47 language tag from the HTML `srclang` attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srclang: Option<String>,
    /// Optional human-readable label for the caption track.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Optional source URI pointing to the external WebVTT/SRT file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src: Option<String>,
    /// Cleaned plain text extracted from WebVTT or SRT cues for BM25 indexing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_text: Option<String>,
    /// Marks caption text as untrusted external data for prompt-injection defenses.
    #[serde(default = "default_true")]
    pub untrusted_source: bool,
}

/// Sampled keyframe or poster image reference recorded in [`VideoManifest::keyframes`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoKeyframe {
    /// Presentation timestamp of the keyframe in seconds (`0.0` for poster images).
    pub timestamp_secs: f64,
    /// Optional URI or local filesystem path to the keyframe or poster image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Declared or inferred image MIME type (e.g. `"image/jpeg"`, `"image/png"`).
    pub mime_type: String,
    /// Optional frame width in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Optional frame height in pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Optional textual description or caption for this keyframe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `true` when this entry originated from the video's poster or cover image.
    pub is_poster: bool,
}

/// Candidate `<source>` URI and MIME type associated with an HTML `<video>` element.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoSourceCandidate {
    /// Source URI declared on `<video src>` or `<source src>`.
    pub src: String,
    /// Declared or inferred MIME type for this candidate source.
    pub mime_type: String,
}

/// Configurable resource limits enforced during video, caption, and poster extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoExtractionLimits {
    /// Maximum raw container size in bytes inspected during header parsing.
    pub max_file_bytes: usize,
    /// Maximum caption payload size in bytes before truncation.
    pub max_caption_bytes: usize,
    /// Maximum poster image download size in bytes.
    pub max_poster_bytes: usize,
}

impl Default for VideoExtractionLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_VIDEO_FILE_BYTES,
            max_caption_bytes: DEFAULT_MAX_CAPTION_BYTES,
            max_poster_bytes: DEFAULT_MAX_POSTER_BYTES,
        }
    }
}

impl VideoExtractionLimits {
    /// Creates default extraction limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_VIDEO_FILE_BYTES,
            max_caption_bytes: DEFAULT_MAX_CAPTION_BYTES,
            max_poster_bytes: DEFAULT_MAX_POSTER_BYTES,
        }
    }

    /// Sets the maximum container byte size allowed during header inspection.
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_file_bytes: usize) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    /// Sets the maximum caption text size in bytes.
    #[must_use]
    pub const fn with_max_caption_bytes(mut self, max_caption_bytes: usize) -> Self {
        self.max_caption_bytes = max_caption_bytes;
        self
    }

    /// Sets the maximum poster image size in bytes.
    #[must_use]
    pub const fn with_max_poster_bytes(mut self, max_poster_bytes: usize) -> Self {
        self.max_poster_bytes = max_poster_bytes;
        self
    }
}

/// Typed `video_manifest.json` schema for normalized web `<video>` elements and local containers.
///
/// All metadata and captions are tagged with [`VideoManifest::provenance`] and
/// [`VideoManifest::untrusted_source`] (`true` by default) to preserve the anti-prompt-injection
/// boundary when consumed by AI agents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoManifest {
    /// Primary source URI or `file://` path of the video asset.
    pub source_uri: String,
    /// Detected container or embedding format.
    pub container_format: VideoContainerFormat,
    /// Declared or inferred video MIME type (e.g. `"video/mp4"`, `"video/webm"`).
    pub mime_type: String,
    /// Total video duration in seconds, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    /// Display or coded video width in pixels, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    /// Display or coded video height in pixels, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    /// Poster image URI declared on HTML `<video poster="...">`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poster_uri: Option<String>,
    /// Optional local filesystem path where the poster image was persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poster_local_path: Option<String>,
    /// All candidate media sources discovered for this video.
    #[serde(default)]
    pub sources: Vec<VideoSourceCandidate>,
    /// Demuxed video track metadata entries.
    #[serde(default)]
    pub video_tracks: Vec<VideoTrackInfo>,
    /// Demuxed audio track metadata entries.
    #[serde(default)]
    pub audio_tracks: Vec<VideoAudioTrackInfo>,
    /// Subtitle and caption tracks associated with this video.
    #[serde(default)]
    pub captions: Vec<VideoCaptionTrack>,
    /// Sampled keyframes and poster references produced by [`VideoKeyframeExtractor`].
    #[serde(default)]
    pub keyframes: Vec<VideoKeyframe>,
    /// Structured compatibility, DRM, and size-limit diagnostics.
    #[serde(default)]
    pub diagnostics: Vec<VideoDiagnostic>,
    /// Provenance label identifying extracted metadata and captions as untrusted content.
    #[serde(default = "default_provenance")]
    pub provenance: String,
    /// Defaults to `true`; indicates that metadata/captions originated from untrusted content.
    #[serde(default = "default_true")]
    pub untrusted_source: bool,
}

impl VideoManifest {
    /// Creates an empty [`VideoManifest`] tagged as untrusted content.
    #[must_use]
    pub fn new(
        source_uri: impl Into<String>,
        container_format: VideoContainerFormat,
        mime_type: impl Into<String>,
    ) -> Self {
        Self {
            source_uri: source_uri.into(),
            container_format,
            mime_type: mime_type.into(),
            duration_secs: None,
            width: None,
            height: None,
            poster_uri: None,
            poster_local_path: None,
            sources: Vec::new(),
            video_tracks: Vec::new(),
            audio_tracks: Vec::new(),
            captions: Vec::new(),
            keyframes: Vec::new(),
            diagnostics: Vec::new(),
            provenance: UNTRUSTED_VIDEO_PROVENANCE.to_owned(),
            untrusted_source: true,
        }
    }

    /// Returns `true` if any diagnostic indicates DRM or encrypted tracks.
    #[must_use]
    pub fn is_drm_protected(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::DrmProtected)
    }

    /// Formats extracted metadata, track codecs, and caption text into searchable Markdown/plain
    /// text suitable for [`crate::Bm25ChunkIndex`] or [`crate::Bm25Slicer`].
    #[must_use]
    pub fn searchable_text(&self) -> String {
        let mut out = String::new();
        out.push_str("# Video: ");
        out.push_str(&self.source_uri);
        out.push('\n');

        let mut meta_parts = Vec::new();
        meta_parts.push(format!("format={:?}", self.container_format));
        meta_parts.push(format!("mime={}", self.mime_type));
        if let (Some(w), Some(h)) = (self.width, self.height) {
            meta_parts.push(format!("resolution={w}x{h}"));
        }
        if let Some(dur) = self.duration_secs {
            meta_parts.push(format!("duration={dur:.2}s"));
        }
        for track in &self.video_tracks {
            if let Some(codec) = &track.codec {
                meta_parts.push(format!("video_codec={codec}"));
            }
        }
        for track in &self.audio_tracks {
            if let Some(codec) = &track.codec {
                meta_parts.push(format!("audio_codec={codec}"));
            }
        }
        out.push_str(&meta_parts.join(" "));
        out.push('\n');

        for caption in &self.captions {
            if let Some(label) = &caption.label {
                out.push_str("\n## Caption: ");
                out.push_str(label);
                out.push('\n');
            }
            if let Some(text) = &caption.extracted_text
                && !text.trim().is_empty()
            {
                out.push('\n');
                out.push_str(text.trim());
                out.push('\n');
            }
        }

        out
    }

    /// Converts this rich [`VideoManifest`] into a Layer 1 [`VideoManifestEntry`] for
    /// [`crate::FourChannelManifests`] compatibility.
    #[must_use]
    pub fn to_manifest_entry(&self, id: impl Into<String>) -> VideoManifestEntry {
        let keyframes = self
            .keyframes
            .iter()
            .filter_map(|kf| kf.path.clone())
            .collect();
        VideoManifestEntry {
            id: id.into(),
            uri: self.source_uri.clone(),
            local_path: None,
            mime_type: self.mime_type.clone(),
            poster: self
                .poster_local_path
                .clone()
                .or_else(|| self.poster_uri.clone()),
            duration_secs: self.duration_secs,
            keyframes,
        }
    }
}

/// Pluggable trait for extracting sampled keyframes from video streams or metadata.
///
/// Implementations must be `Send + Sync` and Pure Rust without requiring an async runtime.
/// By default, [`VideoNormalizer`] uses [`MetadataOnlyKeyframeExtractor`], which preserves
/// poster/cover metadata and emits [`VideoDiagnosticCode::RawFrameDecodingDisabled`].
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
    /// [`VideoKeyframeExtractor`], and returns a [`VideoManifest`] without panicking.
    pub fn normalize_container_bytes(
        &self,
        source_uri: &str,
        mime_hint: Option<&str>,
        bytes: &[u8],
    ) -> Result<VideoManifest, NormalizerError> {
        let mut manifest = inspect_video_container(source_uri, mime_hint, bytes, &self.limits);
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

/// Inspects raw container bytes (MP4 ISO BMFF or EBML WebM/Matroska) in Pure Rust without
/// decoding video frames or panicking on malformed/truncated/oversized inputs.
#[must_use]
pub fn inspect_video_container(
    source_uri: &str,
    mime_hint: Option<&str>,
    bytes: &[u8],
    limits: &VideoExtractionLimits,
) -> VideoManifest {
    let default_mime = mime_hint
        .map(clean_mime_type)
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| infer_video_mime(source_uri));

    if bytes.len() > limits.max_file_bytes {
        let format = detect_container_format(bytes, &default_mime);
        let mut manifest = VideoManifest::new(source_uri, format, default_mime);
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::SizeLimitExceeded,
            message: format!(
                "Video container ({} bytes) exceeds max_file_bytes ({} bytes).",
                bytes.len(),
                limits.max_file_bytes
            ),
            codec: None,
        });
        return manifest;
    }

    if bytes.is_empty() {
        let mut manifest =
            VideoManifest::new(source_uri, VideoContainerFormat::Unknown, default_mime);
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "Video container input is empty.".to_owned(),
            codec: None,
        });
        return manifest;
    }

    let detected = detect_container_format(bytes, &default_mime);
    match detected {
        VideoContainerFormat::Mp4 => parse_mp4_container(source_uri, &default_mime, bytes),
        VideoContainerFormat::WebM | VideoContainerFormat::Matroska => {
            parse_ebml_container(source_uri, &default_mime, bytes)
        }
        VideoContainerFormat::HtmlEmbedded => {
            VideoManifest::new(source_uri, VideoContainerFormat::HtmlEmbedded, default_mime)
        }
        VideoContainerFormat::Unknown => {
            let mut manifest =
                VideoManifest::new(source_uri, VideoContainerFormat::Unknown, default_mime);
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: "Unrecognized video container header (expected MP4 ftyp or EBML magic)."
                    .to_owned(),
                codec: None,
            });
            manifest
        }
    }
}

/// Extracts HTML `<video>` elements (`src`, `<source>`, `poster`, and `<track>`) into
/// [`VideoManifest`] records.
///
/// # Examples
///
/// ```
/// use file_normalizer::{VideoContainerFormat, VideoExtractionLimits, extract_html_videos};
///
/// let html = r#"<video src="https://example.org/clip.webm" poster="https://example.org/p.png"></video>"#;
/// let manifests = extract_html_videos(
///     "https://example.org/page",
///     html,
///     &VideoExtractionLimits::default(),
/// );
///
/// assert_eq!(manifests.len(), 1);
/// assert_eq!(manifests[0].container_format, VideoContainerFormat::HtmlEmbedded);
/// assert_eq!(manifests[0].poster_uri.as_deref(), Some("https://example.org/p.png"));
/// ```
#[must_use]
pub fn extract_html_videos(
    source_uri: &str,
    html: &str,
    limits: &VideoExtractionLimits,
) -> Vec<VideoManifest> {
    let doc = DomDocument::parse_html(html);
    extract_html_videos_from_dom(source_uri, &doc, limits)
}

/// Extracts HTML `<video>` elements from a pre-parsed [`DomDocument`].
#[must_use]
pub fn extract_html_videos_from_dom(
    source_uri: &str,
    doc: &DomDocument,
    limits: &VideoExtractionLimits,
) -> Vec<VideoManifest> {
    let _ = limits;
    let mut manifests = Vec::new();
    let root_id = doc.body_or_root();
    let mut stack: Vec<(DomNodeId, usize)> = vec![(root_id, 0)];

    while let Some((node_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            continue;
        }
        let Some(node) = doc.node(node_id) else {
            continue;
        };

        if let DomNodeData::Element(el) = &node.data
            && el.tag_name == "video"
        {
            let poster_uri = el
                .attr("poster")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let width = el.attr("width").and_then(|v| v.trim().parse::<u32>().ok());
            let height = el.attr("height").and_then(|v| v.trim().parse::<u32>().ok());

            let mut sources = Vec::new();
            if let Some(src) = el.attr("src").map(str::trim).filter(|s| !s.is_empty()) {
                let mime_type = el
                    .attr("type")
                    .map(clean_mime_type)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| infer_video_mime(src));
                sources.push(VideoSourceCandidate {
                    src: src.to_owned(),
                    mime_type,
                });
            }

            let mut captions = Vec::new();
            for &child_id in &node.children {
                if let Some(DomNodeData::Element(child_el)) = doc.node(child_id).map(|n| &n.data) {
                    match child_el.tag_name.as_str() {
                        "source" => {
                            if let Some(src) = child_el
                                .attr("src")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                let mime_type = child_el
                                    .attr("type")
                                    .map(clean_mime_type)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| infer_video_mime(src));
                                sources.push(VideoSourceCandidate {
                                    src: src.to_owned(),
                                    mime_type,
                                });
                            }
                        }
                        "track" => {
                            let kind = child_el
                                .attr("kind")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .unwrap_or("subtitles")
                                .to_ascii_lowercase();
                            let srclang = child_el
                                .attr("srclang")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned);
                            let label = child_el
                                .attr("label")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned);
                            let src = child_el
                                .attr("src")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned);

                            captions.push(VideoCaptionTrack {
                                kind,
                                srclang,
                                label,
                                src,
                                extracted_text: None,
                                untrusted_source: true,
                            });
                        }
                        _ => {}
                    }
                }
            }

            let primary_uri = sources
                .first()
                .map(|s| s.src.clone())
                .unwrap_or_else(|| source_uri.to_owned());
            let primary_mime = sources
                .first()
                .map(|s| s.mime_type.clone())
                .unwrap_or_else(|| "video/mp4".to_owned());

            let mut manifest = VideoManifest::new(
                primary_uri,
                VideoContainerFormat::HtmlEmbedded,
                primary_mime,
            );
            manifest.width = width;
            manifest.height = height;
            manifest.poster_uri = poster_uri;
            manifest.sources = sources;
            manifest.captions = captions;
            manifests.push(manifest);
            continue;
        }

        if depth < MAX_DOM_DEPTH {
            for &child in node.children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }

    manifests
}

/// Extracts clean searchable plain text from WebVTT or SubRip (SRT) caption content,
/// stripping headers, cue identifiers, timestamps, comment/style blocks, and inline markup tags.
///
/// # Examples
///
/// ```
/// use file_normalizer::extract_caption_text;
///
/// let vtt = "WEBVTT\n\n00:00:01.000 --> 00:00:03.000\n<b>Hello</b> Pure-Rust browser!\n";
/// assert_eq!(extract_caption_text(vtt), "Hello Pure-Rust browser!");
/// ```
#[must_use]
pub fn extract_caption_text(raw: &str) -> String {
    let content = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let lines: Vec<&str> = content
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let mut out_lines: Vec<String> = Vec::new();
    let mut i = 0usize;

    // Skip WebVTT file header (and any attached header metadata until first blank line).
    if let Some(first) = lines.first()
        && first.trim().starts_with("WEBVTT")
    {
        i = 1;
        while i < lines.len() && !lines[i].trim().is_empty() {
            i += 1;
        }
    }

    while i < lines.len() {
        let trimmed = lines[i].trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Skip WebVTT NOTE / STYLE / REGION blocks until next blank line.
        if trimmed == "NOTE"
            || trimmed.starts_with("NOTE ")
            || trimmed.starts_with("NOTE\t")
            || trimmed == "STYLE"
            || trimmed == "REGION"
        {
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() {
                i += 1;
            }
            continue;
        }

        // Skip cue timestamp lines (both WebVTT `00:00:01.000 --> 00:00:04.000` and SRT `,`).
        if trimmed.contains("-->") {
            i += 1;
            continue;
        }

        // Skip cue identifier / SRT numeric index immediately preceding a timestamp line.
        if i + 1 < lines.len() && lines[i + 1].contains("-->") {
            i += 1;
            continue;
        }

        let cleaned = clean_caption_line(trimmed);
        if !cleaned.is_empty() {
            out_lines.push(cleaned);
        }
        i += 1;
    }

    out_lines.join("\n")
}

fn clean_caption_line(line: &str) -> String {
    // Strip inline `<...>` VTT/HTML tags and `{...}` ASS/SSA override tags.
    let mut stripped = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '<' {
            let mut found_close = false;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == '>' {
                    found_close = true;
                    break;
                }
                buf.push(next);
            }
            if !found_close {
                stripped.push('<');
                stripped.push_str(&buf);
            }
        } else if ch == '{' && chars.peek() == Some(&'\\') {
            let mut found_close = false;
            let mut buf = String::new();
            for next in chars.by_ref() {
                if next == '}' {
                    found_close = true;
                    break;
                }
                buf.push(next);
            }
            if !found_close {
                stripped.push('{');
                stripped.push_str(&buf);
            }
        } else {
            stripped.push(ch);
        }
    }

    let decoded = stripped
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&nbsp;", " ")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");

    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn detect_container_format(bytes: &[u8], mime_hint: &str) -> VideoContainerFormat {
    if bytes.len() >= 8 && &bytes[4..8] == b"ftyp" {
        return VideoContainerFormat::Mp4;
    }
    if bytes.len() >= 4 && bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        if mime_hint == "video/x-matroska" {
            return VideoContainerFormat::Matroska;
        }
        return VideoContainerFormat::WebM;
    }
    match mime_hint {
        "video/mp4" | "video/quicktime" | "video/x-m4v" => VideoContainerFormat::Mp4,
        "video/webm" => VideoContainerFormat::WebM,
        "video/x-matroska" => VideoContainerFormat::Matroska,
        _ => VideoContainerFormat::Unknown,
    }
}

// ============================================================================
// Pure-Rust ISO BMFF / MP4 Header Parser
// ============================================================================

#[derive(Debug, Default)]
struct Mp4TrackAccumulator {
    track_id: Option<u32>,
    handler_type: Option<[u8; 4]>,
    codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    tkhd_duration: Option<u64>,
    mdhd_timescale: Option<u32>,
    mdhd_duration: Option<u64>,
    language: Option<String>,
    sample_rate_hz: Option<u32>,
    channels: Option<u16>,
}

fn parse_mp4_container(source_uri: &str, mime_hint: &str, bytes: &[u8]) -> VideoManifest {
    let mime = if mime_hint.is_empty() || mime_hint == "application/octet-stream" {
        "video/mp4".to_owned()
    } else {
        mime_hint.to_owned()
    };
    let mut manifest = VideoManifest::new(source_uri, VideoContainerFormat::Mp4, mime);
    let mut movie_timescale: Option<u32> = None;
    let mut elements_seen = 0usize;
    let mut found_ftyp = false;

    let mut offset = 0usize;
    while offset < bytes.len() && elements_seen < MAX_CONTAINER_ELEMENTS {
        elements_seen += 1;
        let Some((box_type, payload, next_offset, truncated)) = read_mp4_box(bytes, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Malformed MP4 box header at byte offset {offset}."),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!(
                    "Truncated MP4 box '{}' at byte offset {offset}.",
                    fourcc_to_string(box_type)
                ),
                codec: None,
            });
        }

        match &box_type {
            b"ftyp" => {
                found_ftyp = true;
                if payload.len() < 4 {
                    manifest.diagnostics.push(VideoDiagnostic {
                        code: VideoDiagnosticCode::MalformedContainer,
                        message: "Truncated MP4 ftyp box (missing major brand).".to_owned(),
                        codec: None,
                    });
                }
            }
            b"moov" => {
                parse_mp4_moov(
                    payload,
                    &mut manifest,
                    &mut movie_timescale,
                    &mut elements_seen,
                    1,
                );
            }
            b"pssh" => {
                record_drm_diagnostic(
                    &mut manifest,
                    "Detected top-level MP4 pssh DRM protection box.",
                    None,
                );
            }
            b"moof" => {
                scan_mp4_for_pssh(payload, &mut manifest, &mut elements_seen, 1);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if !found_ftyp && manifest.video_tracks.is_empty() && manifest.audio_tracks.is_empty() {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "MP4 container is missing an ftyp header box.".to_owned(),
            codec: None,
        });
    }

    // Populate top-level manifest dimensions from first video track if available.
    if let Some(first_video) = manifest.video_tracks.first() {
        if manifest.width.is_none() {
            manifest.width = first_video.width;
        }
        if manifest.height.is_none() {
            manifest.height = first_video.height;
        }
    }

    manifest
}

fn read_mp4_box(data: &[u8], offset: usize) -> Option<([u8; 4], &[u8], usize, bool)> {
    let slice = data.get(offset..)?;
    if slice.len() < 8 {
        return None;
    }
    let size32 = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let box_type = [slice[4], slice[5], slice[6], slice[7]];

    let (header_len, total_size) = if size32 == 0 {
        (8usize, slice.len())
    } else if size32 == 1 {
        if slice.len() < 16 {
            return None;
        }
        let size64 = u64::from_be_bytes([
            slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14], slice[15],
        ]);
        let size_usize = usize::try_from(size64).ok()?;
        if size_usize < 16 {
            return None;
        }
        (16usize, size_usize)
    } else {
        let size_usize = size32 as usize;
        if size_usize < 8 {
            return None;
        }
        (8usize, size_usize)
    };

    let truncated = total_size > slice.len();
    let clamped_total = total_size.min(slice.len());
    let payload = &slice[header_len..clamped_total];
    let next_offset = offset.saturating_add(clamped_total);
    Some((box_type, payload, next_offset, truncated))
}

fn parse_mp4_moov(
    data: &[u8],
    manifest: &mut VideoManifest,
    movie_timescale: &mut Option<u32>,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((box_type, payload, next_offset, truncated)) = read_mp4_box(data, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: "Malformed child box inside MP4 moov.".to_owned(),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!(
                    "Truncated MP4 box '{}' inside moov.",
                    fourcc_to_string(box_type)
                ),
                codec: None,
            });
        }

        match &box_type {
            b"mvhd" => {
                if let Some((ts, dur)) = parse_mp4_mvhd(payload) {
                    *movie_timescale = Some(ts);
                    if ts > 0 {
                        manifest.duration_secs = Some(dur as f64 / f64::from(ts));
                    }
                }
            }
            b"pssh" => {
                record_drm_diagnostic(
                    manifest,
                    "Detected MP4 pssh DRM protection box inside moov.",
                    None,
                );
            }
            b"trak" => {
                let mut acc = Mp4TrackAccumulator::default();
                parse_mp4_trak(payload, &mut acc, manifest, elements_seen, depth + 1);
                finalize_mp4_track(acc, *movie_timescale, manifest);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn scan_mp4_for_pssh(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((box_type, payload, next_offset, _)) = read_mp4_box(data, offset) else {
            break;
        };
        if &box_type == b"pssh" {
            record_drm_diagnostic(
                manifest,
                "Detected MP4 pssh DRM protection box inside moof.",
                None,
            );
        } else if &box_type == b"traf" {
            scan_mp4_for_pssh(payload, manifest, elements_seen, depth + 1);
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_mp4_mvhd(payload: &[u8]) -> Option<(u32, u64)> {
    let version = *payload.first()?;
    if version == 0 {
        if payload.len() < 20 {
            return None;
        }
        let timescale = read_be_u32(payload, 12)?;
        let duration = u64::from(read_be_u32(payload, 16)?);
        Some((timescale, duration))
    } else if version == 1 {
        if payload.len() < 32 {
            return None;
        }
        let timescale = read_be_u32(payload, 20)?;
        let duration = read_be_u64(payload, 24)?;
        Some((timescale, duration))
    } else {
        None
    }
}

fn parse_mp4_trak(
    data: &[u8],
    acc: &mut Mp4TrackAccumulator,
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((box_type, payload, next_offset, _)) = read_mp4_box(data, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: "Malformed box inside MP4 trak.".to_owned(),
                codec: None,
            });
            break;
        };

        match &box_type {
            b"tkhd" => parse_mp4_tkhd(payload, acc),
            b"mdia" | b"minf" | b"stbl" => {
                parse_mp4_trak(payload, acc, manifest, elements_seen, depth + 1);
            }
            b"mdhd" => parse_mp4_mdhd(payload, acc),
            b"hdlr" => {
                if let Some(handler) = payload.get(8..12) {
                    acc.handler_type = Some([handler[0], handler[1], handler[2], handler[3]]);
                }
            }
            b"stsd" => parse_mp4_stsd(payload, acc, manifest, elements_seen),
            b"pssh" => {
                record_drm_diagnostic(
                    manifest,
                    "Detected MP4 pssh DRM protection box inside trak.",
                    None,
                );
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_mp4_tkhd(payload: &[u8], acc: &mut Mp4TrackAccumulator) {
    let Some(&version) = payload.first() else {
        return;
    };
    if version == 0 {
        if let Some(id) = read_be_u32(payload, 12) {
            acc.track_id = Some(id);
        }
        if let Some(dur) = read_be_u32(payload, 20) {
            acc.tkhd_duration = Some(u64::from(dur));
        }
        if let (Some(w), Some(h)) = (read_be_u32(payload, 76), read_be_u32(payload, 80)) {
            let width = w >> 16;
            let height = h >> 16;
            if width > 0 {
                acc.width = Some(width);
            }
            if height > 0 {
                acc.height = Some(height);
            }
        }
    } else if version == 1 {
        if let Some(id) = read_be_u32(payload, 20) {
            acc.track_id = Some(id);
        }
        if let Some(dur) = read_be_u64(payload, 28) {
            acc.tkhd_duration = Some(dur);
        }
        if let (Some(w), Some(h)) = (read_be_u32(payload, 88), read_be_u32(payload, 92)) {
            let width = w >> 16;
            let height = h >> 16;
            if width > 0 {
                acc.width = Some(width);
            }
            if height > 0 {
                acc.height = Some(height);
            }
        }
    }
}

fn parse_mp4_mdhd(payload: &[u8], acc: &mut Mp4TrackAccumulator) {
    let Some(&version) = payload.first() else {
        return;
    };
    let lang_offset = if version == 0 {
        if let Some(ts) = read_be_u32(payload, 12) {
            acc.mdhd_timescale = Some(ts);
        }
        if let Some(dur) = read_be_u32(payload, 16) {
            acc.mdhd_duration = Some(u64::from(dur));
        }
        20usize
    } else if version == 1 {
        if let Some(ts) = read_be_u32(payload, 20) {
            acc.mdhd_timescale = Some(ts);
        }
        if let Some(dur) = read_be_u64(payload, 24) {
            acc.mdhd_duration = Some(dur);
        }
        32usize
    } else {
        return;
    };

    if let Some(packed) = read_be_u16(payload, lang_offset)
        && let Some(lang) = decode_iso639_packed(packed)
    {
        acc.language = Some(lang);
    }
}

fn parse_mp4_stsd(
    payload: &[u8],
    acc: &mut Mp4TrackAccumulator,
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
) {
    // FullBox: 4 bytes version/flags + 4 bytes entry_count
    let Some(entry_count) = read_be_u32(payload, 4) else {
        return;
    };
    let entries_data = match payload.get(8..) {
        Some(slice) => slice,
        None => return,
    };

    let mut offset = 0usize;
    let max_entries = (entry_count as usize).min(32);
    for _ in 0..max_entries {
        if offset >= entries_data.len() || *elements_seen >= MAX_CONTAINER_ELEMENTS {
            break;
        }
        *elements_seen += 1;
        let Some((fourcc, entry_payload, next_offset, _)) = read_mp4_box(entries_data, offset)
        else {
            break;
        };

        let codec_str = fourcc_to_string(fourcc);
        if matches!(&fourcc, b"encv" | b"enca" | b"encs" | b"drmi") {
            record_drm_diagnostic(
                manifest,
                &format!("Detected encrypted MP4 sample entry '{codec_str}' (DRM protected)."),
                Some(codec_str.clone()),
            );
        }

        if acc.codec.is_none() {
            acc.codec = Some(codec_str);
        }

        // VisualSampleEntry fallback width/height (offset 24..28 in entry payload).
        if matches!(acc.handler_type.as_ref(), Some(b"vide"))
            || matches!(
                &fourcc,
                b"avc1" | b"avc3" | b"hev1" | b"hvc1" | b"av01" | b"vp08" | b"vp09" | b"encv"
            )
        {
            if acc.width.is_none()
                && let Some(w) = read_be_u16(entry_payload, 24).filter(|&v| v > 0)
            {
                acc.width = Some(u32::from(w));
            }
            if acc.height.is_none()
                && let Some(h) = read_be_u16(entry_payload, 26).filter(|&v| v > 0)
            {
                acc.height = Some(u32::from(h));
            }
        }

        // AudioSampleEntry channels (offset 16..18) and sample rate 16.16 fixed-point (24..28).
        if matches!(acc.handler_type.as_ref(), Some(b"soun"))
            || matches!(
                &fourcc,
                b"mp4a" | b"Opus" | b"fLaC" | b"ac-3" | b"ec-3" | b"enca"
            )
        {
            if acc.channels.is_none()
                && let Some(ch) = read_be_u16(entry_payload, 16).filter(|&v| v > 0)
            {
                acc.channels = Some(ch);
            }
            if acc.sample_rate_hz.is_none()
                && let Some(sr_fp) = read_be_u32(entry_payload, 24)
            {
                let sr = sr_fp >> 16;
                if sr > 0 {
                    acc.sample_rate_hz = Some(sr);
                }
            }
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn finalize_mp4_track(
    acc: Mp4TrackAccumulator,
    movie_timescale: Option<u32>,
    manifest: &mut VideoManifest,
) {
    let duration_secs = match (acc.mdhd_duration, acc.mdhd_timescale) {
        (Some(dur), Some(ts)) if ts > 0 => Some(dur as f64 / f64::from(ts)),
        _ => match (acc.tkhd_duration, movie_timescale) {
            (Some(dur), Some(ts)) if ts > 0 => Some(dur as f64 / f64::from(ts)),
            _ => None,
        },
    };

    let track_id = acc
        .track_id
        .unwrap_or_else(|| (manifest.video_tracks.len() + manifest.audio_tracks.len() + 1) as u32);

    match acc.handler_type.as_ref() {
        Some(b"vide") => {
            manifest.video_tracks.push(VideoTrackInfo {
                track_id,
                codec: acc.codec,
                width: acc.width,
                height: acc.height,
                duration_secs,
                language: acc.language,
            });
        }
        Some(b"soun") => {
            let symphonia_handoff_ready = !matches!(acc.codec.as_deref(), Some("enca"));
            manifest.audio_tracks.push(VideoAudioTrackInfo {
                track_id,
                codec: acc.codec,
                sample_rate_hz: acc.sample_rate_hz,
                channels: acc.channels,
                duration_secs,
                language: acc.language,
                symphonia_handoff_ready,
            });
        }
        Some(b"subt" | b"text" | b"sbtl") => {
            manifest.captions.push(VideoCaptionTrack {
                kind: "subtitles".to_owned(),
                srclang: acc.language,
                label: acc.codec,
                src: None,
                extracted_text: None,
                untrusted_source: true,
            });
        }
        _ => {
            // Infer from codec FourCC if handler box was omitted.
            if let Some(codec) = acc.codec.as_deref() {
                if matches!(
                    codec,
                    "avc1" | "avc3" | "hev1" | "hvc1" | "av01" | "vp08" | "vp09" | "encv"
                ) {
                    manifest.video_tracks.push(VideoTrackInfo {
                        track_id,
                        codec: acc.codec,
                        width: acc.width,
                        height: acc.height,
                        duration_secs,
                        language: acc.language,
                    });
                } else if matches!(codec, "mp4a" | "Opus" | "fLaC" | "ac-3" | "ec-3" | "enca") {
                    let symphonia_handoff_ready = codec != "enca";
                    manifest.audio_tracks.push(VideoAudioTrackInfo {
                        track_id,
                        codec: acc.codec,
                        sample_rate_hz: acc.sample_rate_hz,
                        channels: acc.channels,
                        duration_secs,
                        language: acc.language,
                        symphonia_handoff_ready,
                    });
                }
            }
        }
    }
}

fn decode_iso639_packed(packed: u16) -> Option<String> {
    let c1 = ((packed >> 10) & 0x1F) as u8;
    let c2 = ((packed >> 5) & 0x1F) as u8;
    let c3 = (packed & 0x1F) as u8;
    if c1 == 0 || c2 == 0 || c3 == 0 {
        return None;
    }
    let bytes = [
        c1.saturating_add(0x60),
        c2.saturating_add(0x60),
        c3.saturating_add(0x60),
    ];
    if bytes.iter().all(|b| b.is_ascii_lowercase()) {
        String::from_utf8(bytes.to_vec()).ok()
    } else {
        None
    }
}

// ============================================================================
// Pure-Rust EBML / WebM / Matroska Header Parser
// ============================================================================

const EBML_ID_HEADER: u32 = 0x1A45_DFA3;
const EBML_ID_DOCTYPE: u32 = 0x4282;
const EBML_ID_SEGMENT: u32 = 0x1853_8067;
const EBML_ID_INFO: u32 = 0x1549_A966;
const EBML_ID_TIMESTAMPSCALE: u32 = 0x002A_D7B1;
const EBML_ID_DURATION: u32 = 0x4489;
const EBML_ID_TRACKS: u32 = 0x1654_AE6B;
const EBML_ID_TRACK_ENTRY: u32 = 0xAE;
const EBML_ID_TRACK_NUMBER: u32 = 0xD7;
const EBML_ID_TRACK_TYPE: u32 = 0x83;
const EBML_ID_CODEC_ID: u32 = 0x86;
const EBML_ID_LANGUAGE: u32 = 0x0022_B59C;
const EBML_ID_VIDEO: u32 = 0xE0;
const EBML_ID_PIXEL_WIDTH: u32 = 0xB0;
const EBML_ID_PIXEL_HEIGHT: u32 = 0xBA;
const EBML_ID_AUDIO: u32 = 0xE1;
const EBML_ID_SAMPLING_FREQUENCY: u32 = 0xB5;
const EBML_ID_CHANNELS: u32 = 0x9F;
const EBML_ID_CONTENT_ENCODINGS: u32 = 0x6D80;
const EBML_ID_CONTENT_ENCODING: u32 = 0x6240;
const EBML_ID_CONTENT_ENCRYPTION: u32 = 0x5035;

fn parse_ebml_container(source_uri: &str, mime_hint: &str, bytes: &[u8]) -> VideoManifest {
    let initial_format = if mime_hint == "video/x-matroska" {
        VideoContainerFormat::Matroska
    } else {
        VideoContainerFormat::WebM
    };
    let initial_mime = if mime_hint.is_empty() || mime_hint == "application/octet-stream" {
        "video/webm".to_owned()
    } else {
        mime_hint.to_owned()
    };
    let mut manifest = VideoManifest::new(source_uri, initial_format, initial_mime);

    if bytes.len() < 4 || bytes[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "EBML container missing 0x1A45DFA3 magic header.".to_owned(),
            codec: None,
        });
        return manifest;
    }

    let mut elements_seen = 0usize;
    let mut offset = 0usize;
    let mut found_doctype = false;

    while offset < bytes.len() && elements_seen < MAX_CONTAINER_ELEMENTS {
        elements_seen += 1;
        let Some((id, payload, next_offset, truncated)) = read_ebml_element(bytes, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Malformed EBML element at byte offset {offset}."),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Truncated EBML element 0x{id:X} at byte offset {offset}."),
                codec: None,
            });
        }

        match id {
            EBML_ID_HEADER => {
                if let Some(doctype) = parse_ebml_header_doctype(payload, &mut elements_seen) {
                    found_doctype = true;
                    let lower = doctype.trim_matches('\0').trim().to_ascii_lowercase();
                    if lower == "webm" {
                        manifest.container_format = VideoContainerFormat::WebM;
                        manifest.mime_type = "video/webm".to_owned();
                    } else if lower == "matroska" {
                        manifest.container_format = VideoContainerFormat::Matroska;
                        manifest.mime_type = "video/x-matroska".to_owned();
                    }
                }
            }
            EBML_ID_SEGMENT => {
                parse_ebml_segment(payload, &mut manifest, &mut elements_seen, 1);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if !found_doctype {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "EBML header did not contain a valid DocType element.".to_owned(),
            codec: None,
        });
    }

    if let Some(first_video) = manifest.video_tracks.first() {
        if manifest.width.is_none() {
            manifest.width = first_video.width;
        }
        if manifest.height.is_none() {
            manifest.height = first_video.height;
        }
    }

    manifest
}

fn parse_ebml_header_doctype(data: &[u8], elements_seen: &mut usize) -> Option<String> {
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let (id, payload, next_offset, _) = read_ebml_element(data, offset)?;
        if id == EBML_ID_DOCTYPE {
            return String::from_utf8(payload.to_vec()).ok();
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    None
}

fn parse_ebml_segment(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, truncated)) = read_ebml_element(data, offset) else {
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Truncated EBML segment child 0x{id:X}."),
                codec: None,
            });
        }
        match id {
            EBML_ID_INFO => parse_ebml_info(payload, manifest, elements_seen),
            EBML_ID_TRACKS => parse_ebml_tracks(payload, manifest, elements_seen, depth + 1),
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_ebml_info(data: &[u8], manifest: &mut VideoManifest, elements_seen: &mut usize) {
    let mut timestamp_scale: u64 = 1_000_000; // default 1ms in nanoseconds
    let mut raw_duration: Option<f64> = None;
    let mut offset = 0usize;

    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_TIMESTAMPSCALE => {
                if let Some(scale) = read_ebml_uint(payload)
                    && scale > 0
                {
                    timestamp_scale = scale;
                }
            }
            EBML_ID_DURATION => {
                raw_duration = read_ebml_float(payload);
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if let Some(dur) = raw_duration
        && dur.is_finite()
        && dur >= 0.0
    {
        manifest.duration_secs = Some((dur * timestamp_scale as f64) / 1_000_000_000.0);
    }
}

fn parse_ebml_tracks(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        if id == EBML_ID_TRACK_ENTRY {
            parse_ebml_track_entry(payload, manifest, elements_seen, depth + 1);
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_ebml_track_entry(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut track_number: Option<u32> = None;
    let mut track_type: Option<u64> = None;
    let mut codec_id: Option<String> = None;
    let mut language: Option<String> = None;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut sample_rate_hz: Option<u32> = None;
    let mut channels: Option<u16> = None;
    let mut encrypted = false;

    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_TRACK_NUMBER => {
                track_number = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            EBML_ID_TRACK_TYPE => {
                track_type = read_ebml_uint(payload);
            }
            EBML_ID_CODEC_ID => {
                if let Ok(s) = String::from_utf8(payload.to_vec()) {
                    let clean = s.trim_matches('\0').trim().to_owned();
                    if !clean.is_empty() {
                        codec_id = Some(clean);
                    }
                }
            }
            EBML_ID_LANGUAGE => {
                if let Ok(s) = String::from_utf8(payload.to_vec()) {
                    let clean = s.trim_matches('\0').trim().to_owned();
                    if !clean.is_empty() {
                        language = Some(clean);
                    }
                }
            }
            EBML_ID_VIDEO => {
                let (w, h) = parse_ebml_video_settings(payload, elements_seen);
                if w.is_some() {
                    width = w;
                }
                if h.is_some() {
                    height = h;
                }
            }
            EBML_ID_AUDIO => {
                let (sr, ch) = parse_ebml_audio_settings(payload, elements_seen);
                if sr.is_some() {
                    sample_rate_hz = sr;
                }
                if ch.is_some() {
                    channels = ch;
                }
            }
            EBML_ID_CONTENT_ENCODINGS
                if ebml_has_content_encryption(payload, elements_seen, depth + 1) =>
            {
                encrypted = true;
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if encrypted {
        record_drm_diagnostic(
            manifest,
            "Detected EBML ContentEncryption DRM metadata on track.",
            codec_id.clone(),
        );
    }

    let track_id = track_number
        .unwrap_or_else(|| (manifest.video_tracks.len() + manifest.audio_tracks.len() + 1) as u32);

    match track_type {
        Some(1) => {
            manifest.video_tracks.push(VideoTrackInfo {
                track_id,
                codec: codec_id,
                width,
                height,
                duration_secs: manifest.duration_secs,
                language,
            });
        }
        Some(2) => {
            manifest.audio_tracks.push(VideoAudioTrackInfo {
                track_id,
                codec: codec_id,
                sample_rate_hz,
                channels,
                duration_secs: manifest.duration_secs,
                language,
                symphonia_handoff_ready: !encrypted,
            });
        }
        Some(17) => {
            manifest.captions.push(VideoCaptionTrack {
                kind: "subtitles".to_owned(),
                srclang: language,
                label: codec_id,
                src: None,
                extracted_text: None,
                untrusted_source: true,
            });
        }
        _ => {}
    }
}

fn parse_ebml_video_settings(data: &[u8], elements_seen: &mut usize) -> (Option<u32>, Option<u32>) {
    let mut width = None;
    let mut height = None;
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_PIXEL_WIDTH => {
                width = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            EBML_ID_PIXEL_HEIGHT => {
                height = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    (width, height)
}

fn parse_ebml_audio_settings(data: &[u8], elements_seen: &mut usize) -> (Option<u32>, Option<u16>) {
    let mut sample_rate = None;
    let mut channels = None;
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_SAMPLING_FREQUENCY => {
                sample_rate = read_ebml_float(payload)
                    .filter(|v| v.is_finite() && *v > 0.0 && *v <= u32::MAX as f64)
                    .map(|v| v.round() as u32);
            }
            EBML_ID_CHANNELS => {
                channels = read_ebml_uint(payload).and_then(|v| u16::try_from(v).ok());
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    (sample_rate, channels)
}

fn ebml_has_content_encryption(data: &[u8], elements_seen: &mut usize, depth: usize) -> bool {
    if depth > MAX_CONTAINER_DEPTH {
        return false;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        if id == EBML_ID_CONTENT_ENCRYPTION {
            return true;
        }
        if id == EBML_ID_CONTENT_ENCODING
            && ebml_has_content_encryption(payload, elements_seen, depth + 1)
        {
            return true;
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    false
}

fn read_ebml_element(data: &[u8], offset: usize) -> Option<(u32, &[u8], usize, bool)> {
    let slice = data.get(offset..)?;
    let (id, id_len) = read_ebml_id(slice)?;
    let after_id = slice.get(id_len..)?;
    let (size_opt, size_len) = read_ebml_size(after_id)?;
    let payload_start = id_len.checked_add(size_len)?;
    let remaining = slice.get(payload_start..)?;

    let (payload, truncated) = match size_opt {
        None => (remaining, false),
        Some(declared) => {
            let declared_usize = usize::try_from(declared).unwrap_or(usize::MAX);
            if declared_usize > remaining.len() {
                (remaining, true)
            } else {
                (&remaining[..declared_usize], false)
            }
        }
    };

    let next_offset = offset
        .saturating_add(payload_start)
        .saturating_add(payload.len());
    Some((id, payload, next_offset, truncated))
}

fn read_ebml_id(slice: &[u8]) -> Option<(u32, usize)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 4 || slice.len() < width {
        return None;
    }
    let mut val = 0u32;
    for &b in &slice[..width] {
        val = (val << 8) | u32::from(b);
    }
    Some((val, width))
}

fn read_ebml_size(slice: &[u8]) -> Option<(Option<u64>, usize)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 8 || slice.len() < width {
        return None;
    }
    let mask = if width == 8 {
        0u8
    } else {
        (1u8 << (8 - width)) - 1
    };
    let mut val = u64::from(first & mask);
    for &b in &slice[1..width] {
        val = (val << 8) | u64::from(b);
    }

    // All data bits set to 1 denotes an unknown/streaming size in EBML.
    let unknown_sentinel = (1u64 << (7 * width)) - 1;
    if val == unknown_sentinel {
        Some((None, width))
    } else {
        Some((Some(val), width))
    }
}

fn read_ebml_uint(payload: &[u8]) -> Option<u64> {
    if payload.is_empty() || payload.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in payload {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

fn read_ebml_float(payload: &[u8]) -> Option<f64> {
    match payload.len() {
        4 => Some(f64::from(f32::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3],
        ]))),
        8 => Some(f64::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
            payload[7],
        ])),
        _ => None,
    }
}

// ============================================================================
// Shared Helpers
// ============================================================================

fn record_drm_diagnostic(manifest: &mut VideoManifest, message: &str, codec: Option<String>) {
    manifest.diagnostics.push(VideoDiagnostic {
        code: VideoDiagnosticCode::DrmProtected,
        message: message.to_owned(),
        codec,
    });
}

fn read_be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset + 8)?;
    Some(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn fourcc_to_string(code: [u8; 4]) -> String {
    code.iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

fn clean_mime_type(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase()
}

fn infer_video_mime(uri: &str) -> String {
    let lower = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if lower.ends_with(".webm") {
        "video/webm".to_owned()
    } else if lower.ends_with(".mkv") {
        "video/x-matroska".to_owned()
    } else if lower.ends_with(".mov") {
        "video/quicktime".to_owned()
    } else {
        "video/mp4".to_owned()
    }
}

fn infer_image_mime(uri: &str) -> String {
    let lower = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png".to_owned()
    } else if lower.ends_with(".webp") {
        "image/webp".to_owned()
    } else if lower.ends_with(".gif") {
        "image/gif".to_owned()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_owned()
    } else {
        "image/jpeg".to_owned()
    }
}

fn truncate_utf8_to_max_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::{Bm25ChunkIndex, slice_markdown_into_chunks};
    use crate::slicer::Bm25Slicer;

    // ------------------------------------------------------------------------
    // Synthetic MP4 Builder Helpers
    // ------------------------------------------------------------------------

    fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let size = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(size as usize);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(fourcc);
        out.extend_from_slice(payload);
        out
    }

    fn mp4_ftyp(major: &[u8; 4]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(major);
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(b"isommp42");
        mp4_box(b"ftyp", &payload)
    }

    fn mp4_mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 100];
        payload[12..16].copy_from_slice(&timescale.to_be_bytes());
        payload[16..20].copy_from_slice(&duration.to_be_bytes());
        mp4_box(b"mvhd", &payload)
    }

    fn mp4_tkhd_v0(track_id: u32, duration: u32, width: u32, height: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 84];
        payload[12..16].copy_from_slice(&track_id.to_be_bytes());
        payload[20..24].copy_from_slice(&duration.to_be_bytes());
        payload[76..80].copy_from_slice(&(width << 16).to_be_bytes());
        payload[80..84].copy_from_slice(&(height << 16).to_be_bytes());
        mp4_box(b"tkhd", &payload)
    }

    fn mp4_mdhd_v0(timescale: u32, duration: u32, lang: [u8; 3]) -> Vec<u8> {
        let mut payload = vec![0u8; 24];
        payload[12..16].copy_from_slice(&timescale.to_be_bytes());
        payload[16..20].copy_from_slice(&duration.to_be_bytes());
        let packed: u16 = (u16::from(lang[0] - 0x60) << 10)
            | (u16::from(lang[1] - 0x60) << 5)
            | u16::from(lang[2] - 0x60);
        payload[20..22].copy_from_slice(&packed.to_be_bytes());
        mp4_box(b"mdhd", &payload)
    }

    fn mp4_hdlr(handler: &[u8; 4]) -> Vec<u8> {
        let mut payload = vec![0u8; 24];
        payload[8..12].copy_from_slice(handler);
        mp4_box(b"hdlr", &payload)
    }

    fn mp4_stsd_video(codec: &[u8; 4], width: u16, height: u16) -> Vec<u8> {
        let mut entry = vec![0u8; 32];
        entry[24..26].copy_from_slice(&width.to_be_bytes());
        entry[26..28].copy_from_slice(&height.to_be_bytes());
        let sample_box = mp4_box(codec, &entry);

        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_be_bytes()); // version/flags
        payload.extend_from_slice(&1u32.to_be_bytes()); // entry_count
        payload.extend_from_slice(&sample_box);
        mp4_box(b"stsd", &payload)
    }

    fn mp4_stsd_audio(codec: &[u8; 4], channels: u16, sample_rate: u32) -> Vec<u8> {
        let mut entry = vec![0u8; 28];
        entry[16..18].copy_from_slice(&channels.to_be_bytes());
        entry[24..28].copy_from_slice(&(sample_rate << 16).to_be_bytes());
        let sample_box = mp4_box(codec, &entry);

        let mut payload = Vec::new();
        payload.extend_from_slice(&0u32.to_be_bytes());
        payload.extend_from_slice(&1u32.to_be_bytes());
        payload.extend_from_slice(&sample_box);
        mp4_box(b"stsd", &payload)
    }

    fn build_synthetic_mp4(include_drm: bool) -> Vec<u8> {
        let video_codec = if include_drm { b"encv" } else { b"avc1" };
        let stbl_video = mp4_box(b"stbl", &mp4_stsd_video(video_codec, 1920, 1080));
        let minf_video = mp4_box(b"minf", &stbl_video);
        let mut mdia_video_body = Vec::new();
        mdia_video_body.extend_from_slice(&mp4_mdhd_v0(90_000, 900_000, *b"eng"));
        mdia_video_body.extend_from_slice(&mp4_hdlr(b"vide"));
        mdia_video_body.extend_from_slice(&minf_video);
        let mdia_video = mp4_box(b"mdia", &mdia_video_body);
        let mut trak_video_body = Vec::new();
        trak_video_body.extend_from_slice(&mp4_tkhd_v0(1, 10_000, 1920, 1080));
        trak_video_body.extend_from_slice(&mdia_video);
        let trak_video = mp4_box(b"trak", &trak_video_body);

        let stbl_audio = mp4_box(b"stbl", &mp4_stsd_audio(b"mp4a", 2, 48_000));
        let minf_audio = mp4_box(b"minf", &stbl_audio);
        let mut mdia_audio_body = Vec::new();
        mdia_audio_body.extend_from_slice(&mp4_mdhd_v0(48_000, 480_000, *b"eng"));
        mdia_audio_body.extend_from_slice(&mp4_hdlr(b"soun"));
        mdia_audio_body.extend_from_slice(&minf_audio);
        let mdia_audio = mp4_box(b"mdia", &mdia_audio_body);
        let mut trak_audio_body = Vec::new();
        trak_audio_body.extend_from_slice(&mp4_tkhd_v0(2, 10_000, 0, 0));
        trak_audio_body.extend_from_slice(&mdia_audio);
        let trak_audio = mp4_box(b"trak", &trak_audio_body);

        let mut moov_body = Vec::new();
        moov_body.extend_from_slice(&mp4_mvhd_v0(1000, 10_000));
        moov_body.extend_from_slice(&trak_video);
        moov_body.extend_from_slice(&trak_audio);
        if include_drm {
            // Widevine PSSH box inside moov.
            moov_body.extend_from_slice(&mp4_box(b"pssh", &[0u8; 24]));
        }

        let mut file = Vec::new();
        file.extend_from_slice(&mp4_ftyp(b"isom"));
        file.extend_from_slice(&mp4_box(b"moov", &moov_body));
        file
    }

    // ------------------------------------------------------------------------
    // Synthetic EBML (WebM / Matroska) Builder Helpers
    // ------------------------------------------------------------------------

    fn ebml_vint_size(len: usize) -> Vec<u8> {
        if len < 0x7F {
            vec![0x80 | (len as u8)]
        } else if len < 0x3FFF {
            let v = 0x4000u16 | (len as u16);
            v.to_be_bytes().to_vec()
        } else {
            let v = 0x20_0000u32 | (len as u32);
            v.to_be_bytes()[1..].to_vec()
        }
    }

    fn ebml_elem(id_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id_bytes);
        out.extend_from_slice(&ebml_vint_size(payload.len()));
        out.extend_from_slice(payload);
        out
    }

    fn build_synthetic_ebml(doctype: &str, encrypted: bool) -> Vec<u8> {
        let ebml_header = ebml_elem(
            &[0x1A, 0x45, 0xDF, 0xA3],
            &ebml_elem(&[0x42, 0x82], doctype.as_bytes()),
        );

        let mut info_body = Vec::new();
        info_body.extend_from_slice(&ebml_elem(&[0x2A, 0xD7, 0xB1], &1_000_000u32.to_be_bytes()));
        info_body.extend_from_slice(&ebml_elem(&[0x44, 0x89], &12_500.0f64.to_be_bytes()));
        let info = ebml_elem(&[0x15, 0x49, 0xA9, 0x66], &info_body);

        let mut video_settings = Vec::new();
        video_settings.extend_from_slice(&ebml_elem(&[0xB0], &1280u16.to_be_bytes()));
        video_settings.extend_from_slice(&ebml_elem(&[0xBA], &720u16.to_be_bytes()));

        let mut video_track_body = Vec::new();
        video_track_body.extend_from_slice(&ebml_elem(&[0xD7], &[1]));
        video_track_body.extend_from_slice(&ebml_elem(&[0x83], &[1])); // video
        video_track_body.extend_from_slice(&ebml_elem(&[0x86], b"V_VP9"));
        video_track_body.extend_from_slice(&ebml_elem(&[0x22, 0xB5, 0x9C], b"eng"));
        video_track_body.extend_from_slice(&ebml_elem(&[0xE0], &video_settings));
        if encrypted {
            let enc = ebml_elem(&[0x50, 0x35], &[0x05]);
            let encoding = ebml_elem(&[0x62, 0x40], &enc);
            video_track_body.extend_from_slice(&ebml_elem(&[0x6D, 0x80], &encoding));
        }
        let video_track = ebml_elem(&[0xAE], &video_track_body);

        let mut audio_settings = Vec::new();
        audio_settings.extend_from_slice(&ebml_elem(&[0xB5], &48_000.0f32.to_be_bytes()));
        audio_settings.extend_from_slice(&ebml_elem(&[0x9F], &[2]));

        let mut audio_track_body = Vec::new();
        audio_track_body.extend_from_slice(&ebml_elem(&[0xD7], &[2]));
        audio_track_body.extend_from_slice(&ebml_elem(&[0x83], &[2])); // audio
        audio_track_body.extend_from_slice(&ebml_elem(&[0x86], b"A_OPUS"));
        audio_track_body.extend_from_slice(&ebml_elem(&[0xE1], &audio_settings));
        let audio_track = ebml_elem(&[0xAE], &audio_track_body);

        let mut tracks_body = Vec::new();
        tracks_body.extend_from_slice(&video_track);
        tracks_body.extend_from_slice(&audio_track);
        let tracks = ebml_elem(&[0x16, 0x54, 0xAE, 0x6B], &tracks_body);

        let mut segment_body = Vec::new();
        segment_body.extend_from_slice(&info);
        segment_body.extend_from_slice(&tracks);
        let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &segment_body);

        let mut out = Vec::new();
        out.extend_from_slice(&ebml_header);
        out.extend_from_slice(&segment);
        out
    }

    // ------------------------------------------------------------------------
    // Unit Tests
    // ------------------------------------------------------------------------

    #[test]
    fn extracts_html_video_with_poster_sources_and_tracks() {
        let html = r#"<html><body>
            <h1>Architecture Walkthrough</h1>
            <video poster="https://cdn.example.org/poster.jpg" width="1280" height="720">
              <source src="https://cdn.example.org/walkthrough.webm" type="video/webm" />
              <source src="https://cdn.example.org/walkthrough.mp4" type="video/mp4" />
              <track kind="captions" srclang="en" label="English CC" src="https://cdn.example.org/en.vtt" />
              <track kind="subtitles" srclang="fr" label="French" src="https://cdn.example.org/fr.vtt" />
            </video>
        </body></html>"#;

        let normalizer = VideoNormalizer::new();
        let manifests = normalizer
            .normalize_html("https://docs.example.org/video", html)
            .expect("html video extraction should succeed");

        assert_eq!(manifests.len(), 1);
        let manifest = &manifests[0];
        assert_eq!(
            manifest.container_format,
            VideoContainerFormat::HtmlEmbedded
        );
        assert_eq!(
            manifest.source_uri,
            "https://cdn.example.org/walkthrough.webm"
        );
        assert_eq!(manifest.mime_type, "video/webm");
        assert_eq!(manifest.width, Some(1280));
        assert_eq!(manifest.height, Some(720));
        assert_eq!(
            manifest.poster_uri.as_deref(),
            Some("https://cdn.example.org/poster.jpg")
        );
        assert_eq!(manifest.sources.len(), 2);
        assert_eq!(
            manifest.sources[1].src,
            "https://cdn.example.org/walkthrough.mp4"
        );
        assert_eq!(manifest.captions.len(), 2);
        assert_eq!(manifest.captions[0].kind, "captions");
        assert_eq!(manifest.captions[0].srclang.as_deref(), Some("en"));
        assert_eq!(manifest.captions[0].label.as_deref(), Some("English CC"));
        assert!(manifest.captions[0].untrusted_source);
        assert!(manifest.untrusted_source);
        assert_eq!(manifest.provenance, UNTRUSTED_VIDEO_PROVENANCE);

        // MetadataOnlyKeyframeExtractor preserves poster and emits RawFrameDecodingDisabled.
        assert_eq!(manifest.keyframes.len(), 1);
        assert!(manifest.keyframes[0].is_poster);
        assert_eq!(
            manifest.keyframes[0].path.as_deref(),
            Some("https://cdn.example.org/poster.jpg")
        );
        assert!(
            manifest
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
        );
    }

    #[test]
    fn parses_synthetic_mp4_header_and_drm_pssh_encv_diagnostics() {
        let normalizer = VideoNormalizer::new();

        // 1. Clean MP4 with H.264 video + AAC audio.
        let clean_mp4 = build_synthetic_mp4(false);
        let manifest = normalizer
            .normalize_container_bytes("file:///demo.mp4", Some("video/mp4"), &clean_mp4)
            .expect("synthetic MP4 should parse");

        assert_eq!(manifest.container_format, VideoContainerFormat::Mp4);
        assert_eq!(manifest.width, Some(1920));
        assert_eq!(manifest.height, Some(1080));
        assert!((manifest.duration_secs.unwrap() - 10.0).abs() < 1e-6);
        assert_eq!(manifest.video_tracks.len(), 1);
        assert_eq!(manifest.video_tracks[0].codec.as_deref(), Some("avc1"));
        assert_eq!(manifest.video_tracks[0].language.as_deref(), Some("eng"));
        assert_eq!(manifest.audio_tracks.len(), 1);
        assert_eq!(manifest.audio_tracks[0].codec.as_deref(), Some("mp4a"));
        assert_eq!(manifest.audio_tracks[0].channels, Some(2));
        assert_eq!(manifest.audio_tracks[0].sample_rate_hz, Some(48_000));
        assert!(manifest.audio_tracks[0].symphonia_handoff_ready);
        assert!(!manifest.is_drm_protected());
        assert!(manifest.untrusted_source);

        // 2. DRM-protected MP4 with encv sample entry + pssh box.
        let drm_mp4 = build_synthetic_mp4(true);
        let drm_manifest = normalizer
            .normalize_container_bytes("file:///drm.mp4", Some("video/mp4"), &drm_mp4)
            .expect("DRM MP4 should produce structured manifest without panicking");

        assert!(drm_manifest.is_drm_protected());
        let drm_diags: Vec<_> = drm_manifest
            .diagnostics
            .iter()
            .filter(|d| d.code == VideoDiagnosticCode::DrmProtected)
            .collect();
        assert!(
            drm_diags.len() >= 2,
            "expected both encv and pssh DRM diagnostics, got: {drm_diags:?}"
        );
        assert!(
            drm_manifest
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
        );
    }

    #[test]
    fn parses_synthetic_webm_and_matroska_ebml_headers() {
        let normalizer = VideoNormalizer::new();

        let webm_bytes = build_synthetic_ebml("webm", false);
        let webm = normalizer
            .normalize_container_bytes("file:///clip.webm", None, &webm_bytes)
            .expect("synthetic WebM should parse");

        assert_eq!(webm.container_format, VideoContainerFormat::WebM);
        assert_eq!(webm.mime_type, "video/webm");
        assert_eq!(webm.width, Some(1280));
        assert_eq!(webm.height, Some(720));
        assert!((webm.duration_secs.unwrap() - 12.5).abs() < 1e-6);
        assert_eq!(webm.video_tracks.len(), 1);
        assert_eq!(webm.video_tracks[0].codec.as_deref(), Some("V_VP9"));
        assert_eq!(webm.video_tracks[0].language.as_deref(), Some("eng"));
        assert_eq!(webm.audio_tracks.len(), 1);
        assert_eq!(webm.audio_tracks[0].codec.as_deref(), Some("A_OPUS"));
        assert_eq!(webm.audio_tracks[0].sample_rate_hz, Some(48_000));
        assert_eq!(webm.audio_tracks[0].channels, Some(2));
        assert!(webm.audio_tracks[0].symphonia_handoff_ready);
        assert!(!webm.is_drm_protected());

        let mkv_bytes = build_synthetic_ebml("matroska", true);
        let mkv = normalizer
            .normalize_container_bytes("file:///movie.mkv", None, &mkv_bytes)
            .expect("synthetic Matroska should parse");

        assert_eq!(mkv.container_format, VideoContainerFormat::Matroska);
        assert_eq!(mkv.mime_type, "video/x-matroska");
        assert!(mkv.is_drm_protected());
    }

    #[test]
    fn handles_malformed_truncated_and_oversized_inputs_without_panicking() {
        let limits = VideoExtractionLimits::new().with_max_file_bytes(64);
        let normalizer = VideoNormalizer::new().with_limits(limits);

        // 1. Empty input.
        let empty = normalizer
            .normalize_container_bytes("file:///empty.mp4", Some("video/mp4"), &[])
            .expect("empty input must not error or panic");
        assert!(
            empty
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
        );

        // 2. Truncated MP4 with impossible box size (size = 4 < 8) and truncated header.
        let bad_mp4 = [0x00, 0x00, 0x00, 0x04, b'f', b't', b'y', b'p'];
        let parsed_bad = normalizer
            .normalize_container_bytes("file:///bad.mp4", Some("video/mp4"), &bad_mp4)
            .expect("malformed MP4 must not panic");
        assert!(
            parsed_bad
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
        );

        // 3. Truncated EBML header with invalid zero-byte VINT.
        let bad_ebml = [0x1A, 0x45, 0xDF, 0xA3, 0x00, 0xFF, 0xFF];
        let parsed_ebml = normalizer
            .normalize_container_bytes("file:///bad.webm", Some("video/webm"), &bad_ebml)
            .expect("malformed EBML must not panic");
        assert!(
            parsed_ebml
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
        );

        // 4. Oversized container triggers SizeLimitExceeded.
        let oversized = vec![0u8; 128];
        let over = normalizer
            .normalize_container_bytes("file:///huge.mp4", Some("video/mp4"), &oversized)
            .expect("oversized container must return structured diagnostic");
        assert!(
            over.diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::SizeLimitExceeded)
        );
    }

    #[test]
    fn extracts_webvtt_and_srt_captions_for_bm25_indexing() {
        let webvtt = "\u{FEFF}WEBVTT - Pure Rust Browser Demo\nKind: captions\n\n\
            NOTE This comment block must be skipped.\n\n\
            intro-cue\n\
            00:00:01.000 --> 00:00:04.500 align:start\n\
            <v Alice>Welcome to the <b>Pure-Rust</b> taint firewall demo &amp; walkthrough.</v>\n\n\
            00:00:05.000 --> 00:00:08.000\n\
            Zero C++ dependencies <00:00:06.000>verified with cargo-deny.\n";

        let vtt_text = extract_caption_text(webvtt);
        assert_eq!(
            vtt_text,
            "Welcome to the Pure-Rust taint firewall demo & walkthrough.\nZero C++ dependencies verified with cargo-deny."
        );

        let srt = "1\r\n00:00:01,200 --> 00:00:03,800\r\n<i>First subtitle line</i>\r\n\r\n\
            2\r\n00:00:04,000 --> 00:00:07,500\r\n{\\an8}Merkle semantic diffing reduces tokens.\r\n";

        let srt_text = extract_caption_text(srt);
        assert_eq!(
            srt_text,
            "First subtitle line\nMerkle semantic diffing reduces tokens."
        );

        // Verify caption text integrates cleanly with VideoNormalizer + Bm25ChunkIndex + Bm25Slicer.
        let normalizer = VideoNormalizer::new()
            .with_limits(VideoExtractionLimits::new().with_max_caption_bytes(1024));
        let mut track = VideoCaptionTrack {
            kind: "captions".to_owned(),
            srclang: Some("en".to_owned()),
            label: Some("English".to_owned()),
            src: Some("https://cdn.example.org/demo.vtt".to_owned()),
            extracted_text: None,
            untrusted_source: true,
        };
        let diags = normalizer.parse_caption_track(&mut track, webvtt);
        assert!(diags.is_empty());
        assert!(
            track
                .extracted_text
                .as_deref()
                .unwrap()
                .contains("taint firewall")
        );

        let mut manifest = VideoManifest::new(
            "https://cdn.example.org/demo.mp4",
            VideoContainerFormat::Mp4,
            "video/mp4",
        );
        manifest.captions.push(track);
        let searchable = manifest.searchable_text();

        let chunks = slice_markdown_into_chunks(&manifest.source_uri, &searchable, 64);
        let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
        index
            .index_chunks(&chunks)
            .expect("caption chunks should index");
        let hits = index
            .search("taint firewall", 3)
            .expect("bm25 search should succeed");
        assert!(!hits.is_empty());
        assert!(hits[0].content.contains("taint firewall"));

        let sliced = Bm25Slicer::new().slice(&searchable, "cargo deny", 512);
        assert!(!sliced.is_empty());
        assert!(sliced[0].content.contains("cargo-deny"));
    }

    #[test]
    fn custom_mock_keyframe_extractor_plugin_integrates_cleanly() {
        struct MockKeyframeExtractor;

        impl VideoKeyframeExtractor for MockKeyframeExtractor {
            fn extract_keyframes(
                &self,
                input: &[u8],
                manifest: &VideoManifest,
            ) -> Result<(Vec<VideoKeyframe>, Vec<VideoDiagnostic>), NormalizerError> {
                let dur = manifest.duration_secs.unwrap_or(10.0);
                let frames = vec![
                    VideoKeyframe {
                        timestamp_secs: 0.0,
                        path: Some("video/frame_0001.png".to_owned()),
                        mime_type: "image/png".to_owned(),
                        width: manifest.width,
                        height: manifest.height,
                        description: Some(format!("sampled from {} bytes", input.len())),
                        is_poster: false,
                    },
                    VideoKeyframe {
                        timestamp_secs: dur / 2.0,
                        path: Some("video/frame_0002.png".to_owned()),
                        mime_type: "image/png".to_owned(),
                        width: manifest.width,
                        height: manifest.height,
                        description: Some("midpoint keyframe".to_owned()),
                        is_poster: false,
                    },
                ];
                Ok((frames, Vec::new()))
            }
        }

        let normalizer =
            VideoNormalizer::new().with_keyframe_extractor(Box::new(MockKeyframeExtractor));
        let mp4 = build_synthetic_mp4(false);
        let manifest = normalizer
            .normalize_container_bytes("file:///plugin_demo.mp4", Some("video/mp4"), &mp4)
            .expect("mock plugin should succeed");

        assert_eq!(manifest.keyframes.len(), 2);
        assert_eq!(
            manifest.keyframes[0].path.as_deref(),
            Some("video/frame_0001.png")
        );
        assert!((manifest.keyframes[1].timestamp_secs - 5.0).abs() < 1e-6);
        assert!(
            !manifest
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
        );

        // Verify JSON serialization round-trip and Layer 1 entry conversion.
        let json = serde_json::to_string_pretty(&manifest).expect("manifest should serialize");
        let parsed: VideoManifest =
            serde_json::from_str(&json).expect("manifest should deserialize");
        assert_eq!(parsed, manifest);

        let entry = manifest.to_manifest_entry("vid_1");
        assert_eq!(entry.keyframes.len(), 2);
        assert_eq!(entry.keyframes[0], "video/frame_0001.png");
    }
}
