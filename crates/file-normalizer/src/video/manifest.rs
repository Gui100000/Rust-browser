use serde::{Deserialize, Serialize};

use crate::bundle::VideoManifestEntry;

use super::{
    DEFAULT_MAX_CAPTION_BYTES, DEFAULT_MAX_POSTER_BYTES, DEFAULT_MAX_VIDEO_FILE_BYTES,
    UNTRUSTED_VIDEO_PROVENANCE,
};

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

impl VideoDiagnosticCode {
    /// Returns a stable snake_case identifier for this diagnostic code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RawFrameDecodingDisabled => "raw_frame_decoding_disabled",
            Self::UnsupportedCodec => "unsupported_codec",
            Self::DrmProtected => "drm_protected",
            Self::MalformedContainer => "malformed_container",
            Self::SizeLimitExceeded => "size_limit_exceeded",
        }
    }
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
    /// Sampled keyframes and poster references produced by [`super::VideoKeyframeExtractor`].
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

        if !self.diagnostics.is_empty() {
            out.push_str("\n## Diagnostics\n\n");
            for diag in &self.diagnostics {
                out.push_str("- ");
                out.push_str(diag.code.as_str());
                if let Some(codec) = &diag.codec {
                    out.push_str(" (");
                    out.push_str(codec);
                    out.push(')');
                }
                out.push_str(": ");
                out.push_str(&diag.message);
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
            diagnostics: self.diagnostics.clone(),
        }
    }
}
