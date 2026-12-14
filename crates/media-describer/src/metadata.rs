use serde::{Deserialize, Serialize};

/// Supported media modalities for accessibility and AI grounding descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// Still raster or vector image asset.
    Image,
    /// Motion video asset (with or without audio tracks).
    Video,
    /// Audio-only media asset.
    Audio,
}

/// Extracted metadata for a media asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaMetadata {
    /// Source URI identifying the media asset.
    pub uri: String,
    /// Modality classification of the media asset.
    pub kind: MediaKind,
    /// MIME media type (for example, `image/png` or `video/mp4`).
    pub mime_type: String,
    /// Intrinsic pixel width, if known and applicable.
    pub width: Option<u32>,
    /// Intrinsic pixel height, if known and applicable.
    pub height: Option<u32>,
    /// Playback duration in milliseconds, if known and applicable.
    pub duration_ms: Option<u64>,
    /// Author-supplied alternative text (`alt` attribute), if present.
    pub alt_text: Option<String>,
}

/// Structured description returned by a [`crate::MediaDescriber`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MediaDescription {
    /// Human- and agent-readable summary describing the media asset.
    pub summary: String,
    /// Optional text extracted via OCR from visual media.
    pub ocr_text: Option<String>,
    /// Confidence score for the description in the range `0.0..=1.0`.
    pub confidence: f32,
}
