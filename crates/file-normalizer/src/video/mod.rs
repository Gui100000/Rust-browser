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

mod ebml;
mod helpers;
mod manifest;
mod mp4;
mod normalizer;

#[cfg(test)]
mod tests;

pub use self::manifest::{
    VideoAudioTrackInfo, VideoCaptionTrack, VideoContainerFormat, VideoDiagnostic,
    VideoDiagnosticCode, VideoExtractionLimits, VideoKeyframe, VideoManifest, VideoSourceCandidate,
    VideoTrackInfo,
};
pub use self::normalizer::{
    MetadataOnlyKeyframeExtractor, VideoKeyframeExtractor, VideoNormalizer, extract_caption_text,
    extract_html_videos, extract_html_videos_from_dom, inspect_video_container,
};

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
