use super::super::ebml::parse_ebml_container;
use super::super::helpers::{clean_mime_type, infer_video_mime};
use super::super::mp4::parse_mp4_container;
use super::super::{
    VideoContainerFormat, VideoDiagnostic, VideoDiagnosticCode, VideoExtractionLimits,
    VideoManifest,
};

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

pub(super) fn infer_audio_track_mime(codec: Option<&str>, fallback_container_mime: &str) -> String {
    match codec.map(str::to_ascii_lowercase).as_deref() {
        Some("mp4a" | "a_aac" | "aac") => "audio/aac".to_owned(),
        Some("a_opus" | "opus") => "audio/opus".to_owned(),
        Some("a_vorbis" | "vorbis") => "audio/ogg".to_owned(),
        Some("a_flac" | "flac") => "audio/flac".to_owned(),
        Some("mp3" | "a_mpeg/l3") => "audio/mpeg".to_owned(),
        _ => match fallback_container_mime {
            "video/mp4" | "video/quicktime" | "video/x-m4v" => "audio/mp4".to_owned(),
            "video/webm" => "audio/webm".to_owned(),
            "video/x-matroska" => "audio/x-matroska".to_owned(),
            _ => "audio/octet-stream".to_owned(),
        },
    }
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
