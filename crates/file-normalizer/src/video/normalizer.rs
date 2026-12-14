use std::fmt;

use browser_core::TrustLevel;
use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{DomDocument, DomNodeData, DomNodeId};

use crate::audio::DecodedAudioInfo;
#[cfg(feature = "media")]
use crate::audio::{AudioDecodeLimits, SymphoniaAudioDecoder};
use crate::normalizer::NormalizerError;

use super::ebml::parse_ebml_container;
use super::helpers::{
    clean_mime_type, infer_image_mime, infer_video_mime, truncate_utf8_to_max_bytes,
};
use super::mp4::parse_mp4_container;
use super::{
    UNTRUSTED_VIDEO_PROVENANCE, VideoCaptionTrack, VideoContainerFormat, VideoDiagnostic,
    VideoDiagnosticCode, VideoExtractionLimits, VideoKeyframe, VideoManifest, VideoSourceCandidate,
};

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

fn infer_audio_track_mime(codec: Option<&str>, fallback_container_mime: &str) -> String {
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
