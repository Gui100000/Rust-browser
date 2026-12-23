use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{DomDocument, DomNodeData, DomNodeId};

use super::super::helpers::{clean_mime_type, infer_video_mime};
use super::super::{
    VideoCaptionTrack, VideoContainerFormat, VideoExtractionLimits, VideoManifest,
    VideoSourceCandidate,
};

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
