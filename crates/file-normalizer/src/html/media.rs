//! Private media element (`<img>`, `<video>`, `<audio>`) Markdown rendering and manifest
//! extraction helpers for [`super::HtmlNormalizer`].

use web_engine::{DomDocument, DomNodeData, DomNodeId, ElementData};

use crate::bundle::{
    AudioManifestEntry, ImageManifestEntry, MediaManifestEntry, VideoManifestEntry,
};
use crate::normalizer::{escape_markdown_destination, escape_markdown_label};

use super::extract::{infer_media_mime, push_block_break};
use super::walk::ExtractContext;

pub(super) fn handle_img_element(
    el: &ElementData,
    active_anchors: usize,
    active_headings: usize,
    ctx: &mut ExtractContext,
) {
    if (ctx.include_markdown || ctx.include_media_manifests || ctx.manifests.is_some())
        && let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty())
    {
        let alt = el
            .attr("alt")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if ctx.include_markdown {
            let safe_alt = alt
                .as_deref()
                .map(escape_markdown_label)
                .unwrap_or_default();
            let safe_src = escape_markdown_destination(src);
            if active_anchors > 0 || active_headings > 0 {
                if !ctx.markdown.is_empty()
                    && !ctx.markdown.ends_with('\n')
                    && !ctx.markdown.ends_with(' ')
                    && !ctx.markdown.ends_with('[')
                {
                    ctx.markdown.push(' ');
                }
                ctx.markdown.push_str(&format!("![{safe_alt}]({safe_src})"));
            } else {
                push_block_break(&mut ctx.markdown);
                ctx.markdown
                    .push_str(&format!("![{safe_alt}]({safe_src})\n\n"));
            }
            ctx.pending_prose_space = false;
        }
        if ctx.include_media_manifests || ctx.manifests.is_some() {
            let mime_type = infer_media_mime(src, "image/png");
            if let Some(manifests) = &mut ctx.manifests {
                let width = el.attr("width").and_then(|v| v.parse::<u32>().ok());
                let height = el.attr("height").and_then(|v| v.parse::<u32>().ok());
                let id = format!("img_{}", manifests.images.len() + 1);
                manifests.images.push(ImageManifestEntry {
                    id,
                    uri: src.to_owned(),
                    local_path: None,
                    mime_type: mime_type.clone(),
                    width,
                    height,
                    alt_text: alt.clone(),
                    ocr_text: None,
                });
            }
            if ctx.include_media_manifests {
                ctx.images.push(MediaManifestEntry {
                    uri: src.to_owned(),
                    mime_type,
                    alt_text: alt,
                });
            }
        }
    }
}

pub(super) fn handle_video_element(
    doc: &DomDocument,
    children: &[DomNodeId],
    el: &ElementData,
    ctx: &mut ExtractContext,
) {
    if !(ctx.include_media_manifests || ctx.manifests.is_some()) {
        return;
    }

    let poster = el.attr("poster").map(str::to_owned);
    let sources = collect_media_sources(doc, children, el, "video/mp4");
    for (src, mime) in sources {
        if let Some(manifests) = &mut ctx.manifests {
            let id = format!("vid_{}", manifests.videos.len() + 1);
            let keyframes = poster.iter().cloned().collect();
            manifests.videos.push(VideoManifestEntry {
                id,
                uri: src.clone(),
                local_path: None,
                mime_type: mime.clone(),
                poster: poster.clone(),
                duration_secs: None,
                keyframes,
                diagnostics: Vec::new(),
            });
        }
        if ctx.include_media_manifests {
            ctx.videos.push(MediaManifestEntry {
                uri: src,
                mime_type: mime,
                alt_text: poster.clone(),
            });
        }
    }
}

pub(super) fn handle_audio_element(
    doc: &DomDocument,
    children: &[DomNodeId],
    el: &ElementData,
    ctx: &mut ExtractContext,
) {
    if !(ctx.include_media_manifests || ctx.manifests.is_some()) {
        return;
    }

    let title = el
        .attr("title")
        .or_else(|| el.attr("aria-label"))
        .map(str::to_owned);
    let sources = collect_media_sources(doc, children, el, "audio/mpeg");
    for (src, mime) in sources {
        if let Some(manifests) = &mut ctx.manifests {
            let id = format!("aud_{}", manifests.audios.len() + 1);
            manifests.audios.push(AudioManifestEntry {
                id,
                uri: src.clone(),
                local_path: None,
                mime_type: mime.clone(),
                duration_secs: None,
                title: title.clone(),
            });
        }
        if ctx.include_media_manifests {
            ctx.audios.push(MediaManifestEntry {
                uri: src,
                mime_type: mime,
                alt_text: title.clone(),
            });
        }
    }
}

fn collect_media_sources(
    doc: &DomDocument,
    children: &[DomNodeId],
    el: &ElementData,
    default_mime: &str,
) -> Vec<(String, String)> {
    let mut sources = Vec::new();
    if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty()) {
        sources.push((
            src.to_owned(),
            el.attr("type")
                .map(str::to_owned)
                .unwrap_or_else(|| infer_media_mime(src, default_mime)),
        ));
    }
    for &c in children {
        if let Some(DomNodeData::Element(child_el)) = doc.node(c).map(|n| &n.data)
            && child_el.tag_name == "source"
            && let Some(src) = child_el.attr("src").filter(|s| !s.trim().is_empty())
        {
            sources.push((
                src.to_owned(),
                child_el
                    .attr("type")
                    .map(str::to_owned)
                    .unwrap_or_else(|| infer_media_mime(src, default_mime)),
            ));
        }
    }
    sources
}
