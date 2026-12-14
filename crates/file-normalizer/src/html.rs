//! Pure-Rust HTML-to-4-channel normalizer with 100% code indentation & whitespace preservation.
//!
//! Inspects not only `<pre>` and `<code>` tags, but also CSS computed styles (`white-space: pre`,
//! `pre-wrap`, `break-spaces`, monospace `font-family`) and modern code-editor DOM patterns
//! (GitHub code views, Monaco, CodeMirror, Google Colab / Jupyter) so code blocks never lose
//! leading/trailing spaces, tabs, or line breaks.

use browser_core::{DEFAULT_RIGHTS_USER_AGENT, RightsMetadata, TrustLevel};
use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{
    DomDocument, DomNodeData, DomNodeId, ElementData, compute_layout,
    extract_semantic_graph_from_dom,
};

use crate::bundle::{
    AudioManifestEntry, CodeBlock, CodeSourceStyle, FourChannelBundle, FourChannelManifests,
    ImageManifestEntry, MediaManifestEntry, NormalizedBundle, RawChannel, VideoManifestEntry,
};
use crate::normalizer::{
    DocumentNormalizer, FenceDelimiter, NormalizationHeaders, NormalizationInput, NormalizerError,
    compute_backtick_fence, format_inline_code_span, is_closing_fence, parse_opening_fence,
    sanitize_fence_lang, validate_source_uri,
};

/// Pure-Rust HTML document normalizer producing a 4-channel bundle and preserving 100%
/// code indentation across `<pre>`, `<code>`, CSS `white-space`, and modern web editors.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     CodeSourceStyle, DocumentNormalizer, HtmlNormalizer, NormalizationInput,
/// };
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/docs".to_owned(),
///     mime_type: "text/html".to_owned(),
///     content: "<html><body><h1>Demo</h1><pre><code class=\"language-python\">def f():\n    return 1</code></pre></body></html>".to_owned(),
/// };
///
/// let bundle = HtmlNormalizer
///     .normalize(&input)
///     .expect("HTML should normalize");
///
/// assert!(bundle.markdown.contains("# Demo"));
/// assert_eq!(bundle.code_blocks.len(), 1);
/// assert_eq!(bundle.code_blocks[0].source_style, CodeSourceStyle::PreTag);
/// assert_eq!(bundle.code_blocks[0].content, "def f():\n    return 1");
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct HtmlNormalizer;

impl HtmlNormalizer {
    /// Normalizes an HTML [`NormalizationInput`] into a rich [`FourChannelBundle`].
    pub fn normalize_four_channel(
        &self,
        input: &NormalizationInput,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        self.normalize_four_channel_with_provenance(validated_uri, &input.mime_type, &input.content)
    }

    /// Normalizes an HTML [`NormalizationInput`] along with captured HTTP response headers
    /// (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`) into a rich [`FourChannelBundle`].
    pub fn normalize_four_channel_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, manifests) = self.normalize_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            true,
            Some(response_headers),
        )?;
        Ok(FourChannelBundle {
            bundle,
            manifests: manifests.unwrap_or_default(),
        })
    }

    pub(crate) fn normalize_four_channel_with_provenance(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let (bundle, manifests) =
            self.normalize_internal(provenance, mime_type, content, true, None)?;
        Ok(FourChannelBundle {
            bundle,
            manifests: manifests.unwrap_or_default(),
        })
    }

    /// Extracts rich [`crate::video::VideoManifest`] entries (including `src`, `<source>`,
    /// `poster`, and `<track>` subtitle metadata) from an HTML [`NormalizationInput`].
    pub fn extract_video_manifests(
        &self,
        input: &NormalizationInput,
    ) -> Result<Vec<crate::video::VideoManifest>, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        if !self.supports_mime(&input.mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(
                input.mime_type.clone(),
            ));
        }
        crate::video::VideoNormalizer::new().normalize_html(&validated_uri, &input.content)
    }

    fn normalize_internal(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
        include_manifests: bool,
        response_headers: Option<&NormalizationHeaders>,
    ) -> Result<(NormalizedBundle, Option<FourChannelManifests>), NormalizerError> {
        if !self.supports_mime(mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()));
        }

        let doc = DomDocument::parse_html(content);
        let bounds = compute_layout(&doc, 1280, 720);
        let semantic_graph = extract_semantic_graph_from_dom(&provenance, &doc, &bounds);

        // Extract `<head>` rights metadata before walking `<body>` without altering body traversal.
        let mut combined_rights = response_headers
            .map(|headers| RightsMetadata::from_http_headers(headers, DEFAULT_RIGHTS_USER_AGENT))
            .unwrap_or_default();
        let head_rights = extract_head_rights_metadata(&doc, DEFAULT_RIGHTS_USER_AGENT);
        combined_rights.merge_from(&head_rights);

        let mut ctx = ExtractContext {
            manifests: include_manifests.then(FourChannelManifests::default),
            ..ExtractContext::default()
        };
        let root_id = doc.body_or_root();
        walk_dom(&doc, root_id, &mut ctx);

        normalize_markdown_spacing_in_place(&mut ctx.markdown);

        // Omit/redact image manifest entries when `noimageai` applies.
        if combined_rights.noimageai {
            ctx.images.clear();
            if let Some(manifests) = &mut ctx.manifests {
                manifests.images.clear();
            }
        }

        let rights_metadata = (!combined_rights.is_empty()).then_some(combined_rights);

        let bundle = NormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: provenance.clone(),
            raw: RawChannel {
                source_uri: provenance,
                mime_type: mime_type.to_owned(),
                content: content.to_owned(),
            },
            markdown: ctx.markdown,
            semantic_graph,
            code_blocks: ctx.code_blocks,
            images: ctx.images,
            videos: ctx.videos,
            audios: ctx.audios,
            rights_metadata,
        };

        Ok((bundle, ctx.manifests))
    }
}

impl DocumentNormalizer for HtmlNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        let lower = mime_type
            .split(';')
            .next()
            .unwrap_or(mime_type)
            .trim()
            .to_ascii_lowercase();
        matches!(lower.as_str(), "text/html" | "application/xhtml+xml")
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, _) =
            self.normalize_internal(validated_uri, &input.mime_type, &input.content, false, None)?;
        Ok(bundle)
    }

    fn normalize_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, _) = self.normalize_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            false,
            Some(response_headers),
        )?;
        Ok(bundle)
    }
}

/// Extracts rights, TDM, copyright, and license metadata from the document `<head>` subtree
/// without altering `<body>` traversal.
fn extract_head_rights_metadata(doc: &DomDocument, user_agent: &str) -> RightsMetadata {
    let mut meta = RightsMetadata::default();

    let head_id = doc.nodes.iter().find_map(|node| match &node.data {
        DomNodeData::Element(el) if el.tag_name == "head" => Some(node.id),
        _ => None,
    });

    let Some(head_id) = head_id else {
        return meta;
    };

    let mut stack = vec![(head_id, 0usize)];
    while let Some((node_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            continue;
        }
        let Some(node) = doc.node(node_id) else {
            continue;
        };
        if let DomNodeData::Element(el) = &node.data {
            match el.tag_name.as_str() {
                "meta" => {
                    if let (Some(name), Some(content)) = (el.attr("name"), el.attr("content")) {
                        meta.apply_meta_tag(name, content, user_agent);
                    }
                }
                "link" => {
                    if let (Some(rel), Some(href)) = (el.attr("rel"), el.attr("href")) {
                        let is_license = rel
                            .split_whitespace()
                            .any(|tok| tok.eq_ignore_ascii_case("license"));
                        let trimmed_href = href.trim();
                        if is_license && !trimmed_href.is_empty() {
                            meta.license_url = Some(trimmed_href.to_owned());
                        }
                    }
                }
                _ => {}
            }
        }
        if depth < MAX_DOM_DEPTH {
            for &child in node.children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }

    meta
}

#[derive(Default)]
struct ExtractContext {
    markdown: String,
    code_blocks: Vec<CodeBlock>,
    images: Vec<MediaManifestEntry>,
    videos: Vec<MediaManifestEntry>,
    audios: Vec<MediaManifestEntry>,
    manifests: Option<FourChannelManifests>,
}

fn walk_dom(doc: &DomDocument, root_id: DomNodeId, ctx: &mut ExtractContext) {
    enum WalkFrame {
        Enter { node_id: DomNodeId, depth: usize },
        CloseLi,
        ClosePara,
    }

    let mut stack = vec![WalkFrame::Enter {
        node_id: root_id,
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            WalkFrame::CloseLi => {
                if !ctx.markdown.ends_with('\n') {
                    ctx.markdown.push('\n');
                }
            }
            WalkFrame::ClosePara => {
                push_block_break(&mut ctx.markdown);
            }
            WalkFrame::Enter { node_id, depth } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                let Some(node) = doc.node(node_id) else {
                    continue;
                };
                if node.computed_style.is_hidden() {
                    continue;
                }

                match &node.data {
                    DomNodeData::Document => {
                        if depth < MAX_DOM_DEPTH {
                            for &child in node.children.iter().rev() {
                                stack.push(WalkFrame::Enter {
                                    node_id: child,
                                    depth: depth + 1,
                                });
                            }
                        }
                    }
                    DomNodeData::Text(text) => {
                        let collapsed = collapse_prose(text);
                        if !collapsed.is_empty() {
                            if !ctx.markdown.is_empty()
                                && !ctx.markdown.ends_with('\n')
                                && !ctx.markdown.ends_with(' ')
                            {
                                ctx.markdown.push(' ');
                            }
                            ctx.markdown.push_str(&collapsed);
                        }
                    }
                    DomNodeData::Element(el) => {
                        if matches!(
                            el.tag_name.as_str(),
                            "script"
                                | "style"
                                | "head"
                                | "meta"
                                | "link"
                                | "noscript"
                                | "template"
                                | "title"
                        ) {
                            continue;
                        }

                        // 1. Check for code / preformatted / web-editor containers FIRST so indentation is never lost.
                        if let Some(style_kind) = detect_code_container(doc, node_id, el) {
                            let language = detect_code_language(doc, node_id, el);
                            let content = extract_preserved_code(doc, node_id, style_kind);
                            if !content.is_empty() {
                                let lang_tag = language
                                    .as_deref()
                                    .map(sanitize_fence_lang)
                                    .unwrap_or_default();
                                let fence = compute_backtick_fence(&content);
                                push_block_break(&mut ctx.markdown);
                                ctx.markdown.push_str(&fence);
                                ctx.markdown.push_str(&lang_tag);
                                ctx.markdown.push('\n');
                                ctx.markdown.push_str(&content);
                                if !content.ends_with('\n') {
                                    ctx.markdown.push('\n');
                                }
                                ctx.markdown.push_str(&fence);
                                ctx.markdown.push_str("\n\n");

                                let clean_language = if lang_tag.is_empty() {
                                    None
                                } else {
                                    Some(lang_tag)
                                };
                                ctx.code_blocks.push(CodeBlock {
                                    language: clean_language,
                                    content,
                                    indentation_preserved: true,
                                    source_style: style_kind,
                                });
                            }
                            continue;
                        }

                        // 2. Media elements (images, video, audio).
                        match el.tag_name.as_str() {
                            "img" => {
                                if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty())
                                {
                                    let alt = el
                                        .attr("alt")
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_owned);
                                    let mime_type = infer_media_mime(src, "image/png");
                                    push_block_break(&mut ctx.markdown);
                                    ctx.markdown.push_str(&format!(
                                        "![{}]({})\n\n",
                                        alt.as_deref().unwrap_or(""),
                                        src
                                    ));
                                    if let Some(manifests) = &mut ctx.manifests {
                                        let width =
                                            el.attr("width").and_then(|v| v.parse::<u32>().ok());
                                        let height =
                                            el.attr("height").and_then(|v| v.parse::<u32>().ok());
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
                                    ctx.images.push(MediaManifestEntry {
                                        uri: src.to_owned(),
                                        mime_type,
                                        alt_text: alt,
                                    });
                                }
                                continue;
                            }
                            "video" => {
                                let poster = el.attr("poster").map(str::to_owned);
                                let mut sources = Vec::new();
                                if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty())
                                {
                                    sources.push((
                                        src.to_owned(),
                                        el.attr("type")
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| infer_media_mime(src, "video/mp4")),
                                    ));
                                }
                                for &c in &node.children {
                                    if let Some(DomNodeData::Element(child_el)) =
                                        doc.node(c).map(|n| &n.data)
                                    {
                                        if child_el.tag_name == "source" {
                                            if let Some(src) = child_el
                                                .attr("src")
                                                .filter(|s| !s.trim().is_empty())
                                            {
                                                sources.push((
                                                    src.to_owned(),
                                                    child_el
                                                        .attr("type")
                                                        .map(str::to_owned)
                                                        .unwrap_or_else(|| {
                                                            infer_media_mime(src, "video/mp4")
                                                        }),
                                                ));
                                            }
                                        }
                                    }
                                }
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
                                        });
                                    }
                                    ctx.videos.push(MediaManifestEntry {
                                        uri: src,
                                        mime_type: mime,
                                        alt_text: poster.clone(),
                                    });
                                }
                                continue;
                            }
                            "audio" => {
                                let title = el
                                    .attr("title")
                                    .or_else(|| el.attr("aria-label"))
                                    .map(str::to_owned);
                                let mut sources = Vec::new();
                                if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty())
                                {
                                    sources.push((
                                        src.to_owned(),
                                        el.attr("type")
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| infer_media_mime(src, "audio/mpeg")),
                                    ));
                                }
                                for &c in &node.children {
                                    if let Some(DomNodeData::Element(child_el)) =
                                        doc.node(c).map(|n| &n.data)
                                    {
                                        if child_el.tag_name == "source" {
                                            if let Some(src) = child_el
                                                .attr("src")
                                                .filter(|s| !s.trim().is_empty())
                                            {
                                                sources.push((
                                                    src.to_owned(),
                                                    child_el
                                                        .attr("type")
                                                        .map(str::to_owned)
                                                        .unwrap_or_else(|| {
                                                            infer_media_mime(src, "audio/mpeg")
                                                        }),
                                                ));
                                            }
                                        }
                                    }
                                }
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
                                    ctx.audios.push(MediaManifestEntry {
                                        uri: src,
                                        mime_type: mime,
                                        alt_text: title.clone(),
                                    });
                                }
                                continue;
                            }
                            _ => {}
                        }

                        // 3. Inline `<code>` (short inline snippet inside prose, not a multi-line code block).
                        if el.tag_name == "code" {
                            let raw = doc.collect_text(node_id);
                            if !raw.is_empty() {
                                if !ctx.markdown.is_empty()
                                    && !ctx.markdown.ends_with('\n')
                                    && !ctx.markdown.ends_with(' ')
                                {
                                    ctx.markdown.push(' ');
                                }
                                ctx.markdown.push_str(&format_inline_code_span(&raw));
                            }
                            continue;
                        }

                        // 4. Headings, links, lists, paragraphs, and structural elements.
                        match el.tag_name.as_str() {
                            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                                let level =
                                    el.tag_name[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
                                let text = collapse_prose(&doc.collect_text(node_id));
                                if !text.is_empty() {
                                    push_block_break(&mut ctx.markdown);
                                    for _ in 0..level {
                                        ctx.markdown.push('#');
                                    }
                                    ctx.markdown.push(' ');
                                    ctx.markdown.push_str(&text);
                                    ctx.markdown.push_str("\n\n");
                                }
                            }
                            "a" => {
                                let text = collapse_prose(&doc.collect_text(node_id));
                                if let Some(href) = el.attr("href") {
                                    if !ctx.markdown.is_empty()
                                        && !ctx.markdown.ends_with('\n')
                                        && !ctx.markdown.ends_with(' ')
                                    {
                                        ctx.markdown.push(' ');
                                    }
                                    let label = if text.is_empty() { href } else { &text };
                                    ctx.markdown.push_str(&format!("[{label}]({href})"));
                                } else if !text.is_empty() {
                                    ctx.markdown.push_str(&text);
                                }
                            }
                            "li" => {
                                if !ctx.markdown.ends_with('\n') && !ctx.markdown.is_empty() {
                                    ctx.markdown.push('\n');
                                }
                                ctx.markdown.push_str("- ");
                                stack.push(WalkFrame::CloseLi);
                                if depth < MAX_DOM_DEPTH {
                                    for &child in node.children.iter().rev() {
                                        stack.push(WalkFrame::Enter {
                                            node_id: child,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                            }
                            "br" => {
                                ctx.markdown.push('\n');
                            }
                            "p" | "blockquote" | "section" | "article" | "main" | "div" | "ul"
                            | "ol" => {
                                let is_para = el.tag_name == "p" || el.tag_name == "blockquote";
                                if is_para {
                                    push_block_break(&mut ctx.markdown);
                                    if el.tag_name == "blockquote" {
                                        ctx.markdown.push_str("> ");
                                    }
                                    stack.push(WalkFrame::ClosePara);
                                }
                                if depth < MAX_DOM_DEPTH {
                                    for &child in node.children.iter().rev() {
                                        stack.push(WalkFrame::Enter {
                                            node_id: child,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                            }
                            _ => {
                                if depth < MAX_DOM_DEPTH {
                                    for &child in node.children.iter().rev() {
                                        stack.push(WalkFrame::Enter {
                                            node_id: child,
                                            depth: depth + 1,
                                        });
                                    }
                                }
                            }
                        }
                    }
                    DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
                }
            }
        }
    }
}

/// Known CSS class tokens identifying modern web code-editor containers (GitHub, Monaco,
/// CodeMirror, Google Colab, Jupyter).
const EDITOR_CONTAINER_CLASSES: &[&str] = &[
    "monaco-editor",
    "view-lines",
    "cm-content",
    "CodeMirror-code",
    "colab-code-cell",
    "jp-CodeCell",
    "react-code-lines",
    "js-file-line-container",
    "blob-wrapper",
];

/// Known CSS class tokens identifying individual lines inside web code editors.
const EDITOR_LINE_CLASSES: &[&str] = &[
    "view-line",
    "cm-line",
    "CodeMirror-line",
    "blob-code",
    "blob-code-inner",
    "js-file-line",
    "react-code-line-contents",
];

fn detect_code_container(
    doc: &DomDocument,
    node_id: DomNodeId,
    el: &ElementData,
) -> Option<CodeSourceStyle> {
    // 1. Standard `<pre>` tag.
    if el.tag_name == "pre" {
        return Some(CodeSourceStyle::PreTag);
    }

    // 2. Standalone block `<code>` containing newlines (not inline `<code>foo</code>`).
    if el.tag_name == "code" {
        let raw = doc.collect_text(node_id);
        if raw.contains('\n') {
            return Some(CodeSourceStyle::CodeTag);
        }
        return None;
    }

    // 3. Modern web code-editor DOM patterns (GitHub, Monaco, CodeMirror, Colab, Jupyter).
    if EDITOR_CONTAINER_CLASSES.iter().any(|c| el.has_class(c))
        || el.attr("data-code-editor").is_some()
        || el.attr("data-language").is_some()
    {
        return Some(CodeSourceStyle::MonospaceEditor);
    }

    // 4. CSS computed `white-space: pre | pre-wrap | break-spaces` on a block container.
    let node = doc.node(node_id)?;
    let style = &node.computed_style;
    if style.white_space.preserves_indentation()
        && matches!(el.tag_name.as_str(), "div" | "section" | "article" | "table" | "tbody")
    {
        // Only treat as a code block if it has actual text content.
        if !doc.collect_text(node_id).trim().is_empty() {
            return Some(CodeSourceStyle::CssWhiteSpacePre);
        }
    }

    // 5. Monospace font-family on a multi-line container with line-div children.
    if style.is_monospace()
        && matches!(el.tag_name.as_str(), "div" | "section" | "table")
        && has_line_structured_children(doc, node_id)
    {
        return Some(CodeSourceStyle::MonospaceEditor);
    }

    None
}

fn has_line_structured_children(doc: &DomDocument, node_id: DomNodeId) -> bool {
    let Some(node) = doc.node(node_id) else {
        return false;
    };
    let mut div_or_line_children = 0usize;
    for &c in &node.children {
        if let Some(DomNodeData::Element(el)) = doc.node(c).map(|n| &n.data) {
            if EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls))
                || matches!(el.tag_name.as_str(), "div" | "tr")
            {
                div_or_line_children += 1;
            }
        }
    }
    div_or_line_children >= 2
}

fn detect_code_language(doc: &DomDocument, node_id: DomNodeId, el: &ElementData) -> Option<String> {
    if let Some(lang) = language_from_element(el) {
        return Some(lang);
    }
    if let Some(node) = doc.node(node_id) {
        for &c in &node.children {
            if let Some(DomNodeData::Element(child_el)) = doc.node(c).map(|n| &n.data) {
                if let Some(lang) = language_from_element(child_el) {
                    return Some(lang);
                }
            }
        }
    }
    None
}

fn language_from_element(el: &ElementData) -> Option<String> {
    for attr in ["data-language", "data-lang", "data-mode-id"] {
        if let Some(v) = el.attr(attr).filter(|s| !s.trim().is_empty()) {
            return Some(v.trim().to_ascii_lowercase());
        }
    }
    for cls in el.classes() {
        for prefix in ["language-", "lang-", "highlight-source-"] {
            if let Some(lang) = cls.strip_prefix(prefix) {
                if !lang.is_empty() {
                    return Some(lang.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// Extracts code text from `node_id` preserving 100% of leading/trailing spaces, tabs,
/// blank lines, and line breaks across `<pre><code>`, CSS `white-space: pre`, and
/// nested `div`/`span` editor line structures (GitHub, Monaco, CodeMirror, Colab).
fn extract_preserved_code(
    doc: &DomDocument,
    node_id: DomNodeId,
    style_kind: CodeSourceStyle,
) -> String {
    // First check if this container holds structured line elements (e.g., `.view-line`,
    // `.cm-line`, `.blob-code`, `tr`, or child `div` lines).
    let mut editor_lines = Vec::new();
    collect_editor_lines(doc, node_id, &mut editor_lines);

    if !editor_lines.is_empty() {
        return normalize_line_endings(&editor_lines.join("\n"));
    }

    // Otherwise walk the subtree verbatim, preserving all text nodes and converting `<br>` to `\n`.
    let mut raw = String::new();
    collect_verbatim_text(doc, node_id, &mut raw);
    let normalized = normalize_line_endings(&raw);

    // Strip a single formatting newline immediately inside `<pre>\n...\n</pre>` without touching
    // any leading/trailing spaces or tabs on code lines.
    if matches!(
        style_kind,
        CodeSourceStyle::PreTag | CodeSourceStyle::CodeTag | CodeSourceStyle::CssWhiteSpacePre
    ) {
        let s = normalized.strip_prefix('\n').unwrap_or(&normalized);
        let s = s.strip_suffix('\n').unwrap_or(s);
        s.to_owned()
    } else {
        normalized
    }
}

fn collect_editor_lines(doc: &DomDocument, node_id: DomNodeId, out: &mut Vec<String>) {
    let Some(node) = doc.node(node_id) else {
        return;
    };

    // Pass 1: look for explicit editor line classes anywhere in this container's descendants.
    let mut explicit_lines = Vec::new();
    find_explicit_editor_lines(doc, node_id, &mut explicit_lines);
    if !explicit_lines.is_empty() {
        out.extend(explicit_lines);
        return;
    }

    // Pass 2: if direct children are `<div>` or `<tr>` line wrappers (common in custom
    // `white-space: pre` editors and Colab cells), extract each child as a line verbatim.
    let elem_children: Vec<DomNodeId> = node
        .children
        .iter()
        .copied()
        .filter(|&c| matches!(doc.node(c).map(|n| &n.data), Some(DomNodeData::Element(_))))
        .collect();

    if elem_children.len() >= 2
        && elem_children.iter().all(|&c| {
            matches!(
                doc.node(c).map(|n| &n.data),
                Some(DomNodeData::Element(el)) if matches!(el.tag_name.as_str(), "div" | "tr" | "p")
            )
        })
    {
        for child_id in elem_children {
            let mut line = String::new();
            collect_verbatim_text(doc, child_id, &mut line);
            // Strip only embedded newline from pretty-printed HTML wrapper between `</div>\n<div>`,
            // never spaces or tabs!
            let line = line.replace('\r', "");
            out.push(line);
        }
    }
}

fn find_explicit_editor_lines(doc: &DomDocument, root_id: DomNodeId, out: &mut Vec<String>) {
    let Some(root) = doc.node(root_id) else {
        return;
    };
    let mut stack: Vec<(DomNodeId, usize)> = root
        .children
        .iter()
        .rev()
        .map(|&child_id| (child_id, 1usize))
        .collect();

    while let Some((curr_id, depth)) = stack.pop() {
        if depth > MAX_DOM_DEPTH {
            continue;
        }
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        if let DomNodeData::Element(el) = &node.data {
            if EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls)) {
                let mut line = String::new();
                collect_verbatim_text(doc, curr_id, &mut line);
                // Convert non-breaking space `\u{00A0}` used by Monaco/CodeMirror indentation spans
                // back to regular ASCII spaces while keeping exact count & tabs intact.
                let line = line.replace('\u{00A0}', " ");
                out.push(line);
            } else if depth < MAX_DOM_DEPTH {
                for &child_id in node.children.iter().rev() {
                    stack.push((child_id, depth + 1));
                }
            }
        }
    }
}

fn collect_verbatim_text(doc: &DomDocument, root_id: DomNodeId, out: &mut String) {
    let mut stack = vec![(root_id, 0usize)];
    while let Some((curr_id, depth)) = stack.pop() {
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        match &node.data {
            DomNodeData::Text(t) => out.push_str(&t.replace('\u{00A0}', " ")),
            DomNodeData::Element(el) => {
                if el.tag_name == "br" {
                    out.push('\n');
                    continue;
                }
                if matches!(el.tag_name.as_str(), "script" | "style")
                    || el.has_class("blob-num")
                    || el.has_class("line-numbers")
                {
                    continue;
                }
                if depth < MAX_DOM_DEPTH {
                    for &c in node.children.iter().rev() {
                        stack.push((c, depth + 1));
                    }
                }
            }
            DomNodeData::Document => {
                if depth < MAX_DOM_DEPTH {
                    for &c in node.children.iter().rev() {
                        stack.push((c, depth + 1));
                    }
                }
            }
            DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
        }
    }
}

fn normalize_line_endings(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

fn collapse_prose(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn push_block_break(md: &mut String) {
    if md.is_empty() {
        return;
    }
    if md.ends_with("\n\n") {
        return;
    }
    if md.ends_with('\n') {
        md.push('\n');
    } else {
        md.push_str("\n\n");
    }
}

fn normalize_markdown_spacing_in_place(md: &mut String) {
    // Collapse 3+ consecutive blank lines outside fenced code blocks in place without
    // allocating a second String, while keeping fenced code block contents 100% untouched.
    if md.is_empty() {
        return;
    }

    enum LineAction {
        KeepVerbatim,
        SingleBlank,
        Drop,
    }

    let mut bytes = std::mem::take(md).into_bytes();
    let len = bytes.len();
    let mut read_pos = 0usize;
    let mut write_pos = 0usize;
    let mut open_fence: Option<FenceDelimiter> = None;
    let mut blank_run = 0usize;
    let mut needs_trailing_newline = false;

    while read_pos <= len {
        let line_start = read_pos;
        let has_newline = match bytes[line_start..].iter().position(|&b| b == b'\n') {
            Some(rel) => {
                read_pos = line_start + rel + 1;
                true
            }
            None => {
                read_pos = len + 1;
                false
            }
        };
        let line_end = if has_newline { read_pos - 1 } else { len };

        // Safe because `bytes` originated from a valid `String`, we only split on ASCII `\n`,
        // and `write_pos <= line_start` ensures unread slices are never overwritten.
        let action = {
            let line = std::str::from_utf8(&bytes[line_start..line_end])
                .expect("markdown slice between newlines is valid UTF-8");
            if let Some(fence) = open_fence {
                if is_closing_fence(line, fence) {
                    open_fence = None;
                    blank_run = 0;
                }
                LineAction::KeepVerbatim
            } else if let Some((fence, _)) = parse_opening_fence(line) {
                open_fence = Some(fence);
                blank_run = 0;
                LineAction::KeepVerbatim
            } else if line.trim().is_empty() {
                blank_run += 1;
                if blank_run <= 1 && write_pos > 0 {
                    LineAction::SingleBlank
                } else {
                    LineAction::Drop
                }
            } else {
                blank_run = 0;
                LineAction::KeepVerbatim
            }
        };

        match action {
            LineAction::KeepVerbatim => {
                let line_len = line_end - line_start;
                if write_pos != line_start {
                    bytes.copy_within(line_start..line_end, write_pos);
                }
                write_pos += line_len;
                if has_newline {
                    bytes[write_pos] = b'\n';
                    write_pos += 1;
                } else {
                    needs_trailing_newline = true;
                }
            }
            LineAction::SingleBlank => {
                if has_newline {
                    bytes[write_pos] = b'\n';
                    write_pos += 1;
                }
            }
            LineAction::Drop => {}
        }
    }

    bytes.truncate(write_pos);
    if needs_trailing_newline {
        bytes.push(b'\n');
    }
    while bytes.ends_with(b"\n\n") {
        bytes.pop();
    }

    *md = String::from_utf8(bytes).expect("compacted markdown remains valid UTF-8");
}

fn infer_media_mime(uri: &str, default_mime: &str) -> String {
    let lower = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png".to_owned()
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_owned()
    } else if lower.ends_with(".webp") {
        "image/webp".to_owned()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_owned()
    } else if lower.ends_with(".gif") {
        "image/gif".to_owned()
    } else if lower.ends_with(".mp4") {
        "video/mp4".to_owned()
    } else if lower.ends_with(".webm") {
        "video/webm".to_owned()
    } else if lower.ends_with(".mp3") {
        "audio/mpeg".to_owned()
    } else if lower.ends_with(".ogg") || lower.ends_with(".opus") {
        "audio/ogg".to_owned()
    } else if lower.ends_with(".wav") {
        "audio/wav".to_owned()
    } else if lower.ends_with(".flac") {
        "audio/flac".to_owned()
    } else {
        default_mime.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn html_input(html: &str) -> NormalizationInput {
        NormalizationInput {
            source_uri: "https://example.org/doc".to_owned(),
            mime_type: "text/html".to_owned(),
            content: html.to_owned(),
        }
    }

    #[test]
    fn preserves_exact_python_and_yaml_indentation_in_pre_code() {
        let html = r#"<html><body>
            <h1>Config &amp; Script</h1>
            <p>Mixed prose before code.</p>
            <pre><code class="language-python">def compute(items):
    total = 0
    for x in items:
        if x &gt; 0:
            total += x  
	return total</code></pre>
            <p>YAML configuration:</p>
            <pre><code class="lang-yaml">services:
  web:
    ports:
      - "8080:80"
    env:
      DEBUG: "true"</code></pre>
        </body></html>"#;

        let normalizer = HtmlNormalizer;
        let bundle = normalizer
            .normalize(&html_input(html))
            .expect("html should normalize");

        assert_eq!(bundle.code_blocks.len(), 2);
        assert_eq!(bundle.code_blocks[0].language.as_deref(), Some("python"));
        assert_eq!(bundle.code_blocks[0].source_style, CodeSourceStyle::PreTag);
        assert_eq!(
            bundle.code_blocks[0].content,
            "def compute(items):\n    total = 0\n    for x in items:\n        if x > 0:\n            total += x  \n\treturn total"
        );

        assert_eq!(bundle.code_blocks[1].language.as_deref(), Some("yaml"));
        assert_eq!(
            bundle.code_blocks[1].content,
            "services:\n  web:\n    ports:\n      - \"8080:80\"\n    env:\n      DEBUG: \"true\""
        );
        assert!(bundle.markdown.contains("# Config & Script"));
        assert!(bundle.markdown.contains("Mixed prose before code."));
        assert!(bundle.markdown.contains("```python\ndef compute(items):"));
        assert!(bundle.markdown.contains("```yaml\nservices:"));
    }

    #[test]
    fn preserves_indentation_in_github_monaco_codemirror_and_colab_doms() {
        // 1. GitHub-style table with line numbers and .blob-code-inner
        let github_html = r#"<html><body>
            <div class="blob-wrapper" data-language="rust">
              <table>
                <tr><td class="blob-num">1</td><td class="blob-code-inner">fn main() {</td></tr>
                <tr><td class="blob-num">2</td><td class="blob-code-inner">    if true {</td></tr>
                <tr><td class="blob-num">3</td><td class="blob-code-inner">        println!("hi");</td></tr>
                <tr><td class="blob-num">4</td><td class="blob-code-inner">    }</td></tr>
                <tr><td class="blob-num">5</td><td class="blob-code-inner">}</td></tr>
              </table>
            </div>
        </body></html>"#;

        let gh = HtmlNormalizer
            .normalize(&html_input(github_html))
            .expect("github html should normalize");
        assert_eq!(gh.code_blocks.len(), 1);
        assert_eq!(gh.code_blocks[0].source_style, CodeSourceStyle::MonospaceEditor);
        assert_eq!(gh.code_blocks[0].language.as_deref(), Some("rust"));
        assert_eq!(
            gh.code_blocks[0].content,
            "fn main() {\n    if true {\n        println!(\"hi\");\n    }\n}"
        );

        // 2. Monaco-style nested .view-lines / .view-line with nbsp indentation spans
        let monaco_html = r#"<html><body>
            <div class="monaco-editor" data-mode-id="python">
              <div class="view-lines">
                <div class="view-line"><span>class</span><span> </span><span>Node:</span></div>
                <div class="view-line"><span>&nbsp;&nbsp;&nbsp;&nbsp;def __init__(self):</span></div>
                <div class="view-line"><span>&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;self.ok = True</span></div>
              </div>
            </div>
        </body></html>"#;

        let monaco = HtmlNormalizer
            .normalize(&html_input(monaco_html))
            .expect("monaco html should normalize");
        assert_eq!(monaco.code_blocks.len(), 1);
        assert_eq!(
            monaco.code_blocks[0].content,
            "class Node:\n    def __init__(self):\n        self.ok = True"
        );

        // 3. CodeMirror 6 (.cm-content / .cm-line)
        let cm_html = r#"<html><body>
            <div class="cm-content" data-language="yaml">
              <div class="cm-line">root:</div>
              <div class="cm-line">  child:</div>
              <div class="cm-line">    - item1</div>
            </div>
        </body></html>"#;
        let cm = HtmlNormalizer
            .normalize(&html_input(cm_html))
            .expect("codemirror html should normalize");
        assert_eq!(cm.code_blocks.len(), 1);
        assert_eq!(cm.code_blocks[0].content, "root:\n  child:\n    - item1");

        // 4. Google Colab / CSS white-space: pre-wrap with monospace font
        let colab_html = r#"<html><head>
            <style>
              .custom-cell { white-space: pre-wrap; font-family: "Fira Code", monospace; }
            </style>
        </head><body>
            <div class="custom-cell"><div>for i in range(3):</div><div>    print(i)</div><div>        # nested comment</div></div>
        </body></html>"#;
        let colab = HtmlNormalizer
            .normalize(&html_input(colab_html))
            .expect("colab html should normalize");
        assert_eq!(colab.code_blocks.len(), 1);
        assert_eq!(colab.code_blocks[0].source_style, CodeSourceStyle::CssWhiteSpacePre);
        assert_eq!(
            colab.code_blocks[0].content,
            "for i in range(3):\n    print(i)\n        # nested comment"
        );
    }

    #[test]
    fn writes_four_channel_bundle_directory_with_all_manifests() {
        let html = r#"<html><body>
            <h1>Media Demo</h1>
            <img src="https://cdn.test/diagram.png" alt="Architecture" width="800" height="600" />
            <video poster="https://cdn.test/thumb.jpg">
              <source src="https://cdn.test/demo.mp4" type="video/mp4" />
            </video>
            <audio title="Podcast Episode 1">
              <source src="https://cdn.test/ep1.ogg" type="audio/ogg" />
            </audio>
        </body></html>"#;

        let fc = HtmlNormalizer
            .normalize_four_channel(&html_input(html))
            .expect("should normalize 4 channels");
        assert_eq!(fc.manifests.images.len(), 1);
        assert_eq!(fc.manifests.images[0].width, Some(800));
        assert_eq!(fc.manifests.images[0].height, Some(600));
        assert_eq!(fc.manifests.videos.len(), 1);
        assert_eq!(fc.manifests.audios.len(), 1);

        let dir = std::env::temp_dir().join(format!(
            "rust_browser_4ch_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let written = fc.write_to_dir(&dir).expect("should write 4-channel dir");

        assert!(written.content_md_path.is_file());
        assert!(written.images_manifest_path.is_file());
        assert!(written.video_manifest_path.is_file());
        assert!(written.audio_manifest_path.is_file());
        assert!(written.images_dir.is_dir());
        assert!(written.video_dir.is_dir());
        assert!(written.audio_dir.is_dir());

        let md = std::fs::read_to_string(&written.content_md_path).unwrap();
        assert!(md.contains("# Media Demo"));
        assert!(md.contains("![Architecture](https://cdn.test/diagram.png)"));

        let imgs_json = std::fs::read_to_string(&written.images_manifest_path).unwrap();
        assert!(imgs_json.contains("\"width\": 800"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dynamic_fences_prevent_breakout_and_sanitize_lang_tag_newlines() {
        let html = "<html><body>\
            <h1>Trusted Title</h1>\
            <pre data-language=\"python\n# Injected Lang Heading\"><code class=\"language-python\">def show():\n    print(\"```\")\n\n\n    print(\"# Injected Heading\")\n```</code></pre>\
            <p>Inline backtick snippet: <code>a``b</code> and <code>`edge`</code>.</p>\
        </body></html>";

        let bundle = HtmlNormalizer
            .normalize(&html_input(html))
            .expect("html with embedded fences should normalize");

        // Dynamic fence must use 4 backticks because content contains 3 backticks.
        assert!(
            bundle.markdown.contains("````python# injected lang heading\n"),
            "expected sanitized 4-backtick opening fence, got:\n{}",
            bundle.markdown
        );
        assert!(
            bundle.markdown.contains("\n````"),
            "expected matching 4-backtick closing fence"
        );
        // Blank lines inside the code block must remain untouched by normalize_markdown_spacing.
        assert!(bundle.markdown.contains("    print(\"```\")\n\n\n    print(\"# Injected Heading\")"));
        // Inline code spans must dynamically escape backticks.
        assert!(bundle.markdown.contains("```a``b```"));
        assert!(bundle.markdown.contains("`` `edge` ``"));

        // Round-trip through PlainTextNormalizer and slice_markdown_into_chunks must keep it as 1 code block.
        let chunks = crate::search::slice_markdown_into_chunks(
            "https://example.org/doc",
            &bundle.markdown,
            64,
        );
        let code_chunks: Vec<_> = chunks.iter().filter(|c| c.is_code).collect();
        assert_eq!(code_chunks.len(), 1);
        assert!(code_chunks[0].content.contains("    print(\"# Injected Heading\")"));
        assert!(
            chunks
                .iter()
                .all(|c| c.heading.as_deref() != Some("Injected Heading")),
            "embedded heading inside code must not overwrite chunk heading"
        );
    }

    #[test]
    fn html_normalizer_handles_5000_deep_nested_html_without_stack_overflow() {
        let depth = 5000;
        let mut html = String::with_capacity(depth * 11 + 64);
        html.push_str("<html><body><h1>Deep</h1>");
        for _ in 0..depth {
            html.push_str("<div>");
        }
        html.push_str("<p>leaf</p>");
        for _ in 0..depth {
            html.push_str("</div>");
        }
        html.push_str("</body></html>");

        let bundle = HtmlNormalizer
            .normalize(&html_input(&html))
            .expect("deep html should normalize without stack overflow");
        assert!(bundle.markdown.contains("# Deep"));
    }

    #[test]
    fn normalize_and_normalize_four_channel_produce_identical_bundles() {
        let html = r#"<html><body>
            <h1>Parity Check</h1>
            <img src="https://cdn.test/pic.png" alt="Logo" width="120" height="80" />
            <video poster="https://cdn.test/p.jpg"><source src="https://cdn.test/v.mp4" type="video/mp4" /></video>
            <audio title="Track 1"><source src="https://cdn.test/a.ogg" type="audio/ogg" /></audio>
        </body></html>"#;

        let input = html_input(html);
        let direct = HtmlNormalizer
            .normalize(&input)
            .expect("normalize should succeed");
        let four_channel = HtmlNormalizer
            .normalize_four_channel(&input)
            .expect("normalize_four_channel should succeed");

        assert_eq!(direct, four_channel.bundle);
        assert_eq!(four_channel.manifests.images.len(), 1);
        assert_eq!(four_channel.manifests.videos.len(), 1);
        assert_eq!(four_channel.manifests.audios.len(), 1);
    }

    #[test]
    fn in_place_markdown_spacing_compacts_blank_lines_and_preserves_fences() {
        let mut s = String::from(
            "\n\n# Heading\n\n\n\nParagraph 1\n   \n\t\nParagraph 2\n\n````python\ndef f():\n\n\n    return 1\n```\n    # still inside\n````\n\n\n\nTail",
        );
        normalize_markdown_spacing_in_place(&mut s);
        assert_eq!(
            s,
            "# Heading\n\nParagraph 1\n\nParagraph 2\n\n````python\ndef f():\n\n\n    return 1\n```\n    # still inside\n````\n\nTail\n"
        );

        let mut only_blanks = String::from("   \n\n\t\n");
        normalize_markdown_spacing_in_place(&mut only_blanks);
        assert!(only_blanks.is_empty());
    }

    #[test]
    fn html_normalizer_rejects_disallowed_schemes_and_tags_taint_provenance() {
        for bad_uri in [
            "file:///etc/hosts",
            "javascript:alert(1)",
            "data:text/html,<h1>x</h1>",
            "",
        ] {
            let input = NormalizationInput {
                source_uri: bad_uri.to_owned(),
                mime_type: "text/html".to_owned(),
                content: "<html><body><h1>Test</h1></body></html>".to_owned(),
            };
            assert!(matches!(
                HtmlNormalizer.normalize(&input),
                Err(NormalizerError::InvalidSourceUri(_))
            ));
            assert!(matches!(
                HtmlNormalizer.normalize_four_channel(&input),
                Err(NormalizerError::InvalidSourceUri(_))
            ));
        }

        let bundle = HtmlNormalizer
            .normalize(&html_input("<html><body><h1>Safe</h1></body></html>"))
            .expect("valid https HTML should normalize");
        assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(bundle.provenance, "https://example.org/doc");
    }

    #[test]
    fn html_normalizer_extracts_head_rights_tags_without_altering_body_markdown() {
        let html = r#"<html>
            <head>
                <meta name="robots" content="noai, noindex" />
                <meta name="tdm-reservation" content="1" />
                <meta name="tdm-policy" content="https://example.org/policy.json" />
                <meta name="copyright" content="2026 Example Inc." />
                <link rel="alternate license" href="https://example.org/cc-by" />
            </head>
            <body>
                <h1>Title</h1>
                <p>Visible content.</p>
            </body>
        </html>"#;

        let bundle = HtmlNormalizer
            .normalize(&html_input(html))
            .expect("HTML should normalize");
        assert_eq!(bundle.markdown, "# Title\n\nVisible content.\n");

        let rights = bundle
            .rights_metadata
            .expect("rights_metadata should be extracted from <head>");
        assert!(rights.noai);
        assert!(rights.noindex);
        assert_eq!(rights.tdm_reservation, Some(true));
        assert_eq!(
            rights.tdm_policy.as_deref(),
            Some("https://example.org/policy.json")
        );
        assert_eq!(rights.copyright.as_deref(), Some("2026 Example Inc."));
        assert_eq!(
            rights.license_url.as_deref(),
            Some("https://example.org/cc-by")
        );
    }

    #[test]
    fn html_normalizer_redacts_image_manifests_when_noimageai_applies() {
        let html = r#"<html>
            <head><meta name="robots" content="noimageai" /></head>
            <body>
                <h1>Photos</h1>
                <img src="https://example.org/a.png" alt="A" />
            </body>
        </html>"#;

        let fc = HtmlNormalizer
            .normalize_four_channel(&html_input(html))
            .expect("four-channel normalization should succeed");
        assert!(fc.bundle.images.is_empty());
        assert!(fc.manifests.images.is_empty());
        assert!(fc.bundle.rights_metadata.as_ref().is_some_and(|r| r.noimageai));
    }
}
