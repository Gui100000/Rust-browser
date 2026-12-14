//! Pure-Rust HTML-to-4-channel normalizer with 100% code indentation & whitespace preservation.
//!
//! Inspects not only `<pre>` and `<code>` tags, but also CSS computed styles (`white-space: pre`,
//! `pre-wrap`, `break-spaces`, monospace `font-family`) and modern code-editor DOM patterns
//! (GitHub code views, Monaco, CodeMirror, Google Colab / Jupyter) so code blocks never lose
//! leading/trailing spaces, tabs, or line breaks.

use web_engine::{
    DomDocument, DomNodeData, DomNodeId, ElementData, compute_layout,
    extract_semantic_graph_from_dom,
};

use crate::bundle::{
    AudioManifestEntry, CodeBlock, CodeSourceStyle, FourChannelBundle, FourChannelManifests,
    ImageManifestEntry, MediaManifestEntry, NormalizedBundle, RawChannel, VideoManifestEntry,
};
use crate::normalizer::{DocumentNormalizer, NormalizationInput, NormalizerError};

/// Pure-Rust HTML document normalizer producing a 4-channel bundle and preserving 100%
/// code indentation across `<pre>`, `<code>`, CSS `white-space`, and modern web editors.
#[derive(Debug, Default, Clone, Copy)]
pub struct HtmlNormalizer;

impl HtmlNormalizer {
    /// Normalizes an HTML [`NormalizationInput`] into a rich [`FourChannelBundle`].
    pub fn normalize_four_channel(
        &self,
        input: &NormalizationInput,
    ) -> Result<FourChannelBundle, NormalizerError> {
        if !self.supports_mime(&input.mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(
                input.mime_type.clone(),
            ));
        }

        let doc = DomDocument::parse_html(&input.content);
        let bounds = compute_layout(&doc, 1280, 720);
        let semantic_graph = extract_semantic_graph_from_dom(&input.source_uri, &doc, &bounds);

        let mut ctx = ExtractContext::default();
        let root_id = doc.body_or_root();
        walk_dom(&doc, root_id, &mut ctx);

        let markdown = normalize_markdown_spacing(&ctx.markdown);
        let images: Vec<MediaManifestEntry> = ctx
            .manifests
            .images
            .iter()
            .map(|img| MediaManifestEntry {
                uri: img.uri.clone(),
                mime_type: img.mime_type.clone(),
                alt_text: img.alt_text.clone(),
            })
            .collect();
        let videos: Vec<MediaManifestEntry> = ctx
            .manifests
            .videos
            .iter()
            .map(|vid| MediaManifestEntry {
                uri: vid.uri.clone(),
                mime_type: vid.mime_type.clone(),
                alt_text: vid.poster.clone(),
            })
            .collect();
        let audios: Vec<MediaManifestEntry> = ctx
            .manifests
            .audios
            .iter()
            .map(|aud| MediaManifestEntry {
                uri: aud.uri.clone(),
                mime_type: aud.mime_type.clone(),
                alt_text: aud.title.clone(),
            })
            .collect();

        Ok(FourChannelBundle {
            bundle: NormalizedBundle {
                raw: RawChannel {
                    source_uri: input.source_uri.clone(),
                    mime_type: input.mime_type.clone(),
                    content: input.content.clone(),
                },
                markdown,
                semantic_graph,
                code_blocks: ctx.code_blocks,
                images,
                videos,
                audios,
            },
            manifests: ctx.manifests,
        })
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
        Ok(self.normalize_four_channel(input)?.bundle)
    }
}

#[derive(Default)]
struct ExtractContext {
    markdown: String,
    code_blocks: Vec<CodeBlock>,
    manifests: FourChannelManifests,
}

fn walk_dom(doc: &DomDocument, node_id: DomNodeId, ctx: &mut ExtractContext) {
    let Some(node) = doc.node(node_id) else {
        return;
    };
    if node.computed_style.is_hidden() {
        return;
    }

    match &node.data {
        DomNodeData::Document => {
            for &child in &node.children {
                walk_dom(doc, child, ctx);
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
                "script" | "style" | "head" | "meta" | "link" | "noscript" | "template" | "title"
            ) {
                return;
            }

            // 1. Check for code / preformatted / web-editor containers FIRST so indentation is never lost.
            if let Some(style_kind) = detect_code_container(doc, node_id, el) {
                let language = detect_code_language(doc, node_id, el);
                let content = extract_preserved_code(doc, node_id, style_kind);
                if !content.is_empty() {
                    let lang_tag = language.as_deref().unwrap_or("");
                    push_block_break(&mut ctx.markdown);
                    ctx.markdown.push_str("```");
                    ctx.markdown.push_str(lang_tag);
                    ctx.markdown.push('\n');
                    ctx.markdown.push_str(&content);
                    if !content.ends_with('\n') {
                        ctx.markdown.push('\n');
                    }
                    ctx.markdown.push_str("```\n\n");

                    ctx.code_blocks.push(CodeBlock {
                        language,
                        content,
                        indentation_preserved: true,
                        source_style: style_kind,
                    });
                }
                return;
            }

            // 2. Media elements (images, video, audio).
            match el.tag_name.as_str() {
                "img" => {
                    if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty()) {
                        let alt = el
                            .attr("alt")
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        let width = el.attr("width").and_then(|v| v.parse::<u32>().ok());
                        let height = el.attr("height").and_then(|v| v.parse::<u32>().ok());
                        let id = format!("img_{}", ctx.manifests.images.len() + 1);
                        let mime_type = infer_media_mime(src, "image/png");
                        ctx.manifests.images.push(ImageManifestEntry {
                            id,
                            uri: src.to_owned(),
                            local_path: None,
                            mime_type,
                            width,
                            height,
                            alt_text: alt.clone(),
                            ocr_text: None,
                        });
                        push_block_break(&mut ctx.markdown);
                        ctx.markdown
                            .push_str(&format!("![{}]({})\n\n", alt.as_deref().unwrap_or(""), src));
                    }
                    return;
                }
                "video" => {
                    let poster = el.attr("poster").map(str::to_owned);
                    let mut sources = Vec::new();
                    if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty()) {
                        sources.push((
                            src.to_owned(),
                            el.attr("type")
                                .map(str::to_owned)
                                .unwrap_or_else(|| infer_media_mime(src, "video/mp4")),
                        ));
                    }
                    for &c in &node.children {
                        if let Some(DomNodeData::Element(child_el)) = doc.node(c).map(|n| &n.data) {
                            if child_el.tag_name == "source" {
                                if let Some(src) =
                                    child_el.attr("src").filter(|s| !s.trim().is_empty())
                                {
                                    sources.push((
                                        src.to_owned(),
                                        child_el
                                            .attr("type")
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| infer_media_mime(src, "video/mp4")),
                                    ));
                                }
                            }
                        }
                    }
                    for (src, mime) in sources {
                        let id = format!("vid_{}", ctx.manifests.videos.len() + 1);
                        let keyframes = poster.iter().cloned().collect();
                        ctx.manifests.videos.push(VideoManifestEntry {
                            id,
                            uri: src,
                            local_path: None,
                            mime_type: mime,
                            poster: poster.clone(),
                            duration_secs: None,
                            keyframes,
                        });
                    }
                    return;
                }
                "audio" => {
                    let title = el
                        .attr("title")
                        .or_else(|| el.attr("aria-label"))
                        .map(str::to_owned);
                    let mut sources = Vec::new();
                    if let Some(src) = el.attr("src").filter(|s| !s.trim().is_empty()) {
                        sources.push((
                            src.to_owned(),
                            el.attr("type")
                                .map(str::to_owned)
                                .unwrap_or_else(|| infer_media_mime(src, "audio/mpeg")),
                        ));
                    }
                    for &c in &node.children {
                        if let Some(DomNodeData::Element(child_el)) = doc.node(c).map(|n| &n.data) {
                            if child_el.tag_name == "source" {
                                if let Some(src) =
                                    child_el.attr("src").filter(|s| !s.trim().is_empty())
                                {
                                    sources.push((
                                        src.to_owned(),
                                        child_el
                                            .attr("type")
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| infer_media_mime(src, "audio/mpeg")),
                                    ));
                                }
                            }
                        }
                    }
                    for (src, mime) in sources {
                        let id = format!("aud_{}", ctx.manifests.audios.len() + 1);
                        ctx.manifests.audios.push(AudioManifestEntry {
                            id,
                            uri: src,
                            local_path: None,
                            mime_type: mime,
                            duration_secs: None,
                            title: title.clone(),
                        });
                    }
                    return;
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
                    ctx.markdown.push('`');
                    ctx.markdown.push_str(&raw);
                    ctx.markdown.push('`');
                }
                return;
            }

            // 4. Headings, links, lists, paragraphs, and structural elements.
            match el.tag_name.as_str() {
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let level = el.tag_name[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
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
                    for &child in &node.children {
                        walk_dom(doc, child, ctx);
                    }
                    if !ctx.markdown.ends_with('\n') {
                        ctx.markdown.push('\n');
                    }
                }
                "br" => {
                    ctx.markdown.push('\n');
                }
                "p" | "blockquote" | "section" | "article" | "main" | "div" | "ul" | "ol" => {
                    let is_para = el.tag_name == "p" || el.tag_name == "blockquote";
                    if is_para {
                        push_block_break(&mut ctx.markdown);
                        if el.tag_name == "blockquote" {
                            ctx.markdown.push_str("> ");
                        }
                    }
                    for &child in &node.children {
                        walk_dom(doc, child, ctx);
                    }
                    if is_para {
                        push_block_break(&mut ctx.markdown);
                    }
                }
                _ => {
                    for &child in &node.children {
                        walk_dom(doc, child, ctx);
                    }
                }
            }
        }
        DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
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

fn find_explicit_editor_lines(doc: &DomDocument, node_id: DomNodeId, out: &mut Vec<String>) {
    let Some(node) = doc.node(node_id) else {
        return;
    };
    for &child_id in &node.children {
        if let Some(DomNodeData::Element(el)) = doc.node(child_id).map(|n| &n.data) {
            if EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls)) {
                let mut line = String::new();
                collect_verbatim_text(doc, child_id, &mut line);
                // Convert non-breaking space `\u{00A0}` used by Monaco/CodeMirror indentation spans
                // back to regular ASCII spaces while keeping exact count & tabs intact.
                let line = line.replace('\u{00A0}', " ");
                out.push(line);
            } else {
                find_explicit_editor_lines(doc, child_id, out);
            }
        }
    }
}

fn collect_verbatim_text(doc: &DomDocument, node_id: DomNodeId, out: &mut String) {
    let Some(node) = doc.node(node_id) else {
        return;
    };
    match &node.data {
        DomNodeData::Text(t) => out.push_str(&t.replace('\u{00A0}', " ")),
        DomNodeData::Element(el) => {
            if el.tag_name == "br" {
                out.push('\n');
                return;
            }
            if matches!(el.tag_name.as_str(), "script" | "style")
                || el.has_class("blob-num")
                || el.has_class("line-numbers")
            {
                return;
            }
            for &c in &node.children {
                collect_verbatim_text(doc, c, out);
            }
        }
        DomNodeData::Document => {
            for &c in &node.children {
                collect_verbatim_text(doc, c, out);
            }
        }
        DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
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

fn normalize_markdown_spacing(md: &str) -> String {
    // Collapse 3+ consecutive blank lines outside fenced code blocks while keeping
    // fenced code block contents 100% untouched.
    let mut out = String::with_capacity(md.len());
    let mut in_fence = false;
    let mut blank_run = 0usize;

    for line in md.split('\n') {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            blank_run = 0;
            out.push_str(line);
            out.push('\n');
        } else if in_fence {
            // Preserve every single character inside code blocks verbatim.
            out.push_str(line);
            out.push('\n');
        } else if line.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            out.push_str(line);
            out.push('\n');
        }
    }

    while out.ends_with("\n\n") {
        out.pop();
    }
    out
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
}
