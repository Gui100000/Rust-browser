//! Private code-container detection, indentation-preserving extraction, Markdown spacing
//! compaction, and media MIME inference helpers for [`super::HtmlNormalizer`].

use web_engine::dom::{CssDisplay, MAX_DOM_DEPTH};
use web_engine::{DomDocument, DomNodeData, DomNodeId, ElementData};

use crate::bundle::CodeSourceStyle;
use crate::normalizer::{FenceDelimiter, is_closing_fence, parse_opening_fence};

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

pub(super) fn detect_code_container(
    doc: &DomDocument,
    node_id: DomNodeId,
    el: &ElementData,
) -> Option<CodeSourceStyle> {
    // 1. Standard `<pre>` tag.
    if el.tag_name == "pre" {
        return Some(CodeSourceStyle::PreTag);
    }

    // 2. Standalone block `<code>` containing newlines (including `<br>` breaks),
    // not inline `<code>foo</code>`.
    if el.tag_name == "code" {
        let raw = doc.collect_visible_text(node_id);
        if raw.contains('\n') {
            return Some(CodeSourceStyle::CodeTag);
        }
        return None;
    }

    let node = doc.node(node_id)?;
    let style = &node.computed_style;

    // 3. Modern web code-editor DOM patterns (GitHub, Monaco, CodeMirror, Colab, Jupyter).
    if EDITOR_CONTAINER_CLASSES.iter().any(|c| el.has_class(c))
        || el.attr("data-code-editor").is_some()
    {
        return Some(CodeSourceStyle::MonospaceEditor);
    }

    // `data-language` is also used by internationalized document wrappers (e.g.
    // `<main data-language="en">`, `<article data-language="fr">`). Require corroborating
    // code/editor signals and absence of rich prose/media descendants before classifying it
    // as a code editor container.
    if el.attr("data-language").is_some()
        && !is_document_landmark_tag(&el.tag_name)
        && !has_rich_prose_or_media_descendants(doc, node_id)
        && (has_explicit_editor_line_descendant(doc, node_id)
            || has_code_container_class_hint(el)
            || (style.is_monospace()
                && (has_line_structured_children(doc, node_id)
                    || !doc.collect_visible_text(node_id).trim().is_empty())))
    {
        return Some(CodeSourceStyle::MonospaceEditor);
    }

    // 4. CSS computed `white-space: pre | pre-wrap | break-spaces` on block or multi-line
    // containers (any tag except document roots `html`/`body`).
    if style.white_space.preserves_indentation() && !matches!(el.tag_name.as_str(), "html" | "body")
    {
        let visible = doc.collect_visible_text(node_id);
        if !visible.trim().is_empty() {
            let is_block_display = matches!(
                style.display,
                CssDisplay::Block | CssDisplay::Flex | CssDisplay::Grid
            );
            if is_block_display || visible.contains('\n') {
                return Some(CodeSourceStyle::CssWhiteSpacePre);
            }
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

fn is_document_landmark_tag(tag_name: &str) -> bool {
    matches!(
        tag_name,
        "html" | "body" | "main" | "article" | "nav" | "header" | "footer" | "aside"
    )
}

fn has_code_container_class_hint(el: &ElementData) -> bool {
    el.classes().any(|cls| {
        let lower = cls.to_ascii_lowercase();
        lower.contains("code")
            || lower.contains("editor")
            || lower.contains("highlight")
            || lower.contains("prism")
            || lower.contains("hljs")
    })
}

fn has_rich_prose_or_media_descendants(doc: &DomDocument, root_id: DomNodeId) -> bool {
    let Some(root) = doc.node(root_id) else {
        return false;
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
        if node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(el) = &node.data {
            if matches!(
                el.tag_name.as_str(),
                "h1" | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "p"
                    | "img"
                    | "video"
                    | "audio"
                    | "figure"
                    | "picture"
                    | "ul"
                    | "ol"
                    | "nav"
                    | "article"
                    | "main"
                    | "header"
                    | "footer"
                    | "aside"
                    | "blockquote"
                    | "form"
            ) {
                return true;
            }
            if depth < MAX_DOM_DEPTH {
                for &child_id in node.children.iter().rev() {
                    stack.push((child_id, depth + 1));
                }
            }
        }
    }
    false
}

fn has_explicit_editor_line_descendant(doc: &DomDocument, root_id: DomNodeId) -> bool {
    let Some(root) = doc.node(root_id) else {
        return false;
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
        if node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(el) = &node.data {
            if EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls)) {
                return true;
            }
            if depth < MAX_DOM_DEPTH {
                for &child_id in node.children.iter().rev() {
                    stack.push((child_id, depth + 1));
                }
            }
        }
    }
    false
}

fn has_line_structured_children(doc: &DomDocument, node_id: DomNodeId) -> bool {
    let Some(node) = doc.node(node_id) else {
        return false;
    };
    let mut div_or_line_children = 0usize;
    for &c in &node.children {
        if let Some(child) = doc.node(c)
            && !child.is_hidden_for_agent()
            && let DomNodeData::Element(el) = &child.data
            && (EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls))
                || matches!(el.tag_name.as_str(), "div" | "tr"))
        {
            div_or_line_children += 1;
        }
    }
    div_or_line_children >= 2
}

pub(super) fn detect_code_language(
    doc: &DomDocument,
    node_id: DomNodeId,
    el: &ElementData,
) -> Option<String> {
    if let Some(lang) = language_from_element(el) {
        return Some(lang);
    }
    if let Some(node) = doc.node(node_id) {
        for &c in &node.children {
            if let Some(DomNodeData::Element(child_el)) = doc.node(c).map(|n| &n.data)
                && let Some(lang) = language_from_element(child_el)
            {
                return Some(lang);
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
            if let Some(lang) = cls.strip_prefix(prefix)
                && !lang.is_empty()
            {
                return Some(lang.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Extracts code text from `node_id` preserving 100% of leading/trailing spaces, tabs,
/// blank lines, and line breaks across `<pre><code>`, CSS `white-space: pre`, and
/// nested `div`/`span` editor line structures (GitHub, Monaco, CodeMirror, Colab).
pub(super) fn extract_preserved_code(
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

    // Pass 2: if direct children are `<div>`, `<tr>`, or `<p>` line wrappers (common in custom
    // `white-space: pre` editors and Colab cells), extract each child as a line verbatim.
    // Unwrap a single implicit `<tbody>` child inside `<table>`.
    let mut elem_children: Vec<DomNodeId> = node
        .children
        .iter()
        .copied()
        .filter(|&c| {
            doc.node(c).is_some_and(|n| {
                !n.is_hidden_for_agent() && matches!(n.data, DomNodeData::Element(_))
            })
        })
        .collect();

    if elem_children.len() == 1
        && matches!(
            &node.data,
            DomNodeData::Element(el) if el.tag_name == "table"
        )
        && let Some(tbody) = doc.node(elem_children[0])
        && matches!(
            &tbody.data,
            DomNodeData::Element(el) if el.tag_name == "tbody"
        )
    {
        elem_children = tbody
            .children
            .iter()
            .copied()
            .filter(|&c| {
                doc.node(c).is_some_and(|n| {
                    !n.is_hidden_for_agent() && matches!(n.data, DomNodeData::Element(_))
                })
            })
            .collect();
    }

    if elem_children.len() >= 2
        && elem_children.iter().all(|&c| {
            matches!(
                doc.node(c).map(|n| &n.data),
                Some(DomNodeData::Element(el)) if matches!(el.tag_name.as_str(), "div" | "tr" | "p")
            )
        })
    {
        for child_id in elem_children {
            out.push(collect_editor_line_text(doc, child_id));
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
        if node.is_hidden_for_agent() {
            continue;
        }
        if let DomNodeData::Element(el) = &node.data {
            if EDITOR_LINE_CLASSES.iter().any(|cls| el.has_class(cls)) {
                out.push(collect_editor_line_text(doc, curr_id));
            } else if depth < MAX_DOM_DEPTH {
                for &child_id in node.children.iter().rev() {
                    stack.push((child_id, depth + 1));
                }
            }
        }
    }
}

/// Extracts a single editor line wrapper's text verbatim and strips at most one placeholder
/// or trailing `<br>` break so blank editor lines (e.g. `<div class="cm-line"><br></div>`)
/// do not double when lines are joined with `"\n"`, while preserving multiple explicit `<br>`
/// breaks and all leading/trailing spaces and tabs.
fn collect_editor_line_text(doc: &DomDocument, line_id: DomNodeId) -> String {
    let mut line = String::new();
    let ended_with_br = collect_verbatim_text_with_trailing_br(doc, line_id, &mut line);
    let mut normalized = normalize_line_endings(&line);
    if ended_with_br && normalized.ends_with('\n') {
        normalized.pop();
    }
    normalized
}

fn collect_verbatim_text(doc: &DomDocument, root_id: DomNodeId, out: &mut String) {
    let _ = collect_verbatim_text_with_trailing_br(doc, root_id, out);
}

fn collect_verbatim_text_with_trailing_br(
    doc: &DomDocument,
    root_id: DomNodeId,
    out: &mut String,
) -> bool {
    let mut stack = vec![(root_id, 0usize)];
    let mut ended_with_br = false;
    while let Some((curr_id, depth)) = stack.pop() {
        let Some(node) = doc.node(curr_id) else {
            continue;
        };
        if node.is_hidden_for_agent() {
            continue;
        }
        match &node.data {
            DomNodeData::Text(t) => {
                if !t.is_empty() {
                    out.push_str(&t.replace('\u{00A0}', " "));
                    ended_with_br = false;
                }
            }
            DomNodeData::Element(el) => {
                if el.tag_name == "br" {
                    out.push('\n');
                    ended_with_br = true;
                    continue;
                }
                if el.has_class("blob-num") || el.has_class("line-numbers") {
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
    ended_with_br
}

fn normalize_line_endings(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

pub(super) fn collapse_prose(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn push_block_break(md: &mut String) {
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

pub(super) fn normalize_markdown_spacing_in_place(md: &mut String) {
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
            let Ok(line) = std::str::from_utf8(&bytes[line_start..line_end]) else {
                *md = String::from_utf8_lossy(&bytes).into_owned();
                return;
            };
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

    *md = String::from_utf8(bytes)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
}

pub(super) fn infer_media_mime(uri: &str, default_mime: &str) -> String {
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
