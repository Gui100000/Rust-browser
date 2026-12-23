//! Private iterative DOM traversal and Markdown/code/media extraction context for
//! [`super::HtmlNormalizer`].

use web_engine::dom::MAX_DOM_DEPTH;
use web_engine::{DomDocument, DomNodeData, DomNodeId};

use crate::bundle::{CodeBlock, FourChannelManifests, MediaManifestEntry};
use crate::normalizer::{
    compute_backtick_fence, escape_markdown_destination, escape_markdown_label,
    format_inline_code_span, sanitize_fence_lang,
};

use super::extract::{
    collapse_prose, detect_code_container, detect_code_language, extract_preserved_code,
    push_block_break,
};
use super::media::{handle_audio_element, handle_img_element, handle_video_element};

pub(super) struct ExtractContext {
    pub(super) include_markdown: bool,
    pub(super) include_code_blocks: bool,
    pub(super) include_media_manifests: bool,
    pub(super) pending_prose_space: bool,
    pub(super) markdown: String,
    pub(super) code_blocks: Vec<CodeBlock>,
    pub(super) images: Vec<MediaManifestEntry>,
    pub(super) videos: Vec<MediaManifestEntry>,
    pub(super) audios: Vec<MediaManifestEntry>,
    pub(super) manifests: Option<FourChannelManifests>,
}

impl ExtractContext {
    pub(super) fn new(
        include_markdown: bool,
        include_code_blocks: bool,
        include_media_manifests: bool,
        manifests: Option<FourChannelManifests>,
    ) -> Self {
        Self {
            include_markdown,
            include_code_blocks,
            include_media_manifests,
            pending_prose_space: false,
            markdown: String::new(),
            code_blocks: Vec::new(),
            images: Vec::new(),
            videos: Vec::new(),
            audios: Vec::new(),
            manifests,
        }
    }
}

pub(super) fn walk_dom(doc: &DomDocument, root_id: DomNodeId, ctx: &mut ExtractContext) {
    enum WalkFrame {
        Enter {
            node_id: DomNodeId,
            depth: usize,
        },
        CloseLi,
        ClosePara,
        CloseHeading {
            start_len: usize,
            body_start: usize,
        },
        CloseAnchor {
            href: Option<String>,
            prefix_start: usize,
            bracket_pos: usize,
            body_start: usize,
        },
    }

    let mut active_headings = 0usize;
    let mut active_anchors = 0usize;
    let mut stack = vec![WalkFrame::Enter {
        node_id: root_id,
        depth: 0,
    }];

    while let Some(frame) = stack.pop() {
        match frame {
            WalkFrame::CloseLi => {
                if ctx.include_markdown && !ctx.markdown.ends_with('\n') {
                    ctx.markdown.push('\n');
                }
                ctx.pending_prose_space = false;
            }
            WalkFrame::ClosePara => {
                if ctx.include_markdown {
                    push_block_break(&mut ctx.markdown);
                }
                ctx.pending_prose_space = false;
            }
            WalkFrame::CloseHeading {
                start_len,
                body_start,
            } => {
                active_headings = active_headings.saturating_sub(1);
                if ctx.include_markdown {
                    let is_empty = ctx
                        .markdown
                        .get(body_start..)
                        .is_none_or(|body| body.trim().is_empty());
                    if is_empty {
                        if start_len <= ctx.markdown.len()
                            && ctx.markdown.is_char_boundary(start_len)
                        {
                            ctx.markdown.truncate(start_len);
                        }
                    } else {
                        push_block_break(&mut ctx.markdown);
                    }
                    ctx.pending_prose_space = false;
                }
            }
            WalkFrame::CloseAnchor {
                href,
                prefix_start,
                bracket_pos,
                body_start,
            } => {
                if let Some(href) = href {
                    active_anchors = active_anchors.saturating_sub(1);
                    if ctx.include_markdown {
                        let safe_dest = escape_markdown_destination(&href);
                        let body = ctx.markdown.get(body_start..).unwrap_or("");
                        if body.trim().is_empty() {
                            if body_start <= ctx.markdown.len()
                                && ctx.markdown.is_char_boundary(body_start)
                            {
                                ctx.markdown.truncate(body_start);
                            }
                            let safe_label = escape_markdown_label(&href);
                            ctx.markdown.push_str(&safe_label);
                            ctx.markdown.push_str("](");
                            ctx.markdown.push_str(&safe_dest);
                            ctx.markdown.push(')');
                        } else if body.contains('\n') {
                            if body.starts_with('\n') {
                                if prefix_start <= body_start
                                    && body_start <= ctx.markdown.len()
                                    && ctx.markdown.is_char_boundary(prefix_start)
                                    && ctx.markdown.is_char_boundary(body_start)
                                {
                                    ctx.markdown.drain(prefix_start..body_start);
                                }
                            } else if ctx.markdown.as_bytes().get(bracket_pos) == Some(&b'[') {
                                ctx.markdown.remove(bracket_pos);
                            }
                            let safe_label = escape_markdown_label(&href);
                            push_block_break(&mut ctx.markdown);
                            ctx.markdown.push('[');
                            ctx.markdown.push_str(&safe_label);
                            ctx.markdown.push_str("](");
                            ctx.markdown.push_str(&safe_dest);
                            ctx.markdown.push(')');
                            push_block_break(&mut ctx.markdown);
                        } else {
                            ctx.markdown.push_str("](");
                            ctx.markdown.push_str(&safe_dest);
                            ctx.markdown.push(')');
                        }
                        ctx.pending_prose_space = false;
                    }
                }
            }
            WalkFrame::Enter { node_id, depth } => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                let Some(node) = doc.node(node_id) else {
                    continue;
                };
                if node.is_hidden_for_agent() {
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
                        if ctx.include_markdown {
                            if node.computed_style.white_space.preserves_indentation() {
                                let preserved = text.replace("\r\n", "\n").replace('\r', "\n");
                                if !preserved.is_empty() {
                                    if ctx.pending_prose_space
                                        && !ctx.markdown.is_empty()
                                        && !ctx.markdown.ends_with('\n')
                                        && !ctx.markdown.ends_with(' ')
                                        && !ctx.markdown.ends_with('\t')
                                    {
                                        ctx.markdown.push(' ');
                                    }
                                    ctx.markdown.push_str(&preserved);
                                    ctx.pending_prose_space = false;
                                }
                            } else {
                                let collapsed = collapse_prose(text);
                                if !collapsed.is_empty() {
                                    if !ctx.markdown.is_empty()
                                        && !ctx.markdown.ends_with('\n')
                                        && !ctx.markdown.ends_with(' ')
                                        && !ctx.markdown.ends_with('[')
                                    {
                                        ctx.markdown.push(' ');
                                    }
                                    ctx.markdown.push_str(&collapsed);
                                    ctx.pending_prose_space =
                                        text.chars().last().is_some_and(char::is_whitespace);
                                } else if !ctx.markdown.is_empty()
                                    && !ctx.markdown.ends_with('\n')
                                    && !ctx.markdown.ends_with(' ')
                                    && text.chars().any(char::is_whitespace)
                                {
                                    ctx.pending_prose_space = true;
                                }
                            }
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
                            if ctx.include_markdown || ctx.include_code_blocks {
                                let language = detect_code_language(doc, node_id, el);
                                let content = extract_preserved_code(doc, node_id, style_kind);
                                if !content.is_empty() {
                                    let lang_tag = language
                                        .as_deref()
                                        .map(sanitize_fence_lang)
                                        .unwrap_or_default();
                                    if ctx.include_markdown {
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
                                        ctx.pending_prose_space = false;
                                    }
                                    if ctx.include_code_blocks {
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
                                }
                            }
                            continue;
                        }

                        // 2. Media elements (images, video, audio).
                        match el.tag_name.as_str() {
                            "img" => {
                                handle_img_element(el, active_anchors, active_headings, ctx);
                                continue;
                            }
                            "video" => {
                                handle_video_element(doc, &node.children, el, ctx);
                                continue;
                            }
                            "audio" => {
                                handle_audio_element(doc, &node.children, el, ctx);
                                continue;
                            }
                            _ => {}
                        }

                        // 3. Inline `<code>` (short inline snippet inside prose, not a multi-line code block).
                        if el.tag_name == "code" {
                            if ctx.include_markdown {
                                let raw = doc.collect_visible_text(node_id);
                                if !raw.is_empty() {
                                    if !ctx.markdown.is_empty()
                                        && !ctx.markdown.ends_with('\n')
                                        && !ctx.markdown.ends_with(' ')
                                        && !ctx.markdown.ends_with('[')
                                    {
                                        ctx.markdown.push(' ');
                                    }
                                    ctx.markdown.push_str(&format_inline_code_span(&raw));
                                    ctx.pending_prose_space = false;
                                }
                            }
                            continue;
                        }

                        // 4. Headings, links, lists, paragraphs, and structural elements.
                        match el.tag_name.as_str() {
                            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                                if ctx.include_markdown {
                                    let level =
                                        el.tag_name[1..].parse::<usize>().unwrap_or(1).clamp(1, 6);
                                    let start_len = ctx.markdown.len();
                                    push_block_break(&mut ctx.markdown);
                                    for _ in 0..level {
                                        ctx.markdown.push('#');
                                    }
                                    ctx.markdown.push(' ');
                                    let body_start = ctx.markdown.len();
                                    ctx.pending_prose_space = false;
                                    active_headings += 1;
                                    stack.push(WalkFrame::CloseHeading {
                                        start_len,
                                        body_start,
                                    });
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
                            "a" => {
                                if ctx.include_markdown {
                                    let prefix_start = ctx.markdown.len();
                                    let href = el.attr("href").map(str::to_owned);
                                    let (bracket_pos, body_start) = if href.is_some() {
                                        if !ctx.markdown.is_empty()
                                            && !ctx.markdown.ends_with('\n')
                                            && !ctx.markdown.ends_with(' ')
                                            && !ctx.markdown.ends_with('[')
                                        {
                                            ctx.markdown.push(' ');
                                        }
                                        let bracket_pos = ctx.markdown.len();
                                        ctx.markdown.push('[');
                                        ctx.pending_prose_space = false;
                                        active_anchors += 1;
                                        (bracket_pos, ctx.markdown.len())
                                    } else {
                                        (prefix_start, prefix_start)
                                    };
                                    stack.push(WalkFrame::CloseAnchor {
                                        href,
                                        prefix_start,
                                        bracket_pos,
                                        body_start,
                                    });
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
                            "li" => {
                                if ctx.include_markdown {
                                    if !ctx.markdown.ends_with('\n') && !ctx.markdown.is_empty() {
                                        ctx.markdown.push('\n');
                                    }
                                    ctx.markdown.push_str("- ");
                                    stack.push(WalkFrame::CloseLi);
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
                            "br" => {
                                if ctx.include_markdown {
                                    ctx.markdown.push('\n');
                                    ctx.pending_prose_space = false;
                                }
                            }
                            "p" | "blockquote" | "section" | "article" | "main" | "div" | "ul"
                            | "ol" => {
                                let is_para = el.tag_name == "p" || el.tag_name == "blockquote";
                                if ctx.include_markdown && is_para {
                                    push_block_break(&mut ctx.markdown);
                                    if el.tag_name == "blockquote" {
                                        ctx.markdown.push_str("> ");
                                    }
                                    ctx.pending_prose_space = false;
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
