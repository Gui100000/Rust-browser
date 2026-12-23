//! Iterative DOM subresource collection and fetched stylesheet merging.

use std::collections::BTreeMap;

use super::super::{DomDocument, DomNode, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};
use super::css_media::{extract_media_attr, wrap_stylesheet_with_media};
use super::types::{DocumentResources, ImageResource, ScriptResource, StylesheetResource};

/// Returns `true` when `<link>` has a `stylesheet` token in `rel` and is not an `alternate` sheet.
fn is_active_stylesheet_link(el: &ElementData) -> bool {
    let Some(rel) = el.attr("rel") else {
        return false;
    };
    let mut has_stylesheet = false;
    let mut has_alternate = false;
    for token in rel.split_ascii_whitespace() {
        if token.eq_ignore_ascii_case("stylesheet") {
            has_stylesheet = true;
        } else if token.eq_ignore_ascii_case("alternate") {
            has_alternate = true;
        }
    }
    has_stylesheet && !has_alternate
}

/// Returns `true` when a `<script>` element's `type` attribute permits classic JavaScript execution.
fn is_executable_classic_script(el: &ElementData) -> bool {
    let Some(raw_type) = el.attr("type") else {
        return true;
    };
    let trimmed = raw_type.trim();
    if trimmed.is_empty() {
        return true;
    }
    // Strip optional MIME parameters (e.g. `text/javascript; charset=utf-8`).
    let mime = trimmed.split(';').next().unwrap_or(trimmed).trim();
    matches!(
        mime.to_ascii_lowercase().as_str(),
        "text/javascript"
            | "application/javascript"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/jscript"
            | "text/livescript"
            | "text/x-javascript"
            | "application/x-javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
    )
}

fn collect_direct_text(nodes: &[DomNode], node: &DomNode) -> String {
    let mut out = String::new();
    for &c in &node.children {
        if let Some(DomNode {
            data: DomNodeData::Text(t),
            ..
        }) = nodes.get(c)
        {
            out.push_str(t);
        }
    }
    out
}

/// Walks `doc` in iterative document pre-order (bounded by [`MAX_DOM_DEPTH`]) and returns
/// `(inline_stylesheets, inline_scripts, document_resources)`.
pub(in crate::dom) fn collect_document_resources(
    doc: &DomDocument,
) -> (Vec<String>, Vec<String>, DocumentResources) {
    let mut inline_styles = Vec::new();
    let mut inline_scripts = Vec::new();
    let mut resources = DocumentResources::default();

    let mut stack = vec![(doc.root, 0usize)];
    while let Some((node_id, depth)) = stack.pop() {
        let Some(node) = doc.nodes.get(node_id) else {
            continue;
        };
        match &node.data {
            DomNodeData::Element(el) => {
                match el.tag_name.as_str() {
                    "template" | "noscript" => {
                        // Do not auto-fetch or auto-execute subresources inside inert containers.
                        continue;
                    }
                    "style" => {
                        let css = collect_direct_text(&doc.nodes, node);
                        if !css.trim().is_empty() {
                            let media = extract_media_attr(el);
                            inline_styles.push(wrap_stylesheet_with_media(&css, media.as_deref()));
                            resources.stylesheets.push(StylesheetResource::Inline {
                                node_id,
                                css,
                                media,
                            });
                        }
                        continue;
                    }
                    "link" => {
                        if is_active_stylesheet_link(el)
                            && let Some(href) = el.attr("href").map(str::trim)
                            && !href.is_empty()
                        {
                            let media = extract_media_attr(el);
                            resources.stylesheets.push(StylesheetResource::External {
                                node_id,
                                href: href.to_owned(),
                                media,
                            });
                        }
                        continue;
                    }
                    "script" => {
                        if is_executable_classic_script(el) {
                            if let Some(src) = el.attr("src").map(str::trim)
                                && !src.is_empty()
                            {
                                resources.scripts.push(ScriptResource::External {
                                    node_id,
                                    src: src.to_owned(),
                                });
                            } else {
                                let js = collect_direct_text(&doc.nodes, node);
                                if !js.trim().is_empty() {
                                    inline_scripts.push(js.clone());
                                    resources.scripts.push(ScriptResource::Inline {
                                        node_id,
                                        source: js,
                                    });
                                }
                            }
                        }
                        continue;
                    }
                    "img" => {
                        if let Some(src) = el.attr("src").map(str::trim)
                            && !src.is_empty()
                        {
                            resources.images.push(ImageResource {
                                node_id,
                                src: src.to_owned(),
                                alt: el.attr("alt").map(str::to_owned),
                            });
                        }
                    }
                    _ => {}
                }
                if depth < MAX_DOM_DEPTH {
                    for &child in node.children.iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
            }
            DomNodeData::Document => {
                if depth < MAX_DOM_DEPTH {
                    for &child in node.children.iter().rev() {
                        stack.push((child, depth + 1));
                    }
                }
            }
            DomNodeData::Doctype { .. } | DomNodeData::Text(_) | DomNodeData::Comment(_) => {}
        }
    }

    (inline_styles, inline_scripts, resources)
}

/// Rebuilds `doc.stylesheets` in exact document order by interleaving inline `<style>` blocks
/// with fetched external `<link rel="stylesheet">` CSS payloads keyed by [`DomNodeId`].
///
/// Inline and external stylesheets with a non-`"all"` `media` attribute are wrapped in
/// `@media <query> { ... }` so subsequent viewport or media-preference recomputations continue
/// to honor `<style media>` and `<link media>`.
pub(in crate::dom) fn merge_fetched_stylesheets(
    resources: &DocumentResources,
    external_css: &BTreeMap<DomNodeId, String>,
) -> Vec<String> {
    merge_fetched_stylesheets_by(resources, |node_id| {
        external_css.get(&node_id).map(String::as_str)
    })
}

/// Rebuilds `doc.stylesheets` in exact document order using a borrowed CSS lookup closure so
/// callers holding `(url, css)` pairs do not need to clone into an intermediate `BTreeMap`.
pub(in crate::dom) fn merge_fetched_stylesheets_by<'a, F>(
    resources: &DocumentResources,
    lookup: F,
) -> Vec<String>
where
    F: Fn(DomNodeId) -> Option<&'a str>,
{
    let mut merged = Vec::with_capacity(resources.stylesheets.len());
    for sheet in &resources.stylesheets {
        match sheet {
            StylesheetResource::Inline { css, media, .. } => {
                if !css.trim().is_empty() {
                    merged.push(wrap_stylesheet_with_media(css, media.as_deref()));
                }
            }
            StylesheetResource::External { node_id, media, .. } => {
                if let Some(css) = lookup(*node_id)
                    && !css.trim().is_empty()
                {
                    merged.push(wrap_stylesheet_with_media(css, media.as_deref()));
                }
            }
        }
    }
    merged
}
