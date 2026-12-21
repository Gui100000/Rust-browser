//! Ordered DOM subresource discovery for stylesheets, scripts, and images.
//!
//! Extracts `<style>`, `<link rel="stylesheet" href>`, inline `<script>`, external
//! `<script src>`, and `<img src>` references in deterministic document tree order while
//! bounding traversal depth by [`super::MAX_DOM_DEPTH`].

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::{DomDocument, DomNode, DomNodeData, DomNodeId, ElementData, MAX_DOM_DEPTH};

/// Stylesheet source discovered in document order during HTML parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StylesheetResource {
    /// Inline `<style>` element text content.
    Inline {
        /// Arena node ID of the `<style>` element.
        node_id: DomNodeId,
        /// Raw inline CSS text.
        css: String,
        /// Optional `media` query attribute value.
        media: Option<String>,
    },
    /// External `<link rel="stylesheet" href="...">` reference.
    External {
        /// Arena node ID of the `<link>` element.
        node_id: DomNodeId,
        /// Raw `href` attribute value (relative or absolute).
        href: String,
        /// Optional `media` query attribute value.
        media: Option<String>,
    },
}

/// Script source discovered in document order during HTML parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptResource {
    /// Inline `<script>` element text content.
    Inline {
        /// Arena node ID of the `<script>` element.
        node_id: DomNodeId,
        /// Raw inline JavaScript source text.
        source: String,
    },
    /// External `<script src="...">` reference.
    External {
        /// Arena node ID of the `<script>` element.
        node_id: DomNodeId,
        /// Raw `src` attribute value (relative or absolute).
        src: String,
    },
}

/// Image element reference discovered in document order during HTML parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageResource {
    /// Arena node ID of the `<img>` element.
    pub node_id: DomNodeId,
    /// Raw `src` attribute value (relative or absolute).
    pub src: String,
    /// Optional `alt` text attribute.
    pub alt: Option<String>,
}

/// Ordered collection of stylesheets, scripts, and images discovered in a [`DomDocument`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DocumentResources {
    /// Inline `<style>` and external `<link rel="stylesheet">` entries in document order.
    pub stylesheets: Vec<StylesheetResource>,
    /// Inline `<script>` and external `<script src>` entries in document order.
    pub scripts: Vec<ScriptResource>,
    /// `<img src>` references in document order.
    pub images: Vec<ImageResource>,
}

impl DocumentResources {
    /// Returns `true` when any external stylesheet, external script, or image requires network fetch.
    #[must_use]
    pub fn has_external_subresources(&self) -> bool {
        self.stylesheets
            .iter()
            .any(|s| matches!(s, StylesheetResource::External { .. }))
            || self
                .scripts
                .iter()
                .any(|s| matches!(s, ScriptResource::External { .. }))
            || !self.images.is_empty()
    }
}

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

/// Extracts and trims an element's non-empty `media` attribute value.
fn extract_media_attr(el: &ElementData) -> Option<String> {
    el.attr("media")
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
}

/// Sanitizes an untrusted HTML `media` attribute value before interpolating it into an
/// `@media <query> { ... }` prelude.
///
/// Normalizes ASCII whitespace to spaces, strips control characters, and fails closed to
/// `"not all"` when unsafe CSS delimiters (`{`, `}`, `;`, `@`, `\`, `"`, `'`, `[`, `]`, `*`)
/// or unbalanced parentheses are present, or when nothing remains after sanitization.
fn sanitize_media_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut paren_depth = 0usize;

    for ch in raw.chars() {
        match ch {
            ' ' | '\t' | '\n' | '\r' | '\x0C' => out.push(' '),
            c if c.is_control() => {}
            '{' | '}' | ';' | '@' | '\\' | '"' | '\'' | '[' | ']' | '*' => {
                return "not all".to_owned();
            }
            '(' => {
                paren_depth = paren_depth.saturating_add(1);
                out.push('(');
            }
            ')' => {
                if paren_depth == 0 {
                    return "not all".to_owned();
                }
                paren_depth -= 1;
                out.push(')');
            }
            c => out.push(c),
        }
    }

    if paren_depth != 0 {
        return "not all".to_owned();
    }

    let trimmed = out.trim();
    if trimmed.is_empty() {
        "not all".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Balances curly braces in a stylesheet body before wrapping it inside an `@media` block.
///
/// Iteratively scans `css` while tracking `/* ... */` comments, single/double-quoted strings,
/// and backslash escapes without recursion or panics:
/// - Drops any unmatched closing brace `}` encountered at brace depth `0` so untrusted CSS
///   cannot close the synthetic outer `@media` wrapper early.
/// - Preserves `{` and `}` inside quoted strings (e.g. `content: "}"`) and `/* ... */` comments.
/// - Closes unterminated comments (`*/`) and unterminated strings at EOF so they cannot swallow
///   the synthetic `@media` closing brace.
/// - Appends any missing closing braces `}` when the body ends with open brace depth `> 0` so
///   `has_unclosed_brace` does not misclassify valid wrapped rules as truncated.
fn balance_stylesheet_braces(css: &str) -> Cow<'_, str> {
    let bytes = css.as_bytes();
    let mut brace_depth = 0usize;
    let mut out: Option<String> = None;
    let mut chunk_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            // CSS comment: `/* ... */`
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    i = bytes.len();
                    let buf = out
                        .get_or_insert_with(|| String::with_capacity(css.len().saturating_add(4)));
                    buf.push_str(&css[chunk_start..]);
                    buf.push_str("*/");
                    chunk_start = bytes.len();
                }
            }
            // CSS quoted string: `"..."` or `'...'`
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut terminated = false;
                let mut trailing_escape = false;
                while i < bytes.len() {
                    let sb = bytes[i];
                    if sb == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                                i += 2;
                            } else if bytes[i] < 0x80 {
                                i += 1;
                            }
                        } else {
                            trailing_escape = true;
                        }
                    } else if sb == quote || matches!(sb, b'\n' | b'\r' | 0x0C) {
                        i += 1;
                        terminated = true;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !terminated {
                    let buf = out
                        .get_or_insert_with(|| String::with_capacity(css.len().saturating_add(4)));
                    buf.push_str(&css[chunk_start..]);
                    if trailing_escape {
                        buf.push('\\');
                    }
                    buf.push(char::from(quote));
                    chunk_start = bytes.len();
                }
            }
            // CSS backslash escape outside strings/comments (e.g. `\{` or `\}`).
            b'\\' => {
                i += 1;
                if i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r' | 0x0C) && bytes[i] < 0x80 {
                    i += 1;
                }
            }
            b'{' => {
                brace_depth = brace_depth.saturating_add(1);
                i += 1;
            }
            b'}' => {
                if brace_depth == 0 {
                    let buf = out.get_or_insert_with(|| String::with_capacity(css.len()));
                    buf.push_str(&css[chunk_start..i]);
                    chunk_start = i + 1;
                } else {
                    brace_depth -= 1;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    if brace_depth > 0 {
        let mut buf = match out {
            Some(mut existing) => {
                existing.push_str(&css[chunk_start..]);
                existing
            }
            None => {
                let mut fresh =
                    String::with_capacity(css.len().saturating_add(brace_depth).saturating_add(1));
                fresh.push_str(css);
                fresh
            }
        };
        if !buf.ends_with('\n') {
            buf.push('\n');
        }
        for _ in 0..brace_depth {
            buf.push('}');
        }
        return Cow::Owned(buf);
    }

    match out {
        Some(mut buf) => {
            buf.push_str(&css[chunk_start..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(css),
    }
}

/// Wraps `css` in an `@media <query> { ... }` block when `media` specifies a non-empty,
/// non-`"all"` media query.
///
/// Empty, whitespace-only, and case-insensitive `"all"` media attributes return `css`
/// unwrapped. Untrusted `media` values are sanitized via [`sanitize_media_query`] and the
/// stylesheet body is brace-balanced via [`balance_stylesheet_braces`] so malformed attributes
/// or unmatched closing braces cannot break out of the generated `@media` block.
fn wrap_stylesheet_with_media(css: &str, media: Option<&str>) -> String {
    let Some(raw_media) = media.map(str::trim).filter(|m| !m.is_empty()) else {
        return css.to_owned();
    };
    if raw_media.eq_ignore_ascii_case("all") {
        return css.to_owned();
    }
    let sanitized = sanitize_media_query(raw_media);
    let balanced = balance_stylesheet_braces(css);
    format!("@media {sanitized} {{\n{balanced}\n}}")
}

/// Walks `doc` in iterative document pre-order (bounded by [`MAX_DOM_DEPTH`]) and returns
/// `(inline_stylesheets, inline_scripts, document_resources)`.
pub(super) fn collect_document_resources(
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
pub(super) fn merge_fetched_stylesheets(
    resources: &DocumentResources,
    external_css: &BTreeMap<DomNodeId, String>,
) -> Vec<String> {
    merge_fetched_stylesheets_by(resources, |node_id| {
        external_css.get(&node_id).map(String::as_str)
    })
}

/// Rebuilds `doc.stylesheets` in exact document order using a borrowed CSS lookup closure so
/// callers holding `(url, css)` pairs do not need to clone into an intermediate `BTreeMap`.
pub(super) fn merge_fetched_stylesheets_by<'a, F>(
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        DomNodeData, DomNodeId, StylesheetResource, balance_stylesheet_braces,
        wrap_stylesheet_with_media,
    };
    use crate::dom::{
        CssDisplay, DomDocument, MediaQueryContext, PreferredColorScheme,
        parse_stylesheet_for_media,
    };

    fn find_by_id(doc: &DomDocument, target_id: &str) -> DomNodeId {
        doc.nodes
            .iter()
            .find_map(|node| match &node.data {
                DomNodeData::Element(el) if el.attr("id") == Some(target_id) => Some(node.id),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing element #{target_id}"))
    }

    #[test]
    fn inline_style_media_print_is_skipped_on_screen_and_applied_on_print() {
        let html = r#"<!doctype html>
<html>
<head>
  <style media="print">.banner { display: none; }</style>
</head>
<body>
  <div id="banner" class="banner">Welcome</div>
</body>
</html>"#;

        let mut doc = DomDocument::parse_html(html);
        assert_eq!(doc.resources.stylesheets.len(), 1);
        assert!(matches!(
            &doc.resources.stylesheets[0],
            StylesheetResource::Inline { css, media, .. }
                if css.contains(".banner") && media.as_deref() == Some("print")
        ));

        let banner_id = find_by_id(&doc, "banner");
        // Default parse computes styles for screen desktop viewport: print rules must not apply.
        assert_ne!(doc.computed_style(banner_id).display, CssDisplay::None);

        // Switching to a print context activates the wrapped inline `@media print` rule.
        doc.compute_styles_with_media(&MediaQueryContext::desktop().with_print(true));
        assert_eq!(doc.computed_style(banner_id).display, CssDisplay::None);
    }

    #[test]
    fn inline_style_responsive_media_query_honors_viewport_width() {
        let html = r#"<!doctype html>
<html>
<head>
  <style media="screen and (max-width: 600px)">
    #sidebar { display: none; }
  </style>
</head>
<body>
  <aside id="sidebar">Nav</aside>
</body>
</html>"#;

        let mut doc = DomDocument::parse_html(html);
        let sidebar_id = find_by_id(&doc, "sidebar");

        // Desktop (1280px) should keep the sidebar visible.
        doc.compute_styles_with_media(&MediaQueryContext::desktop());
        assert_ne!(doc.computed_style(sidebar_id).display, CssDisplay::None);

        // Phone (390px <= 600px) should hide the sidebar.
        doc.compute_styles_with_media(&MediaQueryContext::phone());
        assert_eq!(doc.computed_style(sidebar_id).display, CssDisplay::None);
    }

    #[test]
    fn inline_style_media_all_and_blank_attributes_remain_unwrapped() {
        let css = "p { color: #123456; }";
        assert_eq!(wrap_stylesheet_with_media(css, None), css);
        assert_eq!(wrap_stylesheet_with_media(css, Some("")), css);
        assert_eq!(wrap_stylesheet_with_media(css, Some("   \t\n  ")), css);
        assert_eq!(wrap_stylesheet_with_media(css, Some("all")), css);
        assert_eq!(wrap_stylesheet_with_media(css, Some("  ALL  ")), css);

        let html = r#"<!doctype html>
<html>
<head>
  <style media="all">#a { display: none; }</style>
  <style media="   ">#b { display: none; }</style>
  <style media="">#c { display: none; }</style>
</head>
<body>
  <div id="a">A</div>
  <div id="b">B</div>
  <div id="c">C</div>
</body>
</html>"#;

        let doc = DomDocument::parse_html(html);
        assert_eq!(doc.stylesheets.len(), 3);
        for sheet in &doc.stylesheets {
            assert!(
                !sheet.starts_with("@media"),
                "expected unwrapped stylesheet, got: {sheet}"
            );
        }
        assert!(matches!(
            &doc.resources.stylesheets[0],
            StylesheetResource::Inline { media, .. } if media.as_deref() == Some("all")
        ));
        assert!(matches!(
            &doc.resources.stylesheets[1],
            StylesheetResource::Inline { media, .. } if media.is_none()
        ));
        assert!(matches!(
            &doc.resources.stylesheets[2],
            StylesheetResource::Inline { media, .. } if media.is_none()
        ));

        for id_name in ["a", "b", "c"] {
            let id = find_by_id(&doc, id_name);
            assert_eq!(doc.computed_style(id).display, CssDisplay::None);
        }
    }

    #[test]
    fn wrapped_inline_style_evaluates_nested_at_media_rules() {
        let wrapped = wrap_stylesheet_with_media(
            "@media (prefers-color-scheme: dark) { #hero { display: none; } }",
            Some("screen and (max-width: 600px)"),
        );

        let desktop_light = MediaQueryContext::desktop();
        let desktop_dark =
            MediaQueryContext::desktop().with_color_scheme(PreferredColorScheme::Dark);
        let phone_light = MediaQueryContext::phone();
        let phone_dark = MediaQueryContext::phone().with_color_scheme(PreferredColorScheme::Dark);

        assert!(parse_stylesheet_for_media(&wrapped, &desktop_light).is_empty());
        assert!(parse_stylesheet_for_media(&wrapped, &desktop_dark).is_empty());
        assert!(parse_stylesheet_for_media(&wrapped, &phone_light).is_empty());
        let matched = parse_stylesheet_for_media(&wrapped, &phone_dark);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].selector, "#hero");

        let html = r#"<!doctype html>
<html>
<head>
  <style media="screen and (max-width: 600px)">
    @media (prefers-color-scheme: dark) {
      #hero { display: none; }
    }
  </style>
</head>
<body><div id="hero">Hero</div></body>
</html>"#;
        let mut doc = DomDocument::parse_html(html);
        let hero_id = find_by_id(&doc, "hero");

        doc.compute_styles_with_media(&phone_light);
        assert_ne!(doc.computed_style(hero_id).display, CssDisplay::None);

        doc.compute_styles_with_media(&phone_dark);
        assert_eq!(doc.computed_style(hero_id).display, CssDisplay::None);
    }

    #[test]
    fn malformed_media_attributes_are_sanitized_and_fail_closed() {
        let payload = "#target { display: none; }";
        let screen = MediaQueryContext::desktop();
        let print = MediaQueryContext::desktop().with_print(true);

        let malicious_queries = [
            "print } #target { display: none; } @media all {",
            "print; #target { display: none; }",
            "print, {all}",
            "{all}",
            "{}",
            "print /*",
            "screen and (max-width: 600px",
            "screen) and (max-width: 600px)",
            "\x00\x07\x1b",
        ];

        for raw in malicious_queries {
            let wrapped = wrap_stylesheet_with_media(payload, Some(raw));
            assert!(
                wrapped.starts_with("@media not all {"),
                "expected fail-closed @media wrapper for {raw:?}, got: {wrapped}"
            );
            assert!(
                parse_stylesheet_for_media(&wrapped, &screen).is_empty(),
                "malformed media {raw:?} must not match screen"
            );
            assert!(
                parse_stylesheet_for_media(&wrapped, &print).is_empty(),
                "malformed media {raw:?} must not match print"
            );
        }

        // Control characters in otherwise valid media queries are stripped cleanly.
        let with_ctrl =
            wrap_stylesheet_with_media(payload, Some("screen\x00 and\n(max-width: 600px)\x07"));
        assert!(with_ctrl.starts_with("@media screen and (max-width: 600px) {"));
        assert!(parse_stylesheet_for_media(&with_ctrl, &screen).is_empty());
        assert_eq!(
            parse_stylesheet_for_media(&with_ctrl, &MediaQueryContext::phone()).len(),
            1
        );
    }

    #[test]
    fn interleaved_inline_style_and_external_link_merge_preserves_order_and_media() {
        let html = r#"<!doctype html>
<html>
<head>
  <style media="all">#box { color: #111111; }</style>
  <link rel="stylesheet" href="/theme.css" media="screen and (min-width: 800px)">
  <style media="print">#box { color: #222222; }</style>
  <style media="screen and (max-width: 600px)">#box { color: #333333; }</style>
</head>
<body><div id="box">Box</div></body>
</html>"#;

        let mut doc = DomDocument::parse_html(html);
        let link_node_id = doc
            .resources
            .stylesheets
            .iter()
            .find_map(|sheet| match sheet {
                StylesheetResource::External { node_id, .. } => Some(*node_id),
                StylesheetResource::Inline { .. } => None,
            })
            .expect("external stylesheet node");

        let mut fetched = BTreeMap::new();
        fetched.insert(link_node_id, "#box { color: #444444; }".to_owned());
        doc.apply_fetched_stylesheets(&fetched);

        let box_id = find_by_id(&doc, "box");

        // Desktop screen (1280px): `all` (#111111) overridden by external `min-width: 800px` (#444444);
        // inline `print` (#222222) and inline `max-width: 600px` (#333333) are skipped.
        doc.compute_styles_with_media(&MediaQueryContext::desktop());
        assert_eq!(
            doc.computed_style(box_id).color,
            Some([0x44, 0x44, 0x44, 0xff])
        );

        // Phone screen (390px): `all` (#111111) overridden by inline `max-width: 600px` (#333333);
        // external `min-width: 800px` and inline `print` are skipped.
        doc.compute_styles_with_media(&MediaQueryContext::phone());
        assert_eq!(
            doc.computed_style(box_id).color,
            Some([0x33, 0x33, 0x33, 0xff])
        );

        // Print (1280px): `all` (#111111) overridden by inline `print` (#222222);
        // screen-only external and inline rules are skipped.
        doc.compute_styles_with_media(&MediaQueryContext::desktop().with_print(true));
        assert_eq!(
            doc.computed_style(box_id).color,
            Some([0x22, 0x22, 0x22, 0xff])
        );
    }

    #[test]
    fn balance_stylesheet_braces_blocks_media_breakout_and_preserves_strings_and_comments() {
        let screen = MediaQueryContext::desktop();
        let print = MediaQueryContext::desktop().with_print(true);

        // Leading unmatched closing brace must be stripped so non-matching media stays closed.
        let print_breakout =
            wrap_stylesheet_with_media("} #banner { display: none; }", Some("print"));
        assert!(parse_stylesheet_for_media(&print_breakout, &screen).is_empty());
        assert_eq!(parse_stylesheet_for_media(&print_breakout, &print).len(), 1);

        let not_all_breakout =
            wrap_stylesheet_with_media("}}} body { display: none; } }", Some("not all"));
        assert!(parse_stylesheet_for_media(&not_all_breakout, &screen).is_empty());
        assert!(parse_stylesheet_for_media(&not_all_breakout, &print).is_empty());

        // Quoted strings (including escaped quotes) and comments containing `}` remain intact.
        let quoted_and_commented =
            r#"/* } */ #tag::after { content: "} \" }"; } #single::after { content: '} \' }'; }"#;
        let balanced = balance_stylesheet_braces(quoted_and_commented);
        assert_eq!(balanced.as_ref(), quoted_and_commented);

        let wrapped_quoted = wrap_stylesheet_with_media(quoted_and_commented, Some("print"));
        assert!(parse_stylesheet_for_media(&wrapped_quoted, &screen).is_empty());
        assert_eq!(parse_stylesheet_for_media(&wrapped_quoted, &print).len(), 2);

        // Unclosed opening braces are closed so valid wrapped rules are not dropped as truncated.
        let unclosed = "#ok { display: none; } #tail { color: #ff0000;";
        let wrapped_unclosed = wrap_stylesheet_with_media(unclosed, Some("screen"));
        assert!(!parse_stylesheet_for_media(&wrapped_unclosed, &screen).is_empty());

        // Unterminated strings, trailing escapes, unterminated comments, and deep nesting never panic.
        let edge_cases = [
            r#"#a { content: "unterminated }"#,
            r#"#a { content: "trailing escape \"#,
            "#a { color: red; } /* unterminated comment }",
            "#a { color: red; /* unterminated inside rule",
            &format!("{}#deep {{ display: none; }}", "{".repeat(512)),
            &format!("{}#extra {{ display: none; }}", "}".repeat(512)),
        ];
        for case in edge_cases {
            let wrapped = wrap_stylesheet_with_media(case, Some("print"));
            assert!(
                parse_stylesheet_for_media(&wrapped, &screen).is_empty(),
                "edge case must not escape print media: {case:?}"
            );
        }
    }
}
