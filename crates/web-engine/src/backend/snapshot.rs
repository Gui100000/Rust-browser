//! Bounded, redacted engine state snapshots for deterministic DOM and [`CookieJar`] rollback.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::dom::{DomDocument, DomNodeData, DomNodeId, MAX_DOM_DEPTH};
use crate::net::{CookieJarSnapshot, HttpFetcher, redact_url_for_error};
use crate::semantic::SemanticGraph;

use super::policy::escape_html;
use super::{EngineError, MutationJournal, PureRustWebEngine};

/// Maximum serialized HTML byte length retained in an [`EngineStateSnapshot`] (`256 KiB`).
pub const MAX_ENGINE_SNAPSHOT_HTML_BYTES: usize = 256 * 1024;

/// Maximum number of cookies retained in an [`EngineStateSnapshot`] (`256`).
pub const MAX_ENGINE_SNAPSHOT_COOKIES: usize = 256;

/// Maximum approximate heap byte budget for a single [`EngineStateSnapshot`] (`512 KiB`).
pub const MAX_ENGINE_SNAPSHOT_BYTES: usize = 512 * 1024;

/// Void HTML elements that must not emit closing tags during bounded DOM serialization.
const VOID_HTML_TAGS: &[&str] = &[
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Bounded, serializable engine state snapshot covering URL, [`SemanticGraph`], DOM HTML,
/// viewport scroll/zoom, and [`CookieJarSnapshot`].
///
/// [`fmt::Debug`] redacts URL credentials via [`redact_url_for_error`] and delegates cookie
/// formatting to [`CookieJarSnapshot`], which never prints raw cookie values.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct EngineStateSnapshot {
    /// Active document URL captured at snapshot time.
    pub url: String,
    /// Captured DOM/ARIA [`SemanticGraph`].
    pub semantic_graph: SemanticGraph,
    /// Optional bounded HTML serialization of the active [`DomDocument`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dom_html: Option<String>,
    /// Horizontal viewport scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_x: f32,
    /// Vertical viewport scroll offset in logical CSS pixels.
    #[serde(default)]
    pub scroll_y: f32,
    /// Active viewport zoom factor.
    #[serde(default = "default_zoom")]
    pub viewport_zoom: f32,
    /// Optional bounded [`CookieJarSnapshot`] captured from the engine's cookie jar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookies: Option<CookieJarSnapshot>,
}

const fn default_zoom() -> f32 {
    1.0
}

impl EngineStateSnapshot {
    /// Constructs a bounded [`EngineStateSnapshot`] enforcing [`MAX_ENGINE_SNAPSHOT_HTML_BYTES`]
    /// and [`MAX_ENGINE_SNAPSHOT_COOKIES`].
    #[must_use]
    pub fn bounded(
        url: String,
        semantic_graph: SemanticGraph,
        dom_html: Option<String>,
        viewport_transform: (f32, f32, f32),
        cookies: Option<CookieJarSnapshot>,
    ) -> Self {
        let (scroll_x, scroll_y, viewport_zoom) = viewport_transform;
        Self {
            url,
            semantic_graph,
            dom_html,
            scroll_x: if scroll_x.is_finite() { scroll_x } else { 0.0 },
            scroll_y: if scroll_y.is_finite() { scroll_y } else { 0.0 },
            viewport_zoom: if viewport_zoom.is_finite() && viewport_zoom > 0.0 {
                viewport_zoom
            } else {
                1.0
            },
            cookies,
        }
        .into_bounded()
    }

    /// Enforces hard memory bounds on `dom_html` and `cookies`, truncating cleanly on UTF-8
    /// boundaries when necessary.
    #[must_use]
    pub fn into_bounded(mut self) -> Self {
        if let Some(ref mut html) = self.dom_html
            && html.len() > MAX_ENGINE_SNAPSHOT_HTML_BYTES
        {
            let mut end = MAX_ENGINE_SNAPSHOT_HTML_BYTES;
            while end > 0 && !html.is_char_boundary(end) {
                end -= 1;
            }
            html.truncate(end);
        }
        if let Some(cookies) = self.cookies.take() {
            self.cookies = Some(cookies.into_bounded(MAX_ENGINE_SNAPSHOT_COOKIES));
        }
        let total_bytes = self.estimated_bytes();
        if total_bytes > MAX_ENGINE_SNAPSHOT_BYTES
            && let Some(ref mut html) = self.dom_html
        {
            let excess = total_bytes.saturating_sub(MAX_ENGINE_SNAPSHOT_BYTES);
            let target = html.len().saturating_sub(excess);
            let mut end = target;
            while end > 0 && !html.is_char_boundary(end) {
                end -= 1;
            }
            html.truncate(end);
        }
        self
    }

    /// Returns an approximate heap byte footprint for this snapshot.
    #[must_use]
    pub fn estimated_bytes(&self) -> usize {
        let graph_bytes: usize = self
            .semantic_graph
            .nodes
            .values()
            .map(|n| n.text.len() + n.attributes.len() * 32 + 64)
            .sum();
        self.url.len()
            + self.semantic_graph.url.len()
            + self.semantic_graph.title.len()
            + graph_bytes
            + self.dom_html.as_ref().map_or(0, String::len)
            + self
                .cookies
                .as_ref()
                .map_or(0, CookieJarSnapshot::estimated_bytes)
    }
}

impl fmt::Debug for EngineStateSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineStateSnapshot")
            .field("url", &redact_url_for_error(&self.url))
            .field("node_count", &self.semantic_graph.nodes.len())
            .field(
                "dom_html_bytes",
                &self.dom_html.as_ref().map_or(0, String::len),
            )
            .field("scroll_x", &self.scroll_x)
            .field("scroll_y", &self.scroll_y)
            .field("viewport_zoom", &self.viewport_zoom)
            .field("cookies", &self.cookies)
            .finish()
    }
}

enum SerializeStep {
    Enter(DomNodeId, usize),
    Exit(String),
}

/// Iteratively serializes a [`DomDocument`] arena to bounded HTML without recursion.
#[must_use]
pub(super) fn serialize_dom_html_bounded(dom: &DomDocument, max_bytes: usize) -> String {
    if max_bytes == 0 || dom.nodes.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    let mut stack = vec![SerializeStep::Enter(dom.root, 0)];

    while let Some(step) = stack.pop() {
        if out.len() >= max_bytes {
            break;
        }
        match step {
            SerializeStep::Exit(tag) => {
                let closing = format!("</{tag}>");
                if out.len() + closing.len() <= max_bytes {
                    out.push_str(&closing);
                }
            }
            SerializeStep::Enter(node_id, depth) => {
                if depth > MAX_DOM_DEPTH {
                    continue;
                }
                let Some(node) = dom.nodes.get(node_id) else {
                    continue;
                };
                match &node.data {
                    DomNodeData::Document => {
                        for &child in node.children.iter().rev() {
                            stack.push(SerializeStep::Enter(child, depth + 1));
                        }
                    }
                    DomNodeData::Text(text) => {
                        let escaped = escape_html(text.as_str());
                        push_bounded_str(&mut out, &escaped, max_bytes);
                    }
                    DomNodeData::Element(el) => {
                        let tag = el.tag_name.as_str();
                        let mut open = String::with_capacity(tag.len() + 2);
                        open.push('<');
                        open.push_str(tag);
                        for (attr_name, attr_val) in &el.attributes {
                            open.push(' ');
                            open.push_str(attr_name);
                            open.push_str("=\"");
                            open.push_str(&escape_html(attr_val));
                            open.push('"');
                        }
                        open.push('>');
                        if out.len() + open.len() > max_bytes {
                            break;
                        }
                        out.push_str(&open);
                        let is_void = VOID_HTML_TAGS.contains(&tag);
                        if !is_void {
                            stack.push(SerializeStep::Exit(tag.to_owned()));
                            for &child in node.children.iter().rev() {
                                stack.push(SerializeStep::Enter(child, depth + 1));
                            }
                        }
                    }
                    DomNodeData::Doctype { .. } | DomNodeData::Comment(_) => {}
                }
            }
        }
    }

    out
}

fn push_bounded_str(out: &mut String, piece: &str, max_bytes: usize) {
    let remaining = max_bytes.saturating_sub(out.len());
    if remaining == 0 {
        return;
    }
    if piece.len() <= remaining {
        out.push_str(piece);
        return;
    }
    let mut end = remaining;
    while end > 0 && !piece.is_char_boundary(end) {
        end -= 1;
    }
    out.push_str(&piece[..end]);
}

impl PureRustWebEngine {
    pub(super) fn capture_engine_state_inner(&self) -> EngineStateSnapshot {
        let dom_html = serialize_dom_html_bounded(&self.dom, MAX_ENGINE_SNAPSHOT_HTML_BYTES);
        let cookies = self
            .http_fetcher
            .as_deref()
            .and_then(HttpFetcher::cookie_jar)
            .map(|jar| jar.snapshot_bounded(MAX_ENGINE_SNAPSHOT_COOKIES));
        EngineStateSnapshot::bounded(
            self.url.clone(),
            (*self.graph).clone(),
            (!dom_html.is_empty()).then_some(dom_html),
            (self.scroll_x, self.scroll_y, self.viewport_zoom),
            cookies,
        )
    }

    pub(super) fn restore_engine_state_inner(
        &mut self,
        snapshot: &EngineStateSnapshot,
    ) -> Result<bool, EngineError> {
        let target_url = if snapshot.url.is_empty() {
            "about:blank"
        } else {
            snapshot.url.as_str()
        };
        if let Some(ref html) = snapshot.dom_html {
            self.load_html(target_url, html);
        } else {
            self.url = target_url.to_owned();
            self.graph = std::sync::Arc::new(snapshot.semantic_graph.clone());
            let _ = self.mutation_journal.drain();
        }
        self.scroll_x = if snapshot.scroll_x.is_finite() {
            snapshot.scroll_x
        } else {
            0.0
        };
        self.scroll_y = if snapshot.scroll_y.is_finite() {
            snapshot.scroll_y
        } else {
            0.0
        };
        self.viewport_zoom = if snapshot.viewport_zoom.is_finite() && snapshot.viewport_zoom > 0.0 {
            snapshot.viewport_zoom
        } else {
            1.0
        };
        self.last_snapshot = None;
        self.last_loaded_document = None;
        if let Some(ref cookie_snapshot) = snapshot.cookies
            && let Some(jar) = self
                .http_fetcher
                .as_deref()
                .and_then(HttpFetcher::cookie_jar)
        {
            jar.restore_snapshot(cookie_snapshot);
        }
        Ok(true)
    }
}
