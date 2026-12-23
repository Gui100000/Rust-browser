//! Resource data types discovered in document order during HTML parsing.

use super::super::DomNodeId;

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

/// Ordered collection of stylesheets, scripts, and images discovered in a [`crate::dom::DomDocument`].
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
