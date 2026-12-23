#![forbid(unsafe_code)]

//! Ordered DOM subresource discovery for stylesheets, scripts, and images.
//!
//! Extracts `<style>`, `<link rel="stylesheet" href>`, inline `<script>`, external
//! `<script src>`, and `<img src>` references in deterministic document tree order while
//! bounding traversal depth by [`super::MAX_DOM_DEPTH`].

mod collect;
mod css_media;
mod types;

#[cfg(test)]
mod tests;

pub(super) use self::collect::{
    collect_document_resources, merge_fetched_stylesheets, merge_fetched_stylesheets_by,
};
pub use self::types::{DocumentResources, ImageResource, ScriptResource, StylesheetResource};
