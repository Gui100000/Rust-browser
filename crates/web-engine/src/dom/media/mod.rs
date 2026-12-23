#![forbid(unsafe_code)]

//! Pure-Rust CSS `@media` query parsing, bounded block extraction, and
//! responsive / WCAG 2.2 accessibility media-feature evaluation backed by
//! `muskitty-css-parser`.
//!
//! Supports CSS Media Queries Level 3 (`min-width`, `max-width`, `orientation`,
//! `prefers-*`) and Level 4 range operators (`<`, `<=`, `>`, `>=`, `=`, including
//! double-bounded intervals such as `(400px <= width <= 800px)`).
//!
//! All evaluation is 100% Pure Rust, iterative (zero unbounded recursion), and
//! fail-closed on unknown or malformed queries.

mod context;
mod eval;
mod range;
mod stylesheet;

pub use self::context::{
    MediaOrientation, MediaQueryContext, PreferredColorScheme, PreferredContrast,
    PreferredReducedMotion,
};
pub use self::eval::evaluate_media_query_list;
pub(super) use self::stylesheet::{parse_stylesheet_rules_with_media, truncate_utf8};

/// Maximum CSS stylesheet byte length processed by the `@media` extractor (1 MiB).
pub const MAX_MEDIA_CSS_BYTES: usize = 1024 * 1024;

/// Maximum nested `@media` block depth before deeper blocks are skipped.
pub const MAX_MEDIA_NESTING_DEPTH: usize = 16;

/// Maximum byte length of a single `@media` prelude query list.
pub const MAX_MEDIA_QUERY_LENGTH: usize = 4096;

/// Maximum comma-separated queries or `and`-joined feature terms evaluated per `@media` rule.
pub const MAX_MEDIA_QUERY_CLAUSES: usize = 64;

/// Default root font size in CSS pixels used to resolve `em` and `rem` media lengths.
pub const DEFAULT_ROOT_FONT_SIZE_PX: f32 = 16.0;
