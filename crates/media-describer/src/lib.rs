//! Pure-Rust async `MediaDescriber` trait and metadata/alt-text description scaffolding.
//!
//! Designed so OCR (`ocrs`) and local multimodal ML (`candle-core`)
//! backends plug in cleanly behind [`MediaDescriber`].
//!
//! # Example
//!
//! ```rust
//! use std::task::{Context, Poll, Waker};
//!
//! use media_describer::{
//!     MediaDescriber, MediaKind, MediaMetadata, MetadataFallbackDescriber,
//! };
//!
//! let describer = MetadataFallbackDescriber;
//! let metadata = MediaMetadata {
//!     uri: "https://example.org/logo.png".to_owned(),
//!     kind: MediaKind::Image,
//!     mime_type: "image/png".to_owned(),
//!     width: Some(256),
//!     height: Some(256),
//!     duration_ms: None,
//!     alt_text: Some("Rust Browser Logo".to_owned()),
//! };
//!
//! let mut fut = describer.describe(&metadata);
//! let mut cx = Context::from_waker(Waker::noop());
//! let description = match fut.as_mut().poll(&mut cx) {
//!     Poll::Ready(res) => res.expect("metadata fallback should succeed"),
//!     Poll::Pending => panic!("metadata fallback future resolves immediately"),
//! };
//! assert_eq!(description.summary, "Rust Browser Logo");
//! ```

#![forbid(unsafe_code)]
#![deny(rustdoc::broken_intra_doc_links)]
#![warn(missing_docs)]

/// Async media description trait, error types, and Phase 1 metadata fallback describer.
pub mod describer;
/// Media asset modality, input metadata, and structured description output types.
pub mod metadata;
/// Functional and visual web page description generator for humans, AI agents, and LLMs.
pub mod site_description;

#[cfg(feature = "candle")]
pub use describer::CandleCaptioningSeam;
#[cfg(feature = "ocr")]
pub use describer::OcrsMediaDescriber;
pub use describer::{BoxFuture, MediaDescriber, MediaError, MetadataFallbackDescriber};
pub use metadata::{
    MAX_MEDIA_PAYLOAD_BYTES, MediaDescription, MediaKind, MediaMetadata, MediaPayload,
    MediaPayloadFormat,
};
pub use site_description::{
    ControlKind, ControlState, DEFAULT_MAX_OUTPUT_BYTES, DescribedFeature,
    FunctionalVisualSiteDescriber, InteractiveFeatureDescriptor, RegionFeatureGroup,
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
    SpatialRegion, ViewportDimensions, VisualBounds, VisualSectionDescriptor, sanitize_multiline,
    sanitize_single_line, truncate_utf8_bytes,
};
