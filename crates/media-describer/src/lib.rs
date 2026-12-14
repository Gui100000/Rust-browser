//! Pure-Rust async `MediaDescriber` trait and metadata/alt-text description scaffolding.
//!
//! Designed so Phase 2+ OCR (`ocrs`) and Phase 6 multimodal ML (`candle` + `symphonia`)
//! backends can plug in cleanly behind [`MediaDescriber`].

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
