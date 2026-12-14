//! Pure-Rust async `MediaDescriber` trait and metadata/alt-text description scaffolding.
//!
//! Designed so Phase 2+ OCR (`ocrs`) and Phase 6 multimodal ML (`candle` + `symphonia`)
//! backends can plug in cleanly behind [`MediaDescriber`].

#![warn(missing_docs)]

/// Async media description trait, error types, and Phase 1 metadata fallback describer.
pub mod describer;
/// Media asset modality, input metadata, and structured description output types.
pub mod metadata;

pub use describer::{BoxFuture, MediaDescriber, MediaError, MetadataFallbackDescriber};
pub use metadata::{MediaDescription, MediaKind, MediaMetadata};
