//! Pure-Rust async `MediaDescriber` trait and metadata/alt-text description scaffolding.
//!
//! Designed so Phase 2+ OCR (`ocrs`) and Phase 6 multimodal ML (`candle` + `symphonia`)
//! backends can plug in cleanly behind [`MediaDescriber`].

pub mod describer;
pub mod metadata;

pub use describer::{BoxFuture, MediaDescriber, MediaError, MetadataFallbackDescriber};
pub use metadata::{MediaDescription, MediaKind, MediaMetadata};
