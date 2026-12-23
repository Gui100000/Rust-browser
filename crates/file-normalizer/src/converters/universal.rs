//! [`UniversalNormalizer`] configuration, bounded local file ingestion, and input validation.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::bundle::FourChannelBundle;
use crate::normalizer::{NormalizationInput, NormalizerError, validate_source_uri};

use super::mime::infer_mime_from_path;
use super::ocr::{NoopOcrTranscriber, OcrTranscriber};

/// Default maximum payload size accepted by [`UniversalNormalizer`] (32 MiB).
pub const DEFAULT_MAX_INGESTION_BYTES: usize = 32 * 1024 * 1024;

/// Unified Pure-Rust dispatcher normalizing HTML, Markdown/plain text, Office/CSV (`yolowdoc`),
/// PDF (`yolowpdf`), raster images (`image` + [`OcrTranscriber`]), and `file://` local files into
/// 4-channel bundles.
///
/// Enforces regular-file validation, a bounded maximum payload size (defaulting to
/// [`DEFAULT_MAX_INGESTION_BYTES`]), and an optional canonical allowed-root directory boundary.
#[derive(Clone)]
pub struct UniversalNormalizer {
    pub(super) max_bytes: usize,
    pub(super) allowed_root: Option<PathBuf>,
    pub(super) ocr_transcriber: Arc<dyn OcrTranscriber>,
}

impl fmt::Debug for UniversalNormalizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UniversalNormalizer")
            .field("max_bytes", &self.max_bytes)
            .field("allowed_root", &self.allowed_root)
            .finish_non_exhaustive()
    }
}

impl Default for UniversalNormalizer {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_INGESTION_BYTES,
            allowed_root: None,
            ocr_transcriber: Arc::new(NoopOcrTranscriber),
        }
    }
}

impl UniversalNormalizer {
    /// Creates a [`UniversalNormalizer`] with default ingestion limits (32 MiB cap, no root restriction).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`UniversalNormalizer`] with an explicit byte limit and optional allowed root directory.
    #[must_use]
    pub fn with_limits(max_bytes: usize, allowed_root: Option<PathBuf>) -> Self {
        Self {
            max_bytes,
            allowed_root,
            ocr_transcriber: Arc::new(NoopOcrTranscriber),
        }
    }

    /// Returns a copy of this normalizer configured with a custom [`OcrTranscriber`].
    #[must_use]
    pub fn with_ocr_transcriber(mut self, transcriber: Arc<dyn OcrTranscriber>) -> Self {
        self.ocr_transcriber = transcriber;
        self
    }

    /// Returns a copy of this normalizer with a custom maximum payload size in bytes.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Returns a copy of this normalizer restricted to files inside `root`.
    #[must_use]
    pub fn with_allowed_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.allowed_root = Some(root.into());
        self
    }

    /// Returns the configured maximum payload size in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns the configured allowed root directory, if any.
    #[must_use]
    pub fn allowed_root(&self) -> Option<&Path> {
        self.allowed_root.as_deref()
    }

    /// Normalizes a local filesystem path (or `file://` URI) by inferring its MIME type.
    ///
    /// Rejects non-regular files (directories, FIFOs, sockets, devices), paths escaping the
    /// configured allowed root after canonicalization, and files exceeding `max_bytes`.
    pub fn normalize_file(&self, path: &Path) -> Result<FourChannelBundle, NormalizerError> {
        let symlink_meta = std::fs::symlink_metadata(path).map_err(|e| {
            NormalizerError::ConversionFailed(format!("failed to stat {}: {e}", path.display()))
        })?;
        if !symlink_meta.file_type().is_symlink() && !symlink_meta.is_file() {
            return Err(NormalizerError::ConversionFailed(format!(
                "refusing to read non-regular file {}",
                path.display()
            )));
        }

        let canonical_path = std::fs::canonicalize(path).map_err(|e| {
            NormalizerError::ConversionFailed(format!(
                "failed to canonicalize {}: {e}",
                path.display()
            ))
        })?;

        let meta = std::fs::metadata(&canonical_path).map_err(|e| {
            NormalizerError::ConversionFailed(format!(
                "failed to inspect {}: {e}",
                canonical_path.display()
            ))
        })?;
        if !meta.is_file() {
            return Err(NormalizerError::ConversionFailed(format!(
                "refusing to read non-regular file {}",
                canonical_path.display()
            )));
        }

        if let Some(ref root) = self.allowed_root {
            let canonical_root = std::fs::canonicalize(root).map_err(|e| {
                NormalizerError::ConversionFailed(format!(
                    "failed to canonicalize allowed root {}: {e}",
                    root.display()
                ))
            })?;
            if !canonical_path.starts_with(&canonical_root) {
                return Err(NormalizerError::ConversionFailed(format!(
                    "path {} is outside allowed root {}",
                    canonical_path.display(),
                    canonical_root.display()
                )));
            }
        }

        if meta.len() > self.max_bytes as u64 {
            return Err(NormalizerError::ConversionFailed(format!(
                "file {} ({} bytes) exceeds maximum allowed size of {} bytes",
                canonical_path.display(),
                meta.len(),
                self.max_bytes
            )));
        }

        let file = File::open(&canonical_path).map_err(|e| {
            NormalizerError::ConversionFailed(format!(
                "failed to open {}: {e}",
                canonical_path.display()
            ))
        })?;
        let opened_meta = file.metadata().map_err(|e| {
            NormalizerError::ConversionFailed(format!(
                "failed to inspect opened file {}: {e}",
                canonical_path.display()
            ))
        })?;
        if !opened_meta.is_file() {
            return Err(NormalizerError::ConversionFailed(format!(
                "refusing to read non-regular file {}",
                canonical_path.display()
            )));
        }

        let cap_hint = (opened_meta.len().min(self.max_bytes as u64) as usize).min(64 * 1024);
        let mut bytes = Vec::with_capacity(cap_hint);
        let limit = (self.max_bytes as u64).saturating_add(1);
        file.take(limit).read_to_end(&mut bytes).map_err(|e| {
            NormalizerError::ConversionFailed(format!(
                "failed to read {}: {e}",
                canonical_path.display()
            ))
        })?;
        if bytes.len() > self.max_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "file {} exceeds maximum allowed size of {} bytes",
                canonical_path.display(),
                self.max_bytes
            )));
        }

        let provenance = format!("file://{}", canonical_path.display());
        let filename = path
            .file_name()
            .or_else(|| canonical_path.file_name())
            .and_then(|s| s.to_str());
        let mime = infer_mime_from_path(path);
        self.normalize_bytes_with_provenance(provenance, filename, &mime, &bytes)
    }

    /// Normalizes arbitrary raw bytes with a MIME type into a [`FourChannelBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<FourChannelBundle, NormalizerError> {
        let validated_uri = validate_source_uri(source_uri)?;
        self.normalize_bytes_with_provenance(validated_uri, filename_hint, mime_type, bytes)
    }

    pub(super) fn validate_normalization_input(
        &self,
        input: &NormalizationInput,
    ) -> Result<(), NormalizerError> {
        let _ = validate_source_uri(&input.source_uri)?;
        if input.content.len() > self.max_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "payload size {} bytes exceeds maximum allowed size of {} bytes",
                input.content.len(),
                self.max_bytes
            )));
        }
        Ok(())
    }
}
