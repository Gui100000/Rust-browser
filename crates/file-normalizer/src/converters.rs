//! Pure-Rust document converters (`yolowdoc`, `yolowpdf`), optional image OCR (`ocrs`),
//! and unified `file://` / byte-stream dispatcher ([`UniversalNormalizer`]).

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::audio::{AudioDecodeLimits, default_audio_decoder};
use crate::bundle::{
    AudioManifestEntry, ChannelSelection, FourChannelBundle, FourChannelManifests,
    MediaManifestEntry, NormalizedBundle, ProjectedNormalizedBundle,
};
use crate::diagnostics;
use crate::html::HtmlNormalizer;
use crate::metadata::DEFAULT_METADATA_EMBEDDED_SCAN_BYTES;
use crate::normalizer::{
    DocumentNormalizer, NormalizationHeaders, NormalizationInput, NormalizerError,
    PlainTextNormalizer, canonicalize_mime_type, validate_source_uri,
};
use crate::video::{VideoExtractionLimits, VideoNormalizer};

/// Modular OCR transcription trait for populating `ImageManifestEntry::ocr_text`.
pub trait OcrTranscriber: Send + Sync {
    /// Extracts text from an RGB8 image buffer `(width, height, rgb_bytes)`.
    fn transcribe_rgb8(
        &self,
        width: u32,
        height: u32,
        rgb: &[u8],
    ) -> Result<String, NormalizerError>;
}

/// Default no-op OCR transcriber used when no OCR models are loaded or `ocr` feature is disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopOcrTranscriber;

impl OcrTranscriber for NoopOcrTranscriber {
    fn transcribe_rgb8(
        &self,
        _width: u32,
        _height: u32,
        _rgb: &[u8],
    ) -> Result<String, NormalizerError> {
        Ok(String::new())
    }
}

/// Pure-Rust OCR transcriber backed by `ocrs` (`rten`), zero C/C++ dependencies.
#[cfg(feature = "ocr")]
pub struct OcrsTranscriber {
    engine: ocrs::OcrEngine,
}

#[cfg(feature = "ocr")]
impl std::fmt::Debug for OcrsTranscriber {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OcrsTranscriber").finish_non_exhaustive()
    }
}

#[cfg(feature = "ocr")]
impl OcrsTranscriber {
    /// Creates an [`OcrsTranscriber`] from pre-loaded `ocrs::OcrEngineParams`.
    pub fn from_params(params: ocrs::OcrEngineParams) -> Result<Self, NormalizerError> {
        let engine = ocrs::OcrEngine::new(params)
            .map_err(|e| NormalizerError::ConversionFailed(format!("ocrs init failed: {e}")))?;
        Ok(Self { engine })
    }
}

#[cfg(feature = "ocr")]
impl OcrTranscriber for OcrsTranscriber {
    fn transcribe_rgb8(
        &self,
        width: u32,
        height: u32,
        rgb: &[u8],
    ) -> Result<String, NormalizerError> {
        let img_source = ocrs::ImageSource::from_bytes(rgb, (width, height)).map_err(|e| {
            NormalizerError::ConversionFailed(format!("invalid RGB image for ocrs: {e}"))
        })?;
        let ocr_input = self.engine.prepare_input(img_source).map_err(|e| {
            NormalizerError::ConversionFailed(format!("ocrs prepare_input failed: {e}"))
        })?;
        self.engine
            .get_text(&ocr_input)
            .map_err(|e| NormalizerError::ConversionFailed(format!("ocrs recognition failed: {e}")))
    }
}

/// Pure-Rust Office/CSV/EPUB/RTF/ODF document normalizer backed by `yolowdoc`.
#[cfg(feature = "documents")]
#[derive(Debug, Default, Clone, Copy)]
pub struct YolowDocNormalizer;

#[cfg(feature = "documents")]
impl YolowDocNormalizer {
    /// Converts raw document bytes (DOCX, XLSX, PPTX, CSV, RTF, ODF, EPUB, etc.) to a [`NormalizedBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(source_uri)?;
        self.normalize_bytes_with_provenance(validated_uri, filename_hint, mime_type, bytes)
    }

    pub(crate) fn normalize_bytes_with_provenance(
        &self,
        provenance: String,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let format = yolowdoc::Format::detect(bytes, filename_hint, Some(mime_type))
            .ok_or_else(|| NormalizerError::UnsupportedMimeType(mime_type.to_owned()))?;
        let doc = yolowdoc::convert(bytes, format, &yolowdoc::Options::default())
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowdoc error: {e}")))?;

        let mut bundle = PlainTextNormalizer.normalize_with_provenance(
            provenance,
            "text/markdown",
            &doc.markdown,
        )?;
        bundle.raw.mime_type = mime_type.to_owned();
        Ok(bundle)
    }
}

/// Pure-Rust PDF normalizer backed by `yolowpdf` (multi-column layout reconstruction & math).
#[cfg(feature = "pdf")]
#[derive(Debug, Default, Clone, Copy)]
pub struct YolowPdfNormalizer;

#[cfg(feature = "pdf")]
impl YolowPdfNormalizer {
    /// Converts raw PDF bytes into a [`NormalizedBundle`].
    pub fn normalize_bytes(
        &self,
        source_uri: &str,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(source_uri)?;
        self.normalize_bytes_with_provenance(validated_uri, bytes)
    }

    pub(crate) fn normalize_bytes_with_provenance(
        &self,
        provenance: String,
        bytes: &[u8],
    ) -> Result<NormalizedBundle, NormalizerError> {
        if diagnostics::has_pdf_encrypt_dictionary(bytes, DEFAULT_METADATA_EMBEDDED_SCAN_BYTES) {
            return Err(diagnostics::pdf_encrypted_error());
        }
        let doc = yolowpdf::extract(bytes)
            .map_err(|e| NormalizerError::ConversionFailed(format!("yolowpdf error: {e}")))?;

        let mut bundle = PlainTextNormalizer.normalize_with_provenance(
            provenance,
            "text/markdown",
            &doc.markdown,
        )?;
        bundle.raw.mime_type = "application/pdf".to_owned();
        Ok(bundle)
    }
}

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
    max_bytes: usize,
    allowed_root: Option<PathBuf>,
    ocr_transcriber: Arc<dyn OcrTranscriber>,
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

    fn normalize_bytes_with_provenance(
        &self,
        provenance: String,
        filename_hint: Option<&str>,
        mime_type: &str,
        bytes: &[u8],
    ) -> Result<FourChannelBundle, NormalizerError> {
        if bytes.len() > self.max_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "payload size {} bytes exceeds maximum allowed size of {} bytes",
                bytes.len(),
                self.max_bytes
            )));
        }
        let clean_mime = canonicalize_mime_type(mime_type);

        if HtmlNormalizer.supports_mime(&clean_mime) {
            let content = String::from_utf8_lossy(bytes);
            return HtmlNormalizer.normalize_four_channel_with_provenance(
                provenance,
                &clean_mime,
                &content,
            );
        }

        if PlainTextNormalizer.supports_mime(&clean_mime) {
            let content = String::from_utf8_lossy(bytes);
            let bundle =
                PlainTextNormalizer.normalize_with_provenance(provenance, &clean_mime, &content)?;
            let manifests = bundle.default_manifests();
            return Ok(FourChannelBundle { bundle, manifests });
        }

        if crate::image_ocr::is_supported_image_mime(&clean_mime) {
            return crate::image_ocr::normalize_image_bytes_with_provenance(
                provenance,
                &clean_mime,
                bytes,
                self.max_bytes,
                self.ocr_transcriber.as_ref(),
            );
        }

        if clean_mime.starts_with("audio/") {
            let decoder = default_audio_decoder();
            let limits = AudioDecodeLimits {
                max_input_bytes: self.max_bytes,
                ..AudioDecodeLimits::default()
            };
            let hint = filename_hint.unwrap_or(clean_mime.as_str());
            let info = decoder.inspect_audio(bytes, Some(hint), &provenance, limits)?;
            let markdown = info.searchable_markdown(&provenance);
            let mut bundle = PlainTextNormalizer.normalize_with_provenance(
                provenance.clone(),
                "text/markdown",
                &markdown,
            )?;
            bundle.raw.mime_type = clean_mime.clone();
            bundle.audios.push(MediaManifestEntry {
                uri: provenance.clone(),
                mime_type: info.mime_type.clone(),
                alt_text: info.title.clone(),
            });
            let manifests = FourChannelManifests {
                images: Vec::new(),
                videos: Vec::new(),
                audios: vec![info.to_manifest_entry("aud_1", provenance)],
            };
            return Ok(FourChannelBundle { bundle, manifests });
        }

        if clean_mime.starts_with("video/") {
            let video_normalizer = VideoNormalizer::new()
                .with_limits(VideoExtractionLimits::default().with_max_file_bytes(self.max_bytes));
            let video_manifest = video_normalizer.normalize_container_bytes(
                &provenance,
                Some(&clean_mime),
                bytes,
            )?;
            let markdown = video_manifest.searchable_text();
            let mut bundle = PlainTextNormalizer.normalize_with_provenance(
                provenance.clone(),
                "text/markdown",
                &markdown,
            )?;
            bundle.raw.mime_type = clean_mime.clone();
            bundle.videos.push(MediaManifestEntry {
                uri: video_manifest.source_uri.clone(),
                mime_type: video_manifest.mime_type.clone(),
                alt_text: video_manifest.poster_uri.clone(),
            });

            let handoff_audios =
                video_normalizer.extract_handoff_audio_tracks(bytes, &video_manifest);
            let mut audio_entries: Vec<AudioManifestEntry> =
                Vec::with_capacity(handoff_audios.len());
            for (idx, audio_info) in handoff_audios.into_iter().enumerate() {
                let track_uri = format!("{provenance}#audio-track-{}", idx + 1);
                bundle.audios.push(MediaManifestEntry {
                    uri: track_uri.clone(),
                    mime_type: audio_info.mime_type.clone(),
                    alt_text: audio_info.title.clone(),
                });
                audio_entries
                    .push(audio_info.to_manifest_entry(format!("aud_{}", idx + 1), track_uri));
            }

            let manifests = FourChannelManifests {
                images: Vec::new(),
                videos: vec![video_manifest.to_manifest_entry("vid_1")],
                audios: audio_entries,
            };
            return Ok(FourChannelBundle { bundle, manifests });
        }

        if (clean_mime == "application/pdf" || bytes.starts_with(b"%PDF-"))
            && diagnostics::has_pdf_encrypt_dictionary(bytes, DEFAULT_METADATA_EMBEDDED_SCAN_BYTES)
        {
            return Err(diagnostics::pdf_encrypted_error());
        }

        if diagnostics::is_ole2_legacy_office(bytes) {
            return Err(diagnostics::ole2_legacy_error(filename_hint, &clean_mime));
        }

        #[cfg(feature = "pdf")]
        if clean_mime == "application/pdf" || bytes.starts_with(b"%PDF-") {
            let bundle = YolowPdfNormalizer.normalize_bytes_with_provenance(provenance, bytes)?;
            let manifests = bundle.default_manifests();
            return Ok(FourChannelBundle { bundle, manifests });
        }

        #[cfg(feature = "documents")]
        {
            match YolowDocNormalizer.normalize_bytes_with_provenance(
                provenance,
                filename_hint,
                &clean_mime,
                bytes,
            ) {
                Ok(bundle) => {
                    let manifests = bundle.default_manifests();
                    return Ok(FourChannelBundle { bundle, manifests });
                }
                Err(NormalizerError::UnsupportedMimeType(_)) => {}
                Err(err) => return Err(err),
            }
        }

        Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()))
    }

    fn validate_normalization_input(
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

impl DocumentNormalizer for UniversalNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        let lower = canonicalize_mime_type(mime_type);
        if HtmlNormalizer.supports_mime(&lower)
            || PlainTextNormalizer.supports_mime(&lower)
            || crate::image_ocr::is_supported_image_mime(&lower)
            || lower.starts_with("video/")
        {
            return true;
        }

        #[cfg(feature = "media")]
        if lower.starts_with("audio/") {
            return true;
        }

        #[cfg(not(feature = "media"))]
        if matches!(lower.as_str(), "audio/wav" | "audio/x-wav" | "audio/wave") {
            return true;
        }

        #[cfg(feature = "pdf")]
        if lower == "application/pdf" {
            return true;
        }

        #[cfg(feature = "documents")]
        if lower == "text/csv"
            || lower.contains("officedocument")
            || matches!(
                lower.as_str(),
                "application/rtf"
                    | "application/epub+zip"
                    | "application/vnd.oasis.opendocument.text"
                    | "application/vnd.oasis.opendocument.spreadsheet"
                    | "application/vnd.oasis.opendocument.presentation"
            )
        {
            return true;
        }

        false
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        self.validate_normalization_input(input)?;

        if HtmlNormalizer.supports_mime(&input.mime_type) {
            return HtmlNormalizer.normalize(input);
        }

        if PlainTextNormalizer.supports_mime(&input.mime_type) {
            return PlainTextNormalizer.normalize(input);
        }

        Ok(self
            .normalize_bytes(
                &input.source_uri,
                None,
                &input.mime_type,
                input.content.as_bytes(),
            )?
            .bundle)
    }

    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        self.validate_normalization_input(input)?;

        if HtmlNormalizer.supports_mime(&input.mime_type) {
            return HtmlNormalizer.normalize_projected(input, selection);
        }

        if PlainTextNormalizer.supports_mime(&input.mime_type) {
            return PlainTextNormalizer.normalize_projected(input, selection);
        }

        Ok(self
            .normalize_bytes(
                &input.source_uri,
                None,
                &input.mime_type,
                input.content.as_bytes(),
            )?
            .bundle
            .project(selection))
    }

    fn normalize_projected_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        self.validate_normalization_input(input)?;

        if HtmlNormalizer.supports_mime(&input.mime_type) {
            return HtmlNormalizer.normalize_projected_with_headers(
                input,
                response_headers,
                selection,
            );
        }

        if PlainTextNormalizer.supports_mime(&input.mime_type) {
            return PlainTextNormalizer.normalize_projected_with_headers(
                input,
                response_headers,
                selection,
            );
        }

        Ok(self
            .normalize_with_headers(input, response_headers)?
            .project(selection))
    }
}

fn infer_mime_from_path(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html".to_owned(),
        Some("xhtml") => "application/xhtml+xml".to_owned(),
        Some("md" | "markdown") => "text/markdown".to_owned(),
        Some("txt" | "rs" | "py" | "yaml" | "yml" | "toml" | "json") => "text/plain".to_owned(),
        Some("csv") => "text/csv".to_owned(),
        Some("pdf") => "application/pdf".to_owned(),
        Some("docx") => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned()
        }
        Some("xlsx") => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_owned()
        }
        Some("pptx") => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_owned()
        }
        Some("odt") => "application/vnd.oasis.opendocument.text".to_owned(),
        Some("ods") => "application/vnd.oasis.opendocument.spreadsheet".to_owned(),
        Some("odp") => "application/vnd.oasis.opendocument.presentation".to_owned(),
        Some("rtf") => "application/rtf".to_owned(),
        Some("epub") => "application/epub+zip".to_owned(),
        Some("mp3") => "audio/mpeg".to_owned(),
        Some("flac") => "audio/flac".to_owned(),
        Some("ogg" | "oga") => "audio/ogg".to_owned(),
        Some("aac") => "audio/aac".to_owned(),
        Some("m4a") => "audio/mp4".to_owned(),
        Some("wav" | "wave") => "audio/wav".to_owned(),
        Some("mp4" | "m4v") => "video/mp4".to_owned(),
        Some("mov") => "video/quicktime".to_owned(),
        Some("webm") => "video/webm".to_owned(),
        Some("mkv") => "video/x-matroska".to_owned(),
        Some("png") => "image/png".to_owned(),
        Some("jpg" | "jpeg") => "image/jpeg".to_owned(),
        Some("webp") => "image/webp".to_owned(),
        Some("gif") => "image/gif".to_owned(),
        Some("pnm") => "image/x-portable-anymap".to_owned(),
        _ => "application/octet-stream".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use browser_core::TrustLevel;

    use super::*;

    #[cfg(feature = "documents")]
    #[test]
    fn yolowdoc_normalizes_csv_into_markdown_table() {
        let csv = b"name,status\nRust,pure\n";
        let fc = UniversalNormalizer::default()
            .normalize_bytes(
                "https://example.org/stats.csv",
                Some("stats.csv"),
                "text/csv",
                csv,
            )
            .expect("csv should normalize via yolowdoc");
        assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(fc.bundle.provenance, "https://example.org/stats.csv");
        assert!(
            fc.bundle.markdown.contains("| name | status |"),
            "unexpected markdown: {}",
            fc.bundle.markdown
        );
        assert!(fc.bundle.markdown.contains("| Rust | pure |"));
    }

    #[test]
    fn universal_normalizer_handles_local_file_path() {
        let path = std::env::temp_dir().join(format!(
            "rust_browser_local_doc_{}.html",
            std::process::id()
        ));
        std::fs::write(
            &path,
            "<html><body><h1>Local File</h1><pre><code>  indented()</code></pre></body></html>",
        )
        .unwrap();

        let fc = UniversalNormalizer::default()
            .normalize_file(&path)
            .expect("local html file should normalize");
        assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
        assert!(
            fc.bundle.provenance.starts_with("file://") && !fc.bundle.provenance.is_empty(),
            "local file provenance must be non-empty: {}",
            fc.bundle.provenance
        );
        assert!(fc.bundle.markdown.contains("# Local File"));
        assert_eq!(fc.bundle.code_blocks.len(), 1);
        assert_eq!(fc.bundle.code_blocks[0].content, "  indented()");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_oversized_bytes_and_files() {
        let normalizer = UniversalNormalizer::default().with_max_bytes(16);
        let err = normalizer
            .normalize_bytes("https://example.org/big", None, "text/plain", &[b'a'; 17])
            .expect_err("oversized byte slice should be rejected");
        assert!(matches!(err, NormalizerError::ConversionFailed(_)));

        let path =
            std::env::temp_dir().join(format!("rust_browser_oversized_{}.txt", std::process::id()));
        std::fs::write(&path, "0123456789abcdef_extra").unwrap();
        let err = normalizer
            .normalize_file(&path)
            .expect_err("oversized file should be rejected");
        assert!(matches!(err, NormalizerError::ConversionFailed(_)));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rejects_directories_and_enforces_allowed_root_including_symlinks() {
        let base_dir =
            std::env::temp_dir().join(format!("rust_browser_root_guard_{}", std::process::id()));
        let allowed_dir = base_dir.join("allowed");
        let outside_dir = base_dir.join("outside");
        let _ = std::fs::remove_dir_all(&base_dir);
        std::fs::create_dir_all(&allowed_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let inside_file = allowed_dir.join("ok.txt");
        let outside_file = outside_dir.join("secret.txt");
        std::fs::write(&inside_file, "hello").unwrap();
        std::fs::write(&outside_file, "secret").unwrap();

        let normalizer = UniversalNormalizer::with_limits(
            DEFAULT_MAX_INGESTION_BYTES,
            Some(allowed_dir.clone()),
        );

        // Directory itself must be rejected as non-regular file.
        let dir_err = normalizer
            .normalize_file(&allowed_dir)
            .expect_err("directory should be rejected");
        assert!(matches!(dir_err, NormalizerError::ConversionFailed(_)));

        // File inside allowed root succeeds.
        let ok = normalizer
            .normalize_file(&inside_file)
            .expect("file inside allowed root should succeed");
        assert!(ok.bundle.markdown.contains("hello"));

        // File outside allowed root fails.
        let out_err = normalizer
            .normalize_file(&outside_file)
            .expect_err("file outside allowed root should be rejected");
        assert!(matches!(out_err, NormalizerError::ConversionFailed(_)));

        // Symlink inside allowed root pointing outside allowed root must fail after canonicalization.
        #[cfg(unix)]
        {
            let escape_link = allowed_dir.join("escape.txt");
            std::os::unix::fs::symlink(&outside_file, &escape_link).unwrap();
            let sym_err = normalizer
                .normalize_file(&escape_link)
                .expect_err("symlink escaping allowed root must be rejected");
            assert!(matches!(sym_err, NormalizerError::ConversionFailed(_)));
        }

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn universal_normalizer_dispatches_html_plain_and_markdown_directly() {
        let normalizer = UniversalNormalizer::default();

        // HTML dispatch (including MIME parameters).
        let html_input = NormalizationInput {
            source_uri: "https://example.org/page".to_owned(),
            mime_type: "text/html; charset=utf-8".to_owned(),
            content: "<html><body><h1>Direct HTML</h1><pre><code class=\"language-python\">def f():\n    return 42</code></pre></body></html>".to_owned(),
        };
        let html_bundle = normalizer
            .normalize(&html_input)
            .expect("HTML should dispatch directly");
        assert!(html_bundle.markdown.contains("# Direct HTML"));
        assert_eq!(html_bundle.code_blocks.len(), 1);
        assert_eq!(
            html_bundle.code_blocks[0].content,
            "def f():\n    return 42"
        );

        // Plain text dispatch (exact MIME and parameterized MIME).
        let plain_input = NormalizationInput {
            source_uri: "https://example.org/notes.txt".to_owned(),
            mime_type: "text/plain".to_owned(),
            content: "Hello plain text".to_owned(),
        };
        let plain_bundle = normalizer
            .normalize(&plain_input)
            .expect("plain text should dispatch directly");
        assert_eq!(plain_bundle.markdown, "Hello plain text");
        assert_eq!(plain_bundle.raw.mime_type, "text/plain");
        assert_eq!(plain_bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(plain_bundle.provenance, "https://example.org/notes.txt");

        let plain_param_input = NormalizationInput {
            source_uri: "https://example.org/notes_utf8.txt".to_owned(),
            mime_type: "TEXT/PLAIN; charset=utf-8".to_owned(),
            content: "Hello utf8 text".to_owned(),
        };
        let plain_param_bundle = normalizer
            .normalize(&plain_param_input)
            .expect("parameterized plain text should normalize");
        assert_eq!(plain_param_bundle.markdown, "Hello utf8 text");
        assert_eq!(plain_param_bundle.raw.mime_type, "text/plain");
        assert_eq!(plain_param_bundle.trust, TrustLevel::UntrustedWebContent);

        // Markdown dispatch with preserved code indentation.
        let md_input = NormalizationInput {
            source_uri: "https://example.org/readme.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: "# Title\n\n```rust\nfn main() {\n    println!(\"ok\");\n}\n```\n".to_owned(),
        };
        let md_bundle = normalizer
            .normalize(&md_input)
            .expect("markdown should dispatch directly");
        assert_eq!(md_bundle.code_blocks.len(), 1);
        assert_eq!(
            md_bundle.code_blocks[0].content,
            "fn main() {\n    println!(\"ok\");\n}"
        );
        assert_eq!(md_bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(md_bundle.provenance, "https://example.org/readme.md");

        // Enforce max_bytes limit on direct normalize() path as well.
        let bounded = UniversalNormalizer::default().with_max_bytes(8);
        let err = bounded
            .normalize(&plain_input)
            .expect_err("oversized NormalizationInput should be rejected");
        assert!(matches!(err, NormalizerError::ConversionFailed(_)));

        // Disallowed URI schemes must be rejected on both normalize() and normalize_bytes().
        for bad_uri in [
            "file:///etc/hosts",
            "javascript:alert(1)",
            "data:text/plain,hi",
            "",
        ] {
            let bad_input = NormalizationInput {
                source_uri: bad_uri.to_owned(),
                mime_type: "text/plain".to_owned(),
                content: "hi".to_owned(),
            };
            assert!(matches!(
                normalizer.normalize(&bad_input),
                Err(NormalizerError::InvalidSourceUri(_))
            ));
            assert!(matches!(
                normalizer.normalize_bytes(bad_uri, None, "text/plain", b"hi"),
                Err(NormalizerError::InvalidSourceUri(_))
            ));
        }
    }

    #[test]
    fn supports_mime_matches_cargo_features() {
        let normalizer = UniversalNormalizer::default();

        // Always supported across --no-default-features and --all-features.
        for mime in [
            "text/html",
            "text/html; charset=utf-8",
            "text/plain",
            "text/markdown",
            "image/png",
            "image/jpeg",
            "image/webp",
            "image/gif",
            "image/x-portable-anymap",
            "video/mp4",
            "video/webm",
            "audio/wav",
            "audio/x-wav",
            "audio/wave",
            "AUDIO/WAV; codecs=1",
        ] {
            assert!(
                normalizer.supports_mime(mime),
                "{mime} should always be supported"
            );
        }

        // Gated on `feature = "media"`.
        for mime in ["audio/mpeg", "audio/flac", "audio/ogg", "audio/aac"] {
            assert_eq!(
                normalizer.supports_mime(mime),
                cfg!(feature = "media"),
                "{mime} support must match feature = \"media\""
            );
        }

        // Gated on `feature = "pdf"`.
        for mime in ["application/pdf", "application/pdf; version=1.7"] {
            assert_eq!(
                normalizer.supports_mime(mime),
                cfg!(feature = "pdf"),
                "{mime} support must match feature = \"pdf\""
            );
        }

        // Gated on `feature = "documents"`.
        for mime in [
            "text/csv",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.oasis.opendocument.text",
            "application/vnd.oasis.opendocument.spreadsheet",
            "application/vnd.oasis.opendocument.presentation",
            "application/vnd.oasis.opendocument.text; charset=utf-8",
            "application/rtf",
            "application/epub+zip",
        ] {
            assert_eq!(
                normalizer.supports_mime(mime),
                cfg!(feature = "documents"),
                "{mime} support must match feature = \"documents\""
            );
        }

        // Never supported.
        assert!(!normalizer.supports_mime("application/octet-stream"));
        assert!(!normalizer.supports_mime("image/bmp"));

        // Preserve existing error contract: compressed audio without `media` still yields ConversionFailed.
        #[cfg(not(feature = "media"))]
        {
            let err = normalizer
                .normalize_bytes(
                    "https://example.org/track.flac",
                    Some("track.flac"),
                    "audio/flac",
                    b"fLaC\x00\x00\x00\x22",
                )
                .expect_err("compressed audio without media feature must fail closed");
            assert!(matches!(err, NormalizerError::ConversionFailed(_)));
        }
    }

    #[test]
    fn infers_opendocument_mime_types_from_extensions() {
        for (file, expected) in [
            ("report.odt", "application/vnd.oasis.opendocument.text"),
            (
                "BUDGET.ODS",
                "application/vnd.oasis.opendocument.spreadsheet",
            ),
            (
                "deck.odp",
                "application/vnd.oasis.opendocument.presentation",
            ),
        ] {
            assert_eq!(infer_mime_from_path(Path::new(file)), expected);
        }
    }

    #[test]
    fn dispatches_pdf_magic_bytes_and_rejects_encrypted_pdfs_fail_closed() {
        let normalizer = UniversalNormalizer::default();
        let encrypted =
            b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Encrypt 3 0 R >>\n%%EOF";
        let enc_err = normalizer
            .normalize_bytes(
                "https://example.org/secret",
                None,
                "application/octet-stream",
                encrypted,
            )
            .expect_err("encrypted PDF must be rejected before dispatch");
        assert!(matches!(
            enc_err,
            NormalizerError::DrmOrEncryptedContent { ref format, .. } if format == "pdf"
        ));

        let mut pdf = Vec::from(&b"%PDF-1.4\n"[..]);
        let objects: [&[u8]; 5] = [
            b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
            b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
            b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
            b"4 0 obj << /Length 44 >> stream\nBT /F1 12 Tf 10 100 Td (Hello Pure Rust PDF) Tj ET\nendstream endobj\n",
            b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        ];
        let mut offsets = Vec::with_capacity(objects.len());
        for obj in objects {
            offsets.push(pdf.len());
            pdf.extend_from_slice(obj);
        }
        let xref_pos = pdf.len();
        pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
        for off in offsets {
            pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer << /Size 6 /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").as_bytes(),
        );

        let octet_res = normalizer.normalize_bytes(
            "https://example.org/download",
            None,
            "application/octet-stream",
            &pdf,
        );
        let path = std::env::temp_dir().join(format!("rust_browser_pdf_{}", std::process::id()));
        std::fs::write(&path, &pdf).unwrap();
        let file_res = normalizer.normalize_file(&path);
        let _ = std::fs::remove_file(&path);

        #[cfg(feature = "pdf")]
        {
            for fc in [
                octet_res.expect("application/octet-stream PDF should dispatch to yolowpdf"),
                file_res.expect("extensionless local PDF should dispatch to yolowpdf"),
            ] {
                assert_eq!(fc.bundle.raw.mime_type, "application/pdf");
                assert!(fc.bundle.markdown.contains("Hello Pure Rust PDF"));
            }
        }
        #[cfg(not(feature = "pdf"))]
        for res in [octet_res, file_res] {
            assert!(matches!(res, Err(NormalizerError::UnsupportedMimeType(_))));
        }
    }
}
