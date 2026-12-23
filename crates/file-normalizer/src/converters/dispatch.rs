//! Format dispatch and [`DocumentNormalizer`] implementation for [`UniversalNormalizer`].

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
    PlainTextNormalizer, canonicalize_mime_type,
};
use crate::video::{VideoExtractionLimits, VideoNormalizer};

#[cfg(feature = "documents")]
use super::documents::YolowDocNormalizer;
#[cfg(feature = "pdf")]
use super::documents::YolowPdfNormalizer;
use super::universal::UniversalNormalizer;

impl UniversalNormalizer {
    pub(super) fn normalize_bytes_with_provenance(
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
