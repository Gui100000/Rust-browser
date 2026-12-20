#![forbid(unsafe_code)]
//! 100% Pure-Rust **Bidirectional Media & File Format Conversion Pipeline**.
//!
//! Provides deterministic, resource-bounded, in-process conversions across documents,
//! structured data, images, and audio/video containers without external C/C++ libraries:
//!
//! - **Documents & Text:** `Markdown <-> Html <-> PlainText` (preserving 100% `<pre>`/`<code>`
//!   indentation when `preserve_code_indentation` is enabled) and `FourChannelBundle` interop.
//! - **Tabular Data:** `Json <-> Csv` for tabular arrays of objects with full RFC 4180 quoting
//!   and escaping.
//! - **Images:** `RawRgba <-> Ppm` (P6 binary PPM) and `RawRgba <-> Png` / `Ppm <-> Png`
//!   (Pure-Rust CRC-32, Adler-32, and stored-block zlib PNG codec).
//! - **Video Containers:** `PngFrameSequence` (`PFS1`) `<->` `AviPng` (`RIFF/AVI MPNG`) matching
//!   `web-engine`'s Pure-Rust recorder formats byte-for-byte, plus validated single-frame
//!   extraction.
//! - **Audio Containers:** `Wav` PCM (`RIFF/WAVE`) header encode/decode validation and metadata
//!   extraction.
//! - **External Codecs (`mp4`, `webm`, `mp3`, `pdf`, `docx`, etc.):** Fail closed on
//!   [`DeviceClass::Phone`] and [`DeviceClass::Tablet`]; on [`DeviceClass::Desktop`], return a
//!   structured, shell-free [`ConversionRoute::RequiresDesktopConverterFallback`] descriptor so
//!   callers can route execution through `DesktopOsTerminalRunner` only after explicit
//!   human-in-the-loop (HITL) approval.

mod avi_png;
mod fallback;
mod image;
mod structured;
mod text;
mod types;
mod video_audio;

#[cfg(test)]
mod tests;

pub use self::types::{
    ConversionDirection, ConversionError, ConversionLimits, ConversionRequest, ConversionResult,
    ConversionRoute, DeviceClass, ExtractedMediaFrame, MAX_CONVERSION_INPUT_BYTES,
    MAX_CONVERSION_OUTPUT_BYTES, MAX_CSV_COLUMNS, MAX_CSV_ROWS, MAX_EXTERNAL_FORMAT_LEN,
    MAX_IMAGE_DIMENSION, MAX_MEDIA_FRAMES, MAX_WAV_CHANNELS, MAX_WAV_SAMPLE_RATE,
    MIN_WAV_SAMPLE_RATE, MediaFormat, MediaMetadata, ParsedWav, WavHeader,
};
pub(crate) use self::video_audio::parse_wav_header;
pub use self::video_audio::{decode_wav_pcm, encode_wav_pcm};

use crate::bundle::NormalizedBundle;
use crate::html::HtmlNormalizer;
use crate::metadata::{FileMetadataInspector, FileMetadataReport, MetadataInspectionConfig};
use crate::normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
use browser_core::TrustLevel;

use self::avi_png::{AviPngHeader, decode_avi_png, encode_avi_png, inspect_avi_png_header};
use self::fallback::handle_external_codec;
use self::image::{
    checked_pixel_bytes, decode_image_to_rgba, decode_png_to_rgba, encode_rgba_png,
    encode_rgba_to_format, ppm_to_rgba, rgba_to_ppm, validate_dimensions, validate_png_header,
};
use self::structured::{csv_to_json, format_rfc4180_csv, json_to_csv, parse_rfc4180_csv};
use self::text::{
    INTERNAL_CONVERTER_URI, html_to_markdown, markdown_to_html, markdown_to_plain_text,
    non_empty_provenance, normalize_line_endings, plain_text_to_html, require_utf8, sanitize_html,
    strip_fenced_code_indentation,
};
use self::video_audio::{ParsedFrameContainer, decode_pfs1, encode_pfs1, encode_wav_with_format};

pub(crate) fn decode_png_to_rgba_for_internal(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    decode_png_to_rgba(bytes, limits)
}

pub(crate) fn encode_rgba_png_for_internal(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    encode_rgba_png(width, height, rgba, limits)
}

pub(crate) fn decode_pfs1_for_internal(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    decode_pfs1(bytes, limits)
}

pub(crate) fn encode_pfs1_for_internal(
    width: u32,
    height: u32,
    fps: u8,
    deduplicated_frame_count: u32,
    frames: &[ExtractedMediaFrame],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    encode_pfs1(width, height, fps, deduplicated_frame_count, frames, limits)
}

pub(crate) fn decode_avi_png_for_internal(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    decode_avi_png(bytes, limits)
}

pub(crate) fn inspect_avi_png_header_for_internal(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<AviPngHeader, ConversionError> {
    inspect_avi_png_header(bytes, limits)
}

pub(crate) fn encode_avi_png_for_internal(
    width: u32,
    height: u32,
    fps: u8,
    frames: &[ExtractedMediaFrame],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    encode_avi_png(width, height, fps, frames, limits)
}

/// Pure-Rust bidirectional document, image, and media format converter with strict resource caps,
/// taint propagation, and device-aware external fallback policy.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     BidirectionalFormatConverter, ConversionRequest, ConversionRoute, MediaFormat,
/// };
///
/// let converter = BidirectionalFormatConverter::new();
/// let md = b"# Hello\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n".to_vec();
/// let req = ConversionRequest::new(MediaFormat::Markdown, MediaFormat::Html, md);
/// let res = converter.convert(&req).expect("Markdown -> Html succeeds");
///
/// assert_eq!(res.route, ConversionRoute::PureRustInProcess);
/// let html = String::from_utf8(res.output_bytes).expect("valid UTF-8");
/// assert!(html.contains("<pre><code class=\"language-rust\">"));
/// assert!(html.contains("    println!"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BidirectionalFormatConverter {
    limits: ConversionLimits,
}

impl Default for BidirectionalFormatConverter {
    fn default() -> Self {
        Self::new()
    }
}

impl BidirectionalFormatConverter {
    /// Creates a new converter using the default hard resource ceilings.
    #[must_use]
    pub fn new() -> Self {
        Self {
            limits: ConversionLimits::default(),
        }
    }

    /// Creates a new converter with custom resource limits (clamped to hard compile-time ceilings).
    #[must_use]
    pub fn with_limits(limits: ConversionLimits) -> Self {
        Self {
            limits: limits.sanitized(),
        }
    }

    /// Returns the active sanitized [`ConversionLimits`].
    #[must_use]
    pub const fn limits(&self) -> ConversionLimits {
        self.limits
    }

    /// Returns `true` if `source -> target` is handled deterministically in-process in Pure Rust.
    #[must_use]
    pub fn can_convert_in_process(source: &MediaFormat, target: &MediaFormat) -> bool {
        if source.is_external() || target.is_external() {
            return false;
        }
        if matches!(
            (source, target),
            (
                MediaFormat::Mp3 | MediaFormat::Flac | MediaFormat::Ogg | MediaFormat::Aac,
                MediaFormat::Wav | MediaFormat::Json,
            )
        ) {
            return cfg!(feature = "media");
        }
        matches!(
            (source, target),
            (
                MediaFormat::PlainText
                    | MediaFormat::Markdown
                    | MediaFormat::Html
                    | MediaFormat::FourChannelBundle,
                MediaFormat::PlainText
                    | MediaFormat::Markdown
                    | MediaFormat::Html
                    | MediaFormat::FourChannelBundle,
            ) | (MediaFormat::FourChannelBundle, MediaFormat::Json)
                | (MediaFormat::Json, MediaFormat::Json | MediaFormat::Csv)
                | (MediaFormat::Csv, MediaFormat::Csv | MediaFormat::Json)
                | (
                    MediaFormat::RawRgba
                        | MediaFormat::Ppm
                        | MediaFormat::Png
                        | MediaFormat::Jpeg
                        | MediaFormat::Webp
                        | MediaFormat::Gif,
                    MediaFormat::RawRgba
                        | MediaFormat::Ppm
                        | MediaFormat::Png
                        | MediaFormat::Jpeg
                        | MediaFormat::Webp
                        | MediaFormat::Gif,
                )
                | (
                    MediaFormat::PngFrameSequence | MediaFormat::AviPng | MediaFormat::Png,
                    MediaFormat::PngFrameSequence | MediaFormat::AviPng | MediaFormat::Png,
                )
                | (MediaFormat::Wav, MediaFormat::Wav | MediaFormat::Json)
        )
    }

    /// Converts `request` according to its effective `(source, target)` formats, enforcing resource
    /// caps, indentation preservation, taint propagation, and device-aware external fallback policy.
    pub fn convert(
        &self,
        request: &ConversionRequest,
    ) -> Result<ConversionResult, ConversionError> {
        let input_len = request.payload.len();
        if input_len > self.limits.max_input_bytes {
            return Err(ConversionError::InputTooLarge {
                actual: input_len,
                max: self.limits.max_input_bytes,
            });
        }

        let (source, target) = request.effective_formats();

        // External / unsupported codecs: fail closed on Phone/Tablet, structured fallback on Desktop.
        if source.is_external() || target.is_external() {
            return handle_external_codec(request, source, target);
        }

        let mut out_meta = request.metadata.clone();
        let mut out_trust = request.trust;

        let output_bytes = match (source, target) {
            // --- Documents & Text: Markdown <-> Html <-> PlainText <-> FourChannelBundle ---
            (MediaFormat::PlainText, MediaFormat::PlainText) => {
                let text = require_utf8(&request.payload)?;
                normalize_line_endings(text).into_bytes()
            }
            (MediaFormat::Markdown, MediaFormat::Markdown) => {
                let text = require_utf8(&request.payload)?;
                if request.preserve_code_indentation {
                    normalize_line_endings(text).into_bytes()
                } else {
                    strip_fenced_code_indentation(&normalize_line_endings(text)).into_bytes()
                }
            }
            (MediaFormat::Html, MediaFormat::Html) => {
                let text = require_utf8(&request.payload)?;
                sanitize_html(text).into_bytes()
            }
            (MediaFormat::Markdown, MediaFormat::Html) => {
                let md = require_utf8(&request.payload)?;
                markdown_to_html(md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::Html, MediaFormat::Markdown) => {
                let html = require_utf8(&request.payload)?;
                html_to_markdown(html, &request.provenance, request.preserve_code_indentation)?
                    .into_bytes()
            }
            (MediaFormat::Markdown, MediaFormat::PlainText) => {
                let md = require_utf8(&request.payload)?;
                markdown_to_plain_text(md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::PlainText, MediaFormat::Markdown) => {
                let text = require_utf8(&request.payload)?;
                normalize_line_endings(text).into_bytes()
            }
            (MediaFormat::Html, MediaFormat::PlainText) => {
                let html = require_utf8(&request.payload)?;
                let md =
                    html_to_markdown(html, &request.provenance, request.preserve_code_indentation)?;
                markdown_to_plain_text(&md, request.preserve_code_indentation).into_bytes()
            }
            (MediaFormat::PlainText, MediaFormat::Html) => {
                let text = require_utf8(&request.payload)?;
                plain_text_to_html(text, request.preserve_code_indentation).into_bytes()
            }
            (
                MediaFormat::PlainText | MediaFormat::Markdown | MediaFormat::Html,
                MediaFormat::FourChannelBundle,
            ) => {
                let text = require_utf8(&request.payload)?;
                let mut bundle = match source {
                    MediaFormat::Html => {
                        HtmlNormalizer
                            .normalize_four_channel_with_provenance(
                                non_empty_provenance(&request.provenance, &request.metadata),
                                "text/html",
                                text,
                            )
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
                            .bundle
                    }
                    MediaFormat::Markdown | MediaFormat::PlainText => {
                        let input = NormalizationInput {
                            source_uri: INTERNAL_CONVERTER_URI.to_owned(),
                            mime_type: source.mime_type(),
                            content: text.to_owned(),
                        };
                        let mut b = PlainTextNormalizer
                            .normalize(&input)
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
                        if !request.provenance.is_empty() {
                            b.provenance.clone_from(&request.provenance);
                        }
                        b
                    }
                    other => {
                        return Err(ConversionError::UnsupportedConversion {
                            source_format: other.clone(),
                            target_format: MediaFormat::FourChannelBundle,
                            reason: "unexpected source format for FourChannelBundle conversion"
                                .to_owned(),
                        });
                    }
                };
                // Never upgrade trust: preserve the lowest (most-tainted) level.
                bundle.trust = bundle.trust.min(request.trust);
                serde_json::to_vec(&bundle)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }
            (
                MediaFormat::FourChannelBundle,
                MediaFormat::FourChannelBundle
                | MediaFormat::Markdown
                | MediaFormat::Html
                | MediaFormat::PlainText
                | MediaFormat::Json,
            ) => {
                let bundle: NormalizedBundle = serde_json::from_slice(&request.payload)
                    .map_err(|e| ConversionError::MalformedInput(format!("invalid bundle: {e}")))?;
                // Preserve taint monotonically across bundle unpacking.
                out_trust = request.trust.min(bundle.trust);
                match target {
                    MediaFormat::FourChannelBundle | MediaFormat::Json => {
                        let mut propagated = bundle;
                        propagated.trust = out_trust;
                        serde_json::to_vec(&propagated)
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
                    }
                    MediaFormat::Markdown => {
                        if request.preserve_code_indentation {
                            bundle.markdown.into_bytes()
                        } else {
                            strip_fenced_code_indentation(&bundle.markdown).into_bytes()
                        }
                    }
                    MediaFormat::Html => {
                        markdown_to_html(&bundle.markdown, request.preserve_code_indentation)
                            .into_bytes()
                    }
                    MediaFormat::PlainText => {
                        markdown_to_plain_text(&bundle.markdown, request.preserve_code_indentation)
                            .into_bytes()
                    }
                    other => {
                        return Err(ConversionError::UnsupportedConversion {
                            source_format: MediaFormat::FourChannelBundle,
                            target_format: other.clone(),
                            reason: "unexpected target format for FourChannelBundle conversion"
                                .to_owned(),
                        });
                    }
                }
            }

            // --- Tabular Data: Json <-> Csv ---
            (MediaFormat::Json, MediaFormat::Json) => {
                let val: serde_json::Value = serde_json::from_slice(&request.payload)
                    .map_err(|e| ConversionError::MalformedInput(format!("invalid JSON: {e}")))?;
                serde_json::to_vec(&val)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }
            (MediaFormat::Json, MediaFormat::Csv) => {
                let csv = json_to_csv(&request.payload, self.limits)?;
                csv.into_bytes()
            }
            (MediaFormat::Csv, MediaFormat::Json) => {
                let csv = require_utf8(&request.payload)?;
                csv_to_json(csv, self.limits)?
            }
            (MediaFormat::Csv, MediaFormat::Csv) => {
                let csv = require_utf8(&request.payload)?;
                let rows = parse_rfc4180_csv(csv, self.limits)?;
                format_rfc4180_csv(&rows, self.limits)?.into_bytes()
            }

            // --- Images: RawRgba <-> Ppm <-> Png <-> Jpeg <-> Webp <-> Gif ---
            (MediaFormat::RawRgba, MediaFormat::RawRgba) => {
                let (w, h) = self.require_rgba_dimensions(&request.metadata, &request.payload)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                request.payload.clone()
            }
            (
                MediaFormat::RawRgba,
                dst @ (MediaFormat::Ppm
                | MediaFormat::Png
                | MediaFormat::Jpeg
                | MediaFormat::Webp
                | MediaFormat::Gif),
            ) => {
                let (w, h) = self.require_rgba_dimensions(&request.metadata, &request.payload)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                encode_rgba_to_format(w, h, &request.payload, dst, self.limits)?
            }
            (MediaFormat::Png, MediaFormat::Png) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                request.payload.clone()
            }
            (
                src @ (MediaFormat::Ppm
                | MediaFormat::Png
                | MediaFormat::Jpeg
                | MediaFormat::Webp
                | MediaFormat::Gif),
                MediaFormat::RawRgba,
            ) => {
                let (w, h, rgba) = if *src == MediaFormat::Ppm {
                    ppm_to_rgba(&request.payload, self.limits)?
                } else {
                    decode_image_to_rgba(&request.payload, src, self.limits)?
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                rgba
            }
            (
                src @ (MediaFormat::Ppm
                | MediaFormat::Png
                | MediaFormat::Jpeg
                | MediaFormat::Webp
                | MediaFormat::Gif),
                dst @ (MediaFormat::Ppm
                | MediaFormat::Png
                | MediaFormat::Jpeg
                | MediaFormat::Webp
                | MediaFormat::Gif),
            ) => {
                let (w, h, rgba) = if *src == MediaFormat::Ppm {
                    ppm_to_rgba(&request.payload, self.limits)?
                } else {
                    decode_image_to_rgba(&request.payload, src, self.limits)?
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                if *dst == MediaFormat::Ppm {
                    rgba_to_ppm(w, h, &rgba, self.limits)?
                } else {
                    encode_rgba_to_format(w, h, &rgba, dst, self.limits)?
                }
            }

            // --- Video Frame Containers: PFS1 <-> AviPng <-> Png ---
            (MediaFormat::PngFrameSequence, MediaFormat::AviPng) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_avi_png(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::AviPng, MediaFormat::PngFrameSequence) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_pfs1(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    0,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::PngFrameSequence, MediaFormat::PngFrameSequence) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_pfs1(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    parsed.deduplicated_frame_count,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::AviPng, MediaFormat::AviPng) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                out_meta.width = Some(parsed.width);
                out_meta.height = Some(parsed.height);
                out_meta.fps = Some(parsed.fps);
                out_meta.frame_count = Some(u32::try_from(parsed.frames.len()).unwrap_or(u32::MAX));
                encode_avi_png(
                    parsed.width,
                    parsed.height,
                    parsed.fps,
                    &parsed.frames,
                    self.limits,
                )?
            }
            (MediaFormat::PngFrameSequence, MediaFormat::Png) => {
                let parsed = decode_pfs1(&request.payload, self.limits)?;
                let first = parsed.frames.into_iter().next().ok_or_else(|| {
                    ConversionError::MalformedInput("PFS1 container has zero frames".to_owned())
                })?;
                out_meta.width = Some(first.width);
                out_meta.height = Some(first.height);
                out_meta.frame_count = Some(1);
                first.png_bytes
            }
            (MediaFormat::AviPng, MediaFormat::Png) => {
                let parsed = decode_avi_png(&request.payload, self.limits)?;
                let first = parsed.frames.into_iter().next().ok_or_else(|| {
                    ConversionError::MalformedInput("AVI MPNG container has zero frames".to_owned())
                })?;
                out_meta.width = Some(first.width);
                out_meta.height = Some(first.height);
                out_meta.frame_count = Some(1);
                first.png_bytes
            }
            (MediaFormat::Png, MediaFormat::PngFrameSequence) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                let fps = request.metadata.fps.unwrap_or(1).clamp(1, 60);
                let frame = ExtractedMediaFrame {
                    timestamp_ms: 0,
                    duration_ms: 1_000 / u64::from(fps),
                    semantic_root_hash: 0,
                    pixel_hash: 0,
                    width: w,
                    height: h,
                    som_marker_count: 0,
                    png_bytes: request.payload.clone(),
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                out_meta.fps = Some(fps);
                out_meta.frame_count = Some(1);
                encode_pfs1(w, h, fps, 0, &[frame], self.limits)?
            }
            (MediaFormat::Png, MediaFormat::AviPng) => {
                let (w, h) = validate_png_header(&request.payload, self.limits)?;
                let fps = request.metadata.fps.unwrap_or(1).clamp(1, 60);
                let frame = ExtractedMediaFrame {
                    timestamp_ms: 0,
                    duration_ms: 1_000 / u64::from(fps),
                    semantic_root_hash: 0,
                    pixel_hash: 0,
                    width: w,
                    height: h,
                    som_marker_count: 0,
                    png_bytes: request.payload.clone(),
                };
                out_meta.width = Some(w);
                out_meta.height = Some(h);
                out_meta.fps = Some(fps);
                out_meta.frame_count = Some(1);
                encode_avi_png(w, h, fps, &[frame], self.limits)?
            }

            // --- Audio: Wav PCM/float validation & compressed audio decoding via Symphonia ---
            (MediaFormat::Wav, MediaFormat::Wav) => {
                let parsed = decode_wav_pcm(&request.payload, self.limits)?;
                out_meta.sample_rate = Some(parsed.header.sample_rate);
                out_meta.channels = Some(parsed.header.channels);
                out_meta.bits_per_sample = Some(parsed.header.bits_per_sample);
                encode_wav_with_format(
                    parsed.header.sample_rate,
                    parsed.header.channels,
                    parsed.header.bits_per_sample,
                    parsed.header.audio_format,
                    &parsed.pcm_data,
                    self.limits,
                )?
            }
            (MediaFormat::Wav, MediaFormat::Json) => {
                let parsed = decode_wav_pcm(&request.payload, self.limits)?;
                out_meta.sample_rate = Some(parsed.header.sample_rate);
                out_meta.channels = Some(parsed.header.channels);
                out_meta.bits_per_sample = Some(parsed.header.bits_per_sample);
                serde_json::to_vec(&parsed.header)
                    .map_err(|e| ConversionError::MalformedInput(e.to_string()))?
            }
            (
                src @ (MediaFormat::Mp3 | MediaFormat::Flac | MediaFormat::Ogg | MediaFormat::Aac),
                dst @ (MediaFormat::Wav | MediaFormat::Json),
            ) => {
                #[cfg(feature = "media")]
                {
                    use crate::audio::{AudioDecodeLimits, AudioDecoder, SymphoniaAudioDecoder};

                    let decode_limits = AudioDecodeLimits {
                        max_input_bytes: self.limits.max_input_bytes,
                        max_decoded_pcm_bytes: self.limits.max_output_bytes,
                    };
                    let decoded = SymphoniaAudioDecoder
                        .decode_audio(
                            &request.payload,
                            Some(src.extension()),
                            &request.provenance,
                            decode_limits,
                        )
                        .map_err(|e| ConversionError::MalformedInput(e.to_string()))?;
                    out_trust = out_trust.min(decoded.info.trust);
                    out_meta.sample_rate = Some(decoded.info.sample_rate);
                    out_meta.channels = Some(decoded.info.channels);
                    out_meta.bits_per_sample = Some(decoded.info.bits_per_sample);
                    match dst {
                        MediaFormat::Wav => encode_wav_pcm(
                            decoded.info.sample_rate,
                            decoded.info.channels,
                            decoded.info.bits_per_sample,
                            &decoded.pcm_data,
                            self.limits,
                        )?,
                        MediaFormat::Json => serde_json::to_vec(&decoded.info)
                            .map_err(|e| ConversionError::MalformedInput(e.to_string()))?,
                        _ => unreachable!(),
                    }
                }
                #[cfg(not(feature = "media"))]
                {
                    return handle_external_codec(request, src, dst);
                }
            }

            // --- Unsupported in-process pair ---
            (src, dst) => {
                return Err(ConversionError::UnsupportedConversion {
                    source_format: src.clone(),
                    target_format: dst.clone(),
                    reason: format!(
                        "no Pure-Rust in-process converter is defined for {} -> {}",
                        src.extension(),
                        dst.extension()
                    ),
                });
            }
        };

        if output_bytes.len() > self.limits.max_output_bytes {
            return Err(ConversionError::OutputTooLarge {
                actual: output_bytes.len(),
                max: self.limits.max_output_bytes,
            });
        }

        let output_byte_count = output_bytes.len();
        Ok(ConversionResult {
            output_bytes,
            source_format: source.clone(),
            target_format: target.clone(),
            route: ConversionRoute::PureRustInProcess,
            metadata: out_meta,
            input_byte_count: input_len,
            output_byte_count,
            trust: out_trust,
            provenance: request.provenance.clone(),
        })
    }

    /// Inspects any imported, converted, or exported payload bytes and returns a
    /// [`FileMetadataReport`] using default anti-DoS and redaction bounds.
    #[must_use]
    pub fn inspect_metadata(
        &self,
        bytes: &[u8],
        filename_hint: Option<&str>,
        trust: TrustLevel,
        provenance: impl Into<String>,
    ) -> FileMetadataReport {
        FileMetadataInspector::new().inspect(bytes, filename_hint, trust, provenance)
    }

    /// Inspects `bytes` with explicit format/media hints and custom [`MetadataInspectionConfig`].
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn inspect_metadata_with_config(
        &self,
        bytes: &[u8],
        declared_format: Option<&MediaFormat>,
        filename_hint: Option<&str>,
        media_hint: Option<&MediaMetadata>,
        trust: TrustLevel,
        provenance: impl Into<String>,
        config: MetadataInspectionConfig,
    ) -> FileMetadataReport {
        FileMetadataInspector::with_config(config).inspect_with_format(
            bytes,
            declared_format,
            filename_hint,
            media_hint,
            trust,
            provenance,
        )
    }

    /// Converts `request` and immediately inspects the output bytes to attach a
    /// [`FileMetadataReport`] preserving monotonic taint and provenance.
    pub fn convert_with_metadata(
        &self,
        request: &ConversionRequest,
    ) -> Result<(ConversionResult, FileMetadataReport), ConversionError> {
        let result = self.convert(request)?;
        let report = result.inspect_output_metadata();
        Ok((result, report))
    }

    /// Extracts and validates all PNG frames from a `PFS1` or `RIFF/AVI MPNG` container.
    pub fn extract_frames(
        &self,
        format: &MediaFormat,
        bytes: &[u8],
    ) -> Result<Vec<ExtractedMediaFrame>, ConversionError> {
        if bytes.len() > self.limits.max_input_bytes {
            return Err(ConversionError::InputTooLarge {
                actual: bytes.len(),
                max: self.limits.max_input_bytes,
            });
        }
        match format {
            MediaFormat::PngFrameSequence => Ok(decode_pfs1(bytes, self.limits)?.frames),
            MediaFormat::AviPng => Ok(decode_avi_png(bytes, self.limits)?.frames),
            other => Err(ConversionError::UnsupportedConversion {
                source_format: other.clone(),
                target_format: MediaFormat::Png,
                reason: "frame extraction only supports PngFrameSequence (PFS1) and AviPng"
                    .to_owned(),
            }),
        }
    }

    fn require_rgba_dimensions(
        &self,
        metadata: &MediaMetadata,
        payload: &[u8],
    ) -> Result<(u32, u32), ConversionError> {
        let width = metadata
            .width
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width: 0,
                height: metadata.height.unwrap_or(0),
                reason: "RawRgba conversion requires metadata.width".to_owned(),
            })?;
        let height = metadata
            .height
            .ok_or_else(|| ConversionError::InvalidDimensions {
                width,
                height: 0,
                reason: "RawRgba conversion requires metadata.height".to_owned(),
            })?;
        validate_dimensions(width, height, self.limits.max_dimension)?;
        let expected = checked_pixel_bytes(width, height, 4, self.limits.max_dimension)?;
        if payload.len() != expected {
            return Err(ConversionError::MalformedInput(format!(
                "RawRgba payload length {} does not match {}x{}x4 ({expected} bytes)",
                payload.len(),
                width,
                height
            )));
        }
        Ok((width, height))
    }
}

// ---------------------------------------------------------------------------
// Safe little/big-endian primitive readers
// ---------------------------------------------------------------------------

pub(super) fn read_u16_le(bytes: &[u8], offset: usize) -> Result<u16, ConversionError> {
    let slice: [u8; 2] = bytes
        .get(offset..offset + 2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u16".to_owned()))?;
    Ok(u16::from_le_bytes(slice))
}

pub(super) fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, ConversionError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_le_bytes(slice))
}

pub(super) fn read_u32_be(bytes: &[u8], offset: usize) -> Result<u32, ConversionError> {
    let slice: [u8; 4] = bytes
        .get(offset..offset + 4)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u32".to_owned()))?;
    Ok(u32::from_be_bytes(slice))
}

pub(super) fn read_u64_le(bytes: &[u8], offset: usize) -> Result<u64, ConversionError> {
    let slice: [u8; 8] = bytes
        .get(offset..offset + 8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| ConversionError::MalformedInput("unexpected EOF reading u64".to_owned()))?;
    Ok(u64::from_le_bytes(slice))
}
