//! Pure-Rust audio decoding and metadata extraction via [`AudioDecoder`].
//!
//! Provides a unified, resource-bounded decoding abstraction across all targets:
//! - [`SymphoniaAudioDecoder`] (enabled under `#[cfg(feature = "media")]`) decodes MP3, FLAC,
//!   OGG/Vorbis, AAC, ALAC, ADPCM, PCM, WAV, and audio tracks inside ISO MP4 / Matroska / WebM
//!   containers using 100% Pure-Rust `symphonia 0.6`.
//! - [`WavFallbackAudioDecoder`] (always available, including `--no-default-features`) decodes
//!   linear PCM and 32-bit IEEE float RIFF/WAVE streams via `hound` and emits structured
//!   diagnostics for compressed audio codecs when `feature = "media"` is disabled.

#![forbid(unsafe_code)]

use std::fmt;

use browser_core::TrustLevel;
use serde::{Deserialize, Serialize};

use crate::bundle::AudioManifestEntry;
use crate::converter::{
    ConversionLimits, MAX_CONVERSION_INPUT_BYTES, MAX_CONVERSION_OUTPUT_BYTES, decode_wav_pcm,
};
use crate::normalizer::NormalizerError;

/// Default maximum encoded audio input size accepted by [`AudioDecoder`] (32 MiB).
pub const DEFAULT_MAX_AUDIO_INPUT_BYTES: usize = MAX_CONVERSION_INPUT_BYTES;

/// Default maximum decoded PCM output size produced by [`AudioDecoder`] (64 MiB).
///
/// Prevents compressed-audio decompression bombs from exhausting memory.
pub const DEFAULT_MAX_DECODED_PCM_BYTES: usize = MAX_CONVERSION_OUTPUT_BYTES;

/// Resource caps enforced by [`AudioDecoder`] implementations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioDecodeLimits {
    /// Maximum encoded input payload size in bytes.
    pub max_input_bytes: usize,
    /// Maximum decoded PCM payload size in bytes.
    pub max_decoded_pcm_bytes: usize,
}

impl Default for AudioDecodeLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_AUDIO_INPUT_BYTES,
            max_decoded_pcm_bytes: DEFAULT_MAX_DECODED_PCM_BYTES,
        }
    }
}

impl AudioDecodeLimits {
    /// Clamps limits to hard compile-time safety ceilings.
    #[must_use]
    pub fn sanitized(self) -> Self {
        Self {
            max_input_bytes: self.max_input_bytes.min(DEFAULT_MAX_AUDIO_INPUT_BYTES),
            max_decoded_pcm_bytes: self
                .max_decoded_pcm_bytes
                .min(DEFAULT_MAX_DECODED_PCM_BYTES),
        }
    }
}

/// Decoded audio stream metadata extracted from untrusted media bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecodedAudioInfo {
    /// Container or MIME label (e.g. `"audio/mpeg"`, `"audio/flac"`, `"audio/wav"`).
    pub mime_type: String,
    /// Detected audio codec identifier, if known (e.g. `"mp3"`, `"flac"`, `"pcm"`, `"aac"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    /// Sample rate in Hz.
    pub sample_rate: u32,
    /// Number of interleaved audio channels.
    pub channels: u16,
    /// Bits per decoded sample (e.g. `16`, `24`, `32`).
    pub bits_per_sample: u16,
    /// Total duration in seconds, if known from container headers or decoded frame count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_secs: Option<f64>,
    /// Optional track title extracted from container tags (e.g. ID3, Vorbis comments, MP4 meta).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Monotonic taint classification (always [`TrustLevel::UntrustedWebContent`]).
    pub trust: TrustLevel,
    /// Explicit provenance URI or source label.
    pub provenance: String,
}

impl DecodedAudioInfo {
    /// Converts this metadata record into a Layer 1 [`AudioManifestEntry`] for
    /// `audio_manifest.json`.
    #[must_use]
    pub fn to_manifest_entry(
        &self,
        id: impl Into<String>,
        uri: impl Into<String>,
    ) -> AudioManifestEntry {
        AudioManifestEntry {
            id: id.into(),
            uri: uri.into(),
            local_path: None,
            mime_type: self.mime_type.clone(),
            duration_secs: self.duration_secs,
            title: self.title.clone(),
        }
    }

    /// Formats extracted audio metadata as searchable Markdown text for `content.md`.
    #[must_use]
    pub fn searchable_markdown(&self, source_uri: &str) -> String {
        let mut out = String::new();
        out.push_str("# Audio: ");
        if let Some(title) = &self.title
            && !title.trim().is_empty()
        {
            out.push_str(title.trim());
        } else {
            out.push_str(source_uri);
        }
        out.push('\n');

        let mut parts = vec![format!("mime={}", self.mime_type)];
        if let Some(codec) = &self.codec {
            parts.push(format!("codec={codec}"));
        }
        if self.sample_rate > 0 {
            parts.push(format!("sample_rate={}Hz", self.sample_rate));
        }
        if self.channels > 0 {
            parts.push(format!("channels={}", self.channels));
        }
        if self.bits_per_sample > 0 {
            parts.push(format!("bits_per_sample={}", self.bits_per_sample));
        }
        if let Some(dur) = self.duration_secs
            && dur.is_finite()
            && dur >= 0.0
        {
            parts.push(format!("duration={dur:.2}s"));
        }
        out.push_str(&parts.join(" "));
        out.push('\n');
        out
    }
}

/// Decoded audio metadata paired with bounded interleaved linear PCM bytes.
#[derive(Clone, PartialEq)]
pub struct DecodedAudioPcm {
    /// Extracted audio metadata and taint provenance.
    pub info: DecodedAudioInfo,
    /// Interleaved little-endian linear PCM sample bytes (`info.bits_per_sample` per sample).
    pub pcm_data: Vec<u8>,
}

impl fmt::Debug for DecodedAudioPcm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedAudioPcm")
            .field("info", &self.info)
            .field("pcm_bytes", &self.pcm_data.len())
            .finish()
    }
}

/// Object-safe Pure-Rust audio decoding trait shared by `UniversalNormalizer`, `VideoNormalizer`,
/// and `BidirectionalFormatConverter`.
pub trait AudioDecoder: Send + Sync {
    /// Decodes an audio payload into bounded interleaved linear PCM bytes plus metadata.
    fn decode_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioPcm, NormalizerError>;

    /// Extracts audio metadata without retaining full decoded PCM buffers when possible.
    fn inspect_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioInfo, NormalizerError> {
        Ok(self
            .decode_audio(bytes, mime_or_ext, provenance, limits)?
            .info)
    }
}

/// Returns the default [`AudioDecoder`] for the active Cargo feature set:
/// [`SymphoniaAudioDecoder`] when `feature = "media"` is enabled, otherwise
/// [`WavFallbackAudioDecoder`].
#[must_use]
pub fn default_audio_decoder() -> Box<dyn AudioDecoder> {
    #[cfg(feature = "media")]
    {
        Box::new(SymphoniaAudioDecoder)
    }
    #[cfg(not(feature = "media"))]
    {
        Box::new(WavFallbackAudioDecoder)
    }
}

/// Minimal Pure-Rust [`AudioDecoder`] supporting RIFF/WAVE PCM and 32-bit IEEE float streams
/// without optional `symphonia` dependencies.
#[derive(Debug, Default, Clone, Copy)]
pub struct WavFallbackAudioDecoder;

impl AudioDecoder for WavFallbackAudioDecoder {
    fn decode_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioPcm, NormalizerError> {
        let limits = limits.sanitized();
        if bytes.len() > limits.max_input_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "audio input size {} bytes exceeds limit of {} bytes",
                bytes.len(),
                limits.max_input_bytes
            )));
        }
        let is_wav = bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE";
        if !is_wav {
            let hint = mime_or_ext.unwrap_or("unknown");
            return Err(NormalizerError::ConversionFailed(format!(
                "compressed audio decoding for '{hint}' requires the optional 'media' Cargo feature (Symphonia)"
            )));
        }

        let conv_limits = ConversionLimits {
            max_input_bytes: limits.max_input_bytes,
            max_output_bytes: limits.max_decoded_pcm_bytes,
            ..ConversionLimits::default()
        };
        let parsed = decode_wav_pcm(bytes, conv_limits)
            .map_err(|e| NormalizerError::ConversionFailed(format!("WAV decode failed: {e}")))?;

        let duration_secs = if parsed.header.byte_rate > 0 {
            Some(f64::from(parsed.header.data_bytes) / f64::from(parsed.header.byte_rate))
        } else {
            None
        };
        let codec = if parsed.header.audio_format == 3 {
            "pcm_f32le".to_owned()
        } else {
            format!("pcm_s{}le", parsed.header.bits_per_sample)
        };

        Ok(DecodedAudioPcm {
            info: DecodedAudioInfo {
                mime_type: "audio/wav".to_owned(),
                codec: Some(codec),
                sample_rate: parsed.header.sample_rate,
                channels: parsed.header.channels,
                bits_per_sample: parsed.header.bits_per_sample,
                duration_secs,
                title: None,
                trust: TrustLevel::UntrustedWebContent,
                provenance: non_empty_audio_provenance(provenance),
            },
            pcm_data: parsed.pcm_data,
        })
    }
}

fn non_empty_audio_provenance(provenance: &str) -> String {
    if provenance.trim().is_empty() {
        "audio:untrusted".to_owned()
    } else {
        provenance.to_owned()
    }
}

/// 100% Pure-Rust [`AudioDecoder`] backed by `symphonia 0.6`.
///
/// Decodes MP3, FLAC, OGG/Vorbis, AAC, ALAC, ADPCM, PCM, WAV, and unencrypted audio tracks
/// inside MP4/Matroska/WebM containers under strict input and decoded-PCM byte caps.
#[cfg(feature = "media")]
#[derive(Debug, Default, Clone, Copy)]
pub struct SymphoniaAudioDecoder;

#[cfg(feature = "media")]
impl SymphoniaAudioDecoder {
    /// Probes container metadata and demuxes audio track information from an audio or video
    /// container without retaining full PCM sample buffers.
    pub fn probe_tracks(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<Vec<DecodedAudioInfo>, NormalizerError> {
        let limits = limits.sanitized();
        if bytes.len() > limits.max_input_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "audio input size {} bytes exceeds limit of {} bytes",
                bytes.len(),
                limits.max_input_bytes
            )));
        }
        if bytes.is_empty() {
            return Err(NormalizerError::ConversionFailed(
                "audio input payload is empty".to_owned(),
            ));
        }

        let mut format = probe_symphonia_format(bytes, mime_or_ext)?;
        let title = extract_track_title(format.as_mut());
        let default_mime = canonical_audio_mime(mime_or_ext, bytes);
        let prov = non_empty_audio_provenance(provenance);

        let mut out = Vec::new();
        for track in format.tracks() {
            let Some(audio_params) = track.codec_params.as_ref().and_then(|p| p.audio()) else {
                continue;
            };
            let sample_rate = audio_params.sample_rate.unwrap_or(0);
            let channels = audio_params
                .channels
                .as_ref()
                .map(|c| u16::try_from(c.count()).unwrap_or(u16::MAX))
                .unwrap_or(0);
            let bits_per_sample = audio_params
                .bits_per_sample
                .map(|b| u16::try_from(b).unwrap_or(16))
                .unwrap_or(16);
            let duration_secs = compute_track_duration_secs(track, sample_rate);
            out.push(DecodedAudioInfo {
                mime_type: default_mime.clone(),
                codec: Some(format!("{:?}", audio_params.codec)),
                sample_rate,
                channels,
                bits_per_sample,
                duration_secs,
                title: title.clone(),
                trust: TrustLevel::UntrustedWebContent,
                provenance: prov.clone(),
            });
        }

        if out.is_empty() {
            return Err(NormalizerError::ConversionFailed(
                "no decodable audio tracks found in media container".to_owned(),
            ));
        }
        Ok(out)
    }
}

#[cfg(feature = "media")]
impl AudioDecoder for SymphoniaAudioDecoder {
    fn decode_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioPcm, NormalizerError> {
        use symphonia::core::codecs::audio::AudioDecoderOptions;
        use symphonia::core::errors::Error as SymphoniaError;
        use symphonia::core::formats::TrackType;

        let limits = limits.sanitized();
        if bytes.len() > limits.max_input_bytes {
            return Err(NormalizerError::ConversionFailed(format!(
                "audio input size {} bytes exceeds limit of {} bytes",
                bytes.len(),
                limits.max_input_bytes
            )));
        }
        if bytes.is_empty() {
            return Err(NormalizerError::ConversionFailed(
                "audio input payload is empty".to_owned(),
            ));
        }

        let mut format = probe_symphonia_format(bytes, mime_or_ext)?;
        let title = extract_track_title(format.as_mut());

        let (track_id, audio_params, header_duration) = {
            let track = format
                .default_track(TrackType::Audio)
                .or_else(|| {
                    format
                        .tracks()
                        .iter()
                        .find(|t| t.codec_params.as_ref().is_some_and(|p| p.is_audio()))
                })
                .ok_or_else(|| {
                    NormalizerError::ConversionFailed(
                        "no audio track found in media payload".to_owned(),
                    )
                })?;
            let audio_params = track
                .codec_params
                .as_ref()
                .and_then(|p| p.audio())
                .cloned()
                .ok_or_else(|| {
                    NormalizerError::ConversionFailed(
                        "audio track missing codec parameters".to_owned(),
                    )
                })?;
            let sr = audio_params.sample_rate.unwrap_or(0);
            let dur = compute_track_duration_secs(track, sr);
            (track.id, audio_params, dur)
        };

        let mut decoder = symphonia::default::get_codecs()
            .make_audio_decoder(&audio_params, &AudioDecoderOptions::default())
            .map_err(|e| {
                NormalizerError::ConversionFailed(format!("unsupported audio codec: {e}"))
            })?;

        let mut pcm_data: Vec<u8> = Vec::new();
        let mut interleaved_buf: Vec<i16> = Vec::new();
        let mut decoded_sample_rate = audio_params.sample_rate.unwrap_or(0);
        let mut decoded_channels = audio_params
            .channels
            .as_ref()
            .map(|c| u16::try_from(c.count()).unwrap_or(u16::MAX))
            .unwrap_or(0);
        let mut total_decoded_frames: u64 = 0;
        let mut consecutive_decode_errors: usize = 0;
        const MAX_CONSECUTIVE_DECODE_ERRORS: usize = 8;

        loop {
            let packet = match format.next_packet() {
                Ok(Some(packet)) => packet,
                Ok(None) => break,
                Err(SymphoniaError::ResetRequired) => {
                    decoder.reset();
                    continue;
                }
                Err(SymphoniaError::IoError(ref io_err))
                    if io_err.kind() == std::io::ErrorKind::UnexpectedEof =>
                {
                    break;
                }
                Err(err) => {
                    if total_decoded_frames > 0 {
                        break;
                    }
                    return Err(NormalizerError::ConversionFailed(format!(
                        "audio demuxing failed: {err}"
                    )));
                }
            };

            if packet.track_id != track_id {
                continue;
            }

            match decoder.decode(&packet) {
                Ok(audio_buf) => {
                    consecutive_decode_errors = 0;
                    let spec = audio_buf.spec();
                    if decoded_sample_rate == 0 {
                        decoded_sample_rate = spec.rate();
                    }
                    if decoded_channels == 0 {
                        decoded_channels = u16::try_from(spec.channels().count()).unwrap_or(0);
                    }
                    let frame_count = audio_buf.frames();
                    if frame_count == 0 {
                        continue;
                    }
                    total_decoded_frames = total_decoded_frames.saturating_add(frame_count as u64);

                    interleaved_buf.clear();
                    audio_buf.copy_to_vec_interleaved(&mut interleaved_buf);
                    let added_bytes = interleaved_buf.len().saturating_mul(2);
                    let new_len = pcm_data.len().saturating_add(added_bytes);
                    if new_len > limits.max_decoded_pcm_bytes {
                        return Err(NormalizerError::ConversionFailed(format!(
                            "decoded PCM size {new_len} bytes exceeds limit of {} bytes",
                            limits.max_decoded_pcm_bytes
                        )));
                    }
                    pcm_data.reserve(added_bytes);
                    for sample in &interleaved_buf {
                        pcm_data.extend_from_slice(&sample.to_le_bytes());
                    }
                }
                Err(SymphoniaError::DecodeError(msg)) => {
                    consecutive_decode_errors += 1;
                    if consecutive_decode_errors > MAX_CONSECUTIVE_DECODE_ERRORS {
                        return Err(NormalizerError::ConversionFailed(format!(
                            "audio decode failed after repeated errors: {msg}"
                        )));
                    }
                }
                Err(SymphoniaError::ResetRequired) => {
                    decoder.reset();
                }
                Err(err) => {
                    return Err(NormalizerError::ConversionFailed(format!(
                        "audio decode failed: {err}"
                    )));
                }
            }
        }

        if decoded_sample_rate == 0 || decoded_channels == 0 {
            return Err(NormalizerError::ConversionFailed(
                "audio stream did not yield valid sample rate or channel layout".to_owned(),
            ));
        }

        let duration_secs = header_duration.or_else(|| {
            if total_decoded_frames > 0 && decoded_sample_rate > 0 {
                Some(total_decoded_frames as f64 / f64::from(decoded_sample_rate))
            } else {
                None
            }
        });

        Ok(DecodedAudioPcm {
            info: DecodedAudioInfo {
                mime_type: canonical_audio_mime(mime_or_ext, bytes),
                codec: Some(format!("{:?}", audio_params.codec)),
                sample_rate: decoded_sample_rate,
                channels: decoded_channels,
                bits_per_sample: 16,
                duration_secs,
                title,
                trust: TrustLevel::UntrustedWebContent,
                provenance: non_empty_audio_provenance(provenance),
            },
            pcm_data,
        })
    }

    fn inspect_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioInfo, NormalizerError> {
        let mut tracks = self.probe_tracks(bytes, mime_or_ext, provenance, limits)?;
        let first = tracks.remove(0);
        if first.sample_rate > 0 && first.channels > 0 && first.duration_secs.is_some() {
            return Ok(first);
        }
        match self.decode_audio(bytes, mime_or_ext, provenance, limits) {
            Ok(decoded) => Ok(decoded.info),
            Err(_) if first.sample_rate > 0 && first.channels > 0 => Ok(first),
            Err(err) => Err(err),
        }
    }
}

#[cfg(feature = "media")]
fn prevalidate_riff_wave_for_symphonia(bytes: &[u8]) -> Result<(), NormalizerError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Ok(());
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let riff_end = 8usize.saturating_add(riff_size).min(bytes.len());
    let mut offset = 12usize;
    while offset.saturating_add(8) <= riff_end {
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_len = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let data_start = offset + 8;
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            return Err(NormalizerError::ConversionFailed(
                "WAV chunk size overflow".to_owned(),
            ));
        };
        if chunk_id == b"fmt " {
            if data_start.saturating_add(16) > riff_end {
                return Err(NormalizerError::ConversionFailed(
                    "truncated WAV fmt chunk".to_owned(),
                ));
            }
            let channels = u16::from_le_bytes([bytes[data_start + 2], bytes[data_start + 3]]);
            let sample_rate = u32::from_le_bytes([
                bytes[data_start + 4],
                bytes[data_start + 5],
                bytes[data_start + 6],
                bytes[data_start + 7],
            ]);
            let bits_per_sample =
                u16::from_le_bytes([bytes[data_start + 14], bytes[data_start + 15]]);
            if channels == 0 || channels > 64 {
                return Err(NormalizerError::ConversionFailed(format!(
                    "WAV fmt chunk has invalid channel count {channels}"
                )));
            }
            if sample_rate == 0 {
                return Err(NormalizerError::ConversionFailed(
                    "WAV fmt chunk has zero sample rate".to_owned(),
                ));
            }
            if channels.checked_mul(bits_per_sample / 8).is_none() {
                return Err(NormalizerError::ConversionFailed(
                    "WAV fmt chunk block_align multiplication overflow".to_owned(),
                ));
            }
        }
        if data_end > riff_end {
            break;
        }
        offset = data_end.saturating_add(chunk_len & 1).min(riff_end);
    }
    Ok(())
}

#[cfg(feature = "media")]
fn probe_symphonia_format(
    bytes: &[u8],
    mime_or_ext: Option<&str>,
) -> Result<Box<dyn symphonia::core::formats::FormatReader>, NormalizerError> {
    use std::io::Cursor;
    use symphonia::core::formats::FormatOptions;
    use symphonia::core::formats::probe::Hint;
    use symphonia::core::io::{MediaSourceStream, MediaSourceStreamOptions};
    use symphonia::core::meta::MetadataOptions;

    prevalidate_riff_wave_for_symphonia(bytes)?;

    let mut hint = Hint::new();
    if let Some(raw_hint) = mime_or_ext {
        let cleaned = raw_hint
            .split(';')
            .next()
            .unwrap_or(raw_hint)
            .trim()
            .to_ascii_lowercase();
        if cleaned.contains('/') {
            hint.mime_type(&cleaned);
            if let Some(ext) = mime_to_ext(&cleaned) {
                hint.with_extension(ext);
            }
        } else if !cleaned.is_empty() {
            let ext = cleaned.rsplit('.').next().unwrap_or(&cleaned);
            hint.with_extension(ext);
        }
    }

    let cursor = Cursor::new(bytes.to_vec());
    let mss = MediaSourceStream::new(Box::new(cursor), MediaSourceStreamOptions::default());
    symphonia::default::get_probe()
        .probe(
            &hint,
            mss,
            FormatOptions::default(),
            MetadataOptions::default(),
        )
        .map_err(|e| NormalizerError::ConversionFailed(format!("Symphonia probe failed: {e}")))
}

#[cfg(feature = "media")]
fn extract_track_title(format: &mut dyn symphonia::core::formats::FormatReader) -> Option<String> {
    use symphonia::core::meta::StandardTag;

    let meta = format.metadata();
    let rev = meta.current()?;
    for tag in &rev.media.tags {
        if let Some(StandardTag::TrackTitle(title)) = &tag.std {
            let trimmed = title.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(feature = "media")]
fn compute_track_duration_secs(
    track: &symphonia::core::formats::Track,
    sample_rate: u32,
) -> Option<f64> {
    if let (Some(tb), Some(dur)) = (track.time_base, track.duration)
        && let Some(time) = tb.calc_duration(dur)
    {
        return Some(time.as_secs_f64());
    }
    if let Some(frames) = track.num_frames
        && sample_rate > 0
    {
        return Some(frames as f64 / f64::from(sample_rate));
    }
    None
}

#[cfg(feature = "media")]
fn mime_to_ext(mime: &str) -> Option<&'static str> {
    match mime {
        "audio/mpeg" | "audio/mp3" => Some("mp3"),
        "audio/flac" | "audio/x-flac" => Some("flac"),
        "audio/ogg" | "application/ogg" => Some("ogg"),
        "audio/aac" | "audio/x-aac" => Some("aac"),
        "audio/mp4" | "audio/x-m4a" | "video/mp4" | "video/x-m4v" | "video/quicktime" => {
            Some("mp4")
        }
        "audio/wav" | "audio/x-wav" | "audio/wave" => Some("wav"),
        "video/webm" | "audio/webm" => Some("webm"),
        "video/x-matroska" | "audio/x-matroska" => Some("mkv"),
        _ => None,
    }
}

#[cfg(feature = "media")]
fn canonical_audio_mime(mime_or_ext: Option<&str>, bytes: &[u8]) -> String {
    if let Some(raw) = mime_or_ext {
        let cleaned = raw
            .split(';')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
        if cleaned.starts_with("audio/") {
            return cleaned;
        }
        match cleaned.rsplit('.').next().unwrap_or("") {
            "mp3" => return "audio/mpeg".to_owned(),
            "flac" => return "audio/flac".to_owned(),
            "ogg" | "oga" => return "audio/ogg".to_owned(),
            "aac" => return "audio/aac".to_owned(),
            "m4a" => return "audio/mp4".to_owned(),
            "wav" | "wave" => return "audio/wav".to_owned(),
            _ => {}
        }
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return "audio/wav".to_owned();
    }
    if bytes.starts_with(b"fLaC") {
        return "audio/flac".to_owned();
    }
    if bytes.starts_with(b"OggS") {
        return "audio/ogg".to_owned();
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA))
    {
        return "audio/mpeg".to_owned();
    }
    if bytes.len() >= 2 && bytes[0] == 0xFF && matches!(bytes[1], 0xF1 | 0xF9) {
        return "audio/aac".to_owned();
    }
    "audio/octet-stream".to_owned()
}
