//! Pure-Rust audio decoding and metadata extraction via [`AudioDecoder`].
//!
//! Provides a unified, resource-bounded decoding abstraction across all targets:
//! - `SymphoniaAudioDecoder` (enabled under `#[cfg(feature = "media")]`) decodes MP3, FLAC,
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
use crate::converter::{MAX_CONVERSION_INPUT_BYTES, MAX_CONVERSION_OUTPUT_BYTES};
use crate::normalizer::NormalizerError;

#[cfg(feature = "media")]
mod symphonia_decoder;
#[cfg(feature = "media")]
mod symphonia_helpers;
#[cfg(test)]
mod tests;
mod wav_fallback;

#[cfg(feature = "media")]
pub use symphonia_decoder::SymphoniaAudioDecoder;
pub use wav_fallback::WavFallbackAudioDecoder;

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
/// `SymphoniaAudioDecoder` when `feature = "media"` is enabled, otherwise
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

pub(super) fn non_empty_audio_provenance(provenance: &str) -> String {
    if provenance.trim().is_empty() {
        "audio:untrusted".to_owned()
    } else {
        provenance.to_owned()
    }
}
