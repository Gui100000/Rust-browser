//! Minimal Pure-Rust RIFF/WAVE fallback audio decoder.

use browser_core::TrustLevel;

use crate::converter::{ConversionLimits, WavHeader, decode_wav_pcm, parse_wav_header};
use crate::normalizer::NormalizerError;

use super::{
    AudioDecodeLimits, AudioDecoder, DecodedAudioInfo, DecodedAudioPcm, non_empty_audio_provenance,
};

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

        Ok(DecodedAudioPcm {
            info: wav_header_to_decoded_info(&parsed.header, provenance),
            pcm_data: parsed.pcm_data,
        })
    }

    fn inspect_audio(
        &self,
        bytes: &[u8],
        mime_or_ext: Option<&str>,
        provenance: &str,
        limits: AudioDecodeLimits,
    ) -> Result<DecodedAudioInfo, NormalizerError> {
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
        let header = parse_wav_header(bytes, conv_limits)
            .map_err(|e| NormalizerError::ConversionFailed(format!("WAV decode failed: {e}")))?;
        Ok(wav_header_to_decoded_info(&header, provenance))
    }
}

pub(super) fn wav_header_to_decoded_info(header: &WavHeader, provenance: &str) -> DecodedAudioInfo {
    let duration_secs = if header.byte_rate > 0 {
        Some(f64::from(header.data_bytes) / f64::from(header.byte_rate))
    } else {
        None
    };
    let codec = if header.audio_format == 3 {
        "pcm_f32le".to_owned()
    } else {
        format!("pcm_s{}le", header.bits_per_sample)
    };
    DecodedAudioInfo {
        mime_type: "audio/wav".to_owned(),
        codec: Some(codec),
        sample_rate: header.sample_rate,
        channels: header.channels,
        bits_per_sample: header.bits_per_sample,
        duration_secs,
        title: None,
        trust: TrustLevel::UntrustedWebContent,
        provenance: non_empty_audio_provenance(provenance),
    }
}
