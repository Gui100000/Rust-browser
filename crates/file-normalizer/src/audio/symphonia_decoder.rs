//! Symphonia-backed Pure-Rust audio decoder (`#[cfg(feature = "media")]`).

use browser_core::TrustLevel;

use crate::converter::{ConversionError, ConversionLimits, parse_wav_header};
use crate::normalizer::NormalizerError;

use super::symphonia_helpers::{
    canonical_audio_mime, compute_track_duration_secs, extract_track_title, probe_symphonia_format,
};
use super::wav_fallback::wav_header_to_decoded_info;
use super::{
    AudioDecodeLimits, AudioDecoder, DecodedAudioInfo, DecodedAudioPcm, non_empty_audio_provenance,
};

/// 100% Pure-Rust [`AudioDecoder`] backed by `symphonia 0.6`.
///
/// Decodes MP3, FLAC, OGG/Vorbis, AAC, ALAC, ADPCM, PCM, WAV, and unencrypted audio tracks
/// inside MP4/Matroska/WebM containers under strict input and decoded-PCM byte caps.
#[derive(Debug, Default, Clone, Copy)]
pub struct SymphoniaAudioDecoder;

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

        // Zero-copy WAV fast path: parse RIFF/WAVE headers directly without copying `bytes` into
        // Symphonia or allocating PCM buffers.
        let is_wav = bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE";
        if is_wav {
            let conv_limits = ConversionLimits {
                max_input_bytes: limits.max_input_bytes,
                max_output_bytes: limits.max_decoded_pcm_bytes,
                ..ConversionLimits::default()
            };
            match parse_wav_header(bytes, conv_limits) {
                Ok(header) => return Ok(wav_header_to_decoded_info(&header, provenance)),
                Err(ConversionError::OutputTooLarge { actual, max }) => {
                    return Err(NormalizerError::ConversionFailed(format!(
                        "decoded PCM size {actual} bytes exceeds limit of {max} bytes"
                    )));
                }
                Err(_) => {
                    // Fall through to Symphonia for non-PCM WAV codecs (e.g. ADPCM) or strict
                    // Symphonia diagnostics.
                }
            }
        }

        // Probe once via Symphonia and inspect the selected audio track without calling
        // `decode_audio` or retaining decoded PCM buffers.
        let mut format = probe_symphonia_format(bytes, mime_or_ext)?;
        let title = extract_track_title(format.as_mut());
        let mime_type = canonical_audio_mime(mime_or_ext, bytes);
        let prov = non_empty_audio_provenance(provenance);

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
                        "no decodable audio tracks found in media container".to_owned(),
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

        let mut sample_rate = audio_params.sample_rate.unwrap_or(0);
        let mut channels = audio_params
            .channels
            .as_ref()
            .map(|c| u16::try_from(c.count()).unwrap_or(u16::MAX))
            .unwrap_or(0);
        let bits_per_sample = audio_params
            .bits_per_sample
            .map(|b| u16::try_from(b).unwrap_or(16))
            .unwrap_or(16);

        let header_info = DecodedAudioInfo {
            mime_type: mime_type.clone(),
            codec: Some(format!("{:?}", audio_params.codec)),
            sample_rate,
            channels,
            bits_per_sample,
            duration_secs: header_duration,
            title: title.clone(),
            trust: TrustLevel::UntrustedWebContent,
            provenance: prov.clone(),
        };

        if sample_rate > 0 && channels > 0 && header_duration.is_some() {
            return Ok(header_info);
        }

        // Scan packets on the already-probed FormatReader without retaining PCM buffers,
        // bounded by `limits.max_decoded_pcm_bytes` and packet/error caps.
        let mut decoder = match symphonia::default::get_codecs()
            .make_audio_decoder(&audio_params, &AudioDecoderOptions::default())
        {
            Ok(dec) => dec,
            Err(_) if sample_rate > 0 && channels > 0 => return Ok(header_info),
            Err(err) => {
                return Err(NormalizerError::ConversionFailed(format!(
                    "unsupported audio codec: {err}"
                )));
            }
        };

        let mut total_decoded_frames: u64 = 0;
        let mut estimated_pcm_bytes: usize = 0;
        let mut consecutive_decode_errors: usize = 0;
        let mut packets_scanned: usize = 0;
        let mut scan_capped = false;
        const MAX_CONSECUTIVE_DECODE_ERRORS: usize = 8;
        const MAX_INSPECT_PACKETS: usize = 65_536;

        loop {
            if packets_scanned >= MAX_INSPECT_PACKETS {
                scan_capped = true;
                break;
            }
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
                    if header_info.sample_rate > 0 && header_info.channels > 0 {
                        return Ok(header_info);
                    }
                    return Err(NormalizerError::ConversionFailed(format!(
                        "audio demuxing failed: {err}"
                    )));
                }
            };
            packets_scanned += 1;

            if packet.track_id != track_id {
                continue;
            }

            match decoder.decode(&packet) {
                Ok(audio_buf) => {
                    consecutive_decode_errors = 0;
                    let spec = audio_buf.spec();
                    if sample_rate == 0 {
                        sample_rate = spec.rate();
                    }
                    if channels == 0 {
                        channels = u16::try_from(spec.channels().count()).unwrap_or(0);
                    }
                    let frame_count = audio_buf.frames();
                    if frame_count == 0 {
                        continue;
                    }
                    let frame_pcm_bytes = frame_count
                        .saturating_mul(usize::from(channels.max(1)))
                        .saturating_mul(2);
                    estimated_pcm_bytes = estimated_pcm_bytes.saturating_add(frame_pcm_bytes);
                    if estimated_pcm_bytes > limits.max_decoded_pcm_bytes {
                        scan_capped = true;
                        break;
                    }
                    total_decoded_frames = total_decoded_frames.saturating_add(frame_count as u64);
                }
                Err(SymphoniaError::DecodeError(msg)) => {
                    consecutive_decode_errors += 1;
                    if consecutive_decode_errors > MAX_CONSECUTIVE_DECODE_ERRORS {
                        if header_info.sample_rate > 0 && header_info.channels > 0 {
                            return Ok(header_info);
                        }
                        return Err(NormalizerError::ConversionFailed(format!(
                            "audio decode failed after repeated errors: {msg}"
                        )));
                    }
                }
                Err(SymphoniaError::ResetRequired) => {
                    decoder.reset();
                }
                Err(err) => {
                    if header_info.sample_rate > 0 && header_info.channels > 0 {
                        return Ok(header_info);
                    }
                    return Err(NormalizerError::ConversionFailed(format!(
                        "audio decode failed: {err}"
                    )));
                }
            }
        }

        if sample_rate == 0 || channels == 0 {
            return Err(NormalizerError::ConversionFailed(
                "audio stream did not yield valid sample rate or channel layout".to_owned(),
            ));
        }

        let duration_secs = header_duration.or_else(|| {
            if !scan_capped && total_decoded_frames > 0 && sample_rate > 0 {
                Some(total_decoded_frames as f64 / f64::from(sample_rate))
            } else {
                None
            }
        });

        Ok(DecodedAudioInfo {
            mime_type,
            codec: Some(format!("{:?}", audio_params.codec)),
            sample_rate,
            channels,
            bits_per_sample,
            duration_secs,
            title,
            trust: TrustLevel::UntrustedWebContent,
            provenance: prov,
        })
    }
}
