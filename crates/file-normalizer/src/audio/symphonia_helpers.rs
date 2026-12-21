//! RIFF prevalidation, container probing, and metadata helpers for Symphonia (`#[cfg(feature = "media")]`).

use crate::normalizer::NormalizerError;

pub(super) fn prevalidate_riff_wave_for_symphonia(bytes: &[u8]) -> Result<(), NormalizerError> {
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

pub(super) fn probe_symphonia_format(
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

pub(super) fn extract_track_title(
    format: &mut dyn symphonia::core::formats::FormatReader,
) -> Option<String> {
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

pub(super) fn compute_track_duration_secs(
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

pub(super) fn canonical_audio_mime(mime_or_ext: Option<&str>, bytes: &[u8]) -> String {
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
