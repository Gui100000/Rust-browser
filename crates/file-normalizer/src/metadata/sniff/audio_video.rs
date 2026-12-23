use crate::converter::{ConversionLimits, parse_wav_header};
use crate::video::{VideoExtractionLimits, inspect_video_container};

use super::super::{AudioMetadata, VideoMetadata};
use super::{read_u16_le, read_u32_le};

pub(super) fn inspect_avi_png(bytes: &[u8], warnings: &mut Vec<String>) -> VideoMetadata {
    let mut meta = VideoMetadata {
        width: None,
        height: None,
        fps: None,
        frame_count: None,
        estimated_duration_ms: None,
        container: "avi_png".to_owned(),
        codec: Some("MPNG".to_owned()),
        has_audio: Some(false),
    };
    match crate::converter::inspect_avi_png_header_for_internal(bytes, ConversionLimits::default())
    {
        Ok(header) => {
            let count = header.frame_count;
            let duration = u64::from(count)
                .saturating_mul(1_000)
                .checked_div(u64::from(header.fps.max(1)));
            meta.width = Some(header.width);
            meta.height = Some(header.height);
            meta.fps = Some(header.fps);
            meta.frame_count = Some(count);
            meta.estimated_duration_ms = duration;
        }
        Err(err) => warnings.push(format!("AVI MPNG inspection fallback: {err}")),
    }
    meta
}

pub(super) fn inspect_pfs1(bytes: &[u8], warnings: &mut Vec<String>) -> VideoMetadata {
    let mut meta = VideoMetadata {
        width: None,
        height: None,
        fps: None,
        frame_count: None,
        estimated_duration_ms: None,
        container: "pfs1".to_owned(),
        codec: Some("PNG".to_owned()),
        has_audio: Some(false),
    };
    if bytes.len() >= 24 && bytes.starts_with(web_engine::recorder::PFS_MAGIC) {
        let fps = read_u16_le(bytes, 6)
            .map(|v| u8::try_from(v.clamp(1, 60)).unwrap_or(1))
            .unwrap_or(1);
        let width = read_u32_le(bytes, 8);
        let height = read_u32_le(bytes, 12);
        let frame_count = read_u32_le(bytes, 16);
        meta.width = width;
        meta.height = height;
        meta.fps = Some(fps);
        meta.frame_count = frame_count;
        if let Some(count) = frame_count {
            meta.estimated_duration_ms = u64::from(count)
                .saturating_mul(1_000)
                .checked_div(u64::from(fps.max(1)));
        }
    } else {
        warnings.push("PFS1 header is truncated or malformed".to_owned());
    }
    meta
}

pub(super) fn inspect_external_video(
    bytes: &[u8],
    ext: &str,
    warnings: &mut Vec<String>,
) -> VideoMetadata {
    let manifest = inspect_video_container(
        &format!("file://inspected.{ext}"),
        None,
        bytes,
        &VideoExtractionLimits::default(),
    );
    for diag in &manifest.diagnostics {
        if let Some(codec) = &diag.codec {
            warnings.push(format!(
                "video diagnostic [{}] ({codec}): {}",
                diag.code.as_str(),
                diag.message
            ));
        } else {
            warnings.push(format!(
                "video diagnostic [{}]: {}",
                diag.code.as_str(),
                diag.message
            ));
        }
    }
    VideoMetadata {
        width: manifest.width,
        height: manifest.height,
        fps: None,
        frame_count: None,
        estimated_duration_ms: manifest
            .duration_secs
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map(|d| (d * 1000.0).round() as u64),
        container: ext.to_ascii_lowercase(),
        codec: manifest.video_tracks.first().and_then(|t| t.codec.clone()),
        has_audio: Some(!manifest.audio_tracks.is_empty()),
    }
}

pub(super) fn inspect_wav(bytes: &[u8], warnings: &mut Vec<String>) -> AudioMetadata {
    let mut meta = AudioMetadata {
        sample_rate: None,
        channels: None,
        bits_per_sample: None,
        estimated_duration_ms: None,
        container: "wav".to_owned(),
        codec: Some("pcm".to_owned()),
    };
    match parse_wav_header(bytes, ConversionLimits::default()) {
        Ok(header) => {
            meta.sample_rate = Some(header.sample_rate);
            meta.channels = Some(header.channels);
            meta.bits_per_sample = Some(header.bits_per_sample);
            if header.byte_rate > 0 {
                meta.estimated_duration_ms = Some(
                    u64::from(header.data_bytes).saturating_mul(1_000)
                        / u64::from(header.byte_rate),
                );
            }
        }
        Err(err) => warnings.push(format!("WAV inspection warning: {err}")),
    }
    meta
}

pub(super) fn inspect_flac(bytes: &[u8]) -> AudioMetadata {
    let mut meta = AudioMetadata {
        sample_rate: None,
        channels: None,
        bits_per_sample: None,
        estimated_duration_ms: None,
        container: "flac".to_owned(),
        codec: Some("flac".to_owned()),
    };
    // STREAMINFO metadata block starts at byte 8 (4 bytes header + 34 bytes payload)
    if bytes.len() >= 42 && bytes.starts_with(b"fLaC") && (bytes[4] & 0x7F) == 0 {
        let b10 = u64::from(bytes[18]);
        let b11 = u64::from(bytes[19]);
        let b12 = u64::from(bytes[20]);
        let b13 = u64::from(bytes[21]);
        let b14 = u64::from(bytes[22]);
        let b15 = u64::from(bytes[23]);
        let b16 = u64::from(bytes[24]);
        let b17 = u64::from(bytes[25]);
        let packed = (b10 << 56)
            | (b11 << 48)
            | (b12 << 40)
            | (b13 << 32)
            | (b14 << 24)
            | (b15 << 16)
            | (b16 << 8)
            | b17;
        let sample_rate = ((packed >> 44) & 0xF_FFFF) as u32;
        let channels = (((packed >> 41) & 0x7) as u16) + 1;
        let bps = (((packed >> 36) & 0x1F) as u16) + 1;
        let total_samples = packed & 0xF_FFFF_FFFF;
        if sample_rate > 0 {
            meta.sample_rate = Some(sample_rate);
            meta.channels = Some(channels);
            meta.bits_per_sample = Some(bps);
            if total_samples > 0 {
                meta.estimated_duration_ms =
                    Some(total_samples.saturating_mul(1_000) / u64::from(sample_rate));
            }
        }
    }
    meta
}
