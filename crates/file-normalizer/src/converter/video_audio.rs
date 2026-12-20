use std::io::Cursor;

use web_engine::recorder::PFS_MAGIC;

use super::image::validate_dimensions;
use super::types::{
    ConversionError, ConversionLimits, ExtractedMediaFrame, MAX_WAV_CHANNELS, MAX_WAV_SAMPLE_RATE,
    MIN_WAV_SAMPLE_RATE, PNG_SIGNATURE, ParsedWav, WavHeader,
};
use super::{read_u16_le, read_u32_le, read_u64_le};

/// Fixed byte length of a `PFS1` container header.
const PFS_HEADER_BYTES: usize = 24;

/// Fixed byte length of a `PFS1` per-frame record header.
const PFS_PER_FRAME_HEADER_BYTES: usize = 48;

/// Encodes raw linear PCM audio samples into a canonical RIFF/WAVE PCM container via `hound`.
pub fn encode_wav_pcm(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    pcm_data: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    encode_wav_with_format(sample_rate, channels, bits_per_sample, 1, pcm_data, limits)
}

pub(super) fn encode_wav_with_format(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    audio_format: u16,
    pcm_data: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let limits = limits.sanitized();
    validate_wav_params(sample_rate, channels, bits_per_sample)?;
    if audio_format != 1 && !(audio_format == 3 && bits_per_sample == 32) {
        return Err(ConversionError::MalformedInput(format!(
            "unsupported WAV audio_format {audio_format} with {bits_per_sample} bits/sample"
        )));
    }
    let bytes_per_sample = bits_per_sample / 8;
    let block_align = channels
        .checked_mul(bytes_per_sample)
        .ok_or_else(|| ConversionError::MalformedInput("WAV block_align overflow".to_owned()))?;
    if !pcm_data.len().is_multiple_of(usize::from(block_align)) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV PCM data length {} is not a multiple of block_align {}",
            pcm_data.len(),
            block_align
        )));
    }
    let total_len = 44usize
        .checked_add(pcm_data.len())
        .ok_or_else(|| ConversionError::MalformedInput("WAV output size overflow".to_owned()))?;
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }
    let _ = u32::try_from(pcm_data.len())
        .map_err(|_| ConversionError::MalformedInput("WAV data chunk exceeds u32".to_owned()))?;

    let spec = hound::WavSpec {
        channels,
        sample_rate,
        bits_per_sample,
        sample_format: if audio_format == 3 {
            hound::SampleFormat::Float
        } else {
            hound::SampleFormat::Int
        },
    };
    let mut cursor = Cursor::new(Vec::with_capacity(total_len));
    {
        let mut writer = hound::WavWriter::new(&mut cursor, spec)
            .map_err(|e| ConversionError::MalformedInput(format!("WAV encode init failed: {e}")))?;
        match (audio_format, bits_per_sample) {
            (3, 32) => {
                for &chunk in pcm_data.as_chunks::<4>().0 {
                    let s = f32::from_le_bytes(chunk);
                    writer.write_sample(s).map_err(|e| {
                        ConversionError::MalformedInput(format!("WAV float write failed: {e}"))
                    })?;
                }
            }
            (1, 8) => {
                for &b in pcm_data {
                    // WAV 8-bit PCM is unsigned (0..=255); hound expects signed i8 (-128..=127).
                    let signed = (b as i16 - 128) as i8;
                    writer.write_sample(signed).map_err(|e| {
                        ConversionError::MalformedInput(format!("WAV 8-bit write failed: {e}"))
                    })?;
                }
            }
            (1, 16) => {
                for &chunk in pcm_data.as_chunks::<2>().0 {
                    let s = i16::from_le_bytes(chunk);
                    writer.write_sample(s).map_err(|e| {
                        ConversionError::MalformedInput(format!("WAV 16-bit write failed: {e}"))
                    })?;
                }
            }
            (1, 24) => {
                for &[b0, b1, b2] in pcm_data.as_chunks::<3>().0 {
                    let sign = if (b2 & 0x80) != 0 { 0xFF } else { 0x00 };
                    let s = i32::from_le_bytes([b0, b1, b2, sign]);
                    writer.write_sample(s).map_err(|e| {
                        ConversionError::MalformedInput(format!("WAV 24-bit write failed: {e}"))
                    })?;
                }
            }
            (1, 32) => {
                for &chunk in pcm_data.as_chunks::<4>().0 {
                    let s = i32::from_le_bytes(chunk);
                    writer.write_sample(s).map_err(|e| {
                        ConversionError::MalformedInput(format!("WAV 32-bit write failed: {e}"))
                    })?;
                }
            }
            _ => {
                return Err(ConversionError::MalformedInput(format!(
                    "unsupported WAV bit depth {bits_per_sample}"
                )));
            }
        }
        writer
            .finalize()
            .map_err(|e| ConversionError::MalformedInput(format!("WAV finalize failed: {e}")))?;
    }
    let out = cursor.into_inner();
    if out.len() > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: out.len(),
            max: limits.max_output_bytes,
        });
    }
    Ok(out)
}

/// Validates RIFF/WAVE framing and extracts [`WavHeader`] metadata without opening
/// `hound::WavReader` or allocating PCM sample buffers.
pub(crate) fn parse_wav_header(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<WavHeader, ConversionError> {
    let (header, _riff_end) = parse_wav_header_with_riff_end(bytes, limits)?;
    Ok(header)
}

fn parse_wav_header_with_riff_end(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(WavHeader, usize), ConversionError> {
    let limits = limits.sanitized();
    if bytes.len() > limits.max_input_bytes {
        return Err(ConversionError::InputTooLarge {
            actual: bytes.len(),
            max: limits.max_input_bytes,
        });
    }
    if bytes.len() < 44 {
        return Err(ConversionError::MalformedInput(
            "WAV payload too short for RIFF/WAVE header".to_owned(),
        ));
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return Err(ConversionError::MalformedInput(
            "missing RIFF/WAVE header magic".to_owned(),
        ));
    }
    let riff_size = read_u32_le(bytes, 4)? as usize;
    let riff_end = 8usize
        .checked_add(riff_size)
        .ok_or_else(|| ConversionError::MalformedInput("WAV RIFF size overflow".to_owned()))?;
    if riff_end > bytes.len() {
        return Err(ConversionError::MalformedInput(format!(
            "WAV RIFF declared length {riff_end} exceeds buffer length {}",
            bytes.len()
        )));
    }

    // Pre-validate RIFF chunk framing, block_align, and byte_rate consistency so corrupt headers
    // are rejected strictly without allocating or decoding sample payloads.
    let mut offset = 12usize;
    let mut parsed_fmt: Option<(u16, u16, u32, u32, u16, u16)> = None;
    let mut data_len: Option<usize> = None;
    while offset < riff_end {
        if offset.saturating_add(8) > riff_end {
            return Err(ConversionError::MalformedInput(
                "truncated WAV chunk header".to_owned(),
            ));
        }
        let chunk_id = &bytes[offset..offset + 4];
        let chunk_len = read_u32_le(bytes, offset + 4)? as usize;
        let data_start = offset + 8;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| ConversionError::MalformedInput("WAV chunk size overflow".to_owned()))?;
        if data_end > riff_end {
            return Err(ConversionError::MalformedInput(
                "WAV chunk extends past RIFF boundary".to_owned(),
            ));
        }
        if chunk_id == b"fmt " {
            if chunk_len < 16 {
                return Err(ConversionError::MalformedInput(
                    "WAV fmt chunk shorter than 16 bytes".to_owned(),
                ));
            }
            let raw_audio_format = read_u16_le(bytes, data_start)?;
            let channels = read_u16_le(bytes, data_start + 2)?;
            let sample_rate = read_u32_le(bytes, data_start + 4)?;
            let byte_rate = read_u32_le(bytes, data_start + 8)?;
            let block_align = read_u16_le(bytes, data_start + 12)?;
            let bits_per_sample = read_u16_le(bytes, data_start + 14)?;
            let effective_audio_format = if raw_audio_format == 0xFFFE && chunk_len >= 40 {
                // WAVE_FORMAT_EXTENSIBLE: SubFormat GUID starts at offset 24; first 2 bytes are format tag.
                read_u16_le(bytes, data_start + 24)?
            } else {
                raw_audio_format
            };
            let is_supported_fmt = effective_audio_format == 1
                || (effective_audio_format == 3 && bits_per_sample == 32);
            if !is_supported_fmt {
                return Err(ConversionError::MalformedInput(format!(
                    "unsupported WAV audio_format {raw_audio_format} with {bits_per_sample} bits/sample; only linear PCM (1) and 32-bit IEEE float (3) are supported"
                )));
            }
            validate_wav_params(sample_rate, channels, bits_per_sample)?;
            let expected_block_align = channels.saturating_mul(bits_per_sample / 8);
            let expected_byte_rate = sample_rate.saturating_mul(u32::from(expected_block_align));
            if block_align != expected_block_align {
                return Err(ConversionError::MalformedInput(format!(
                    "WAV block_align {block_align} does not match expected {expected_block_align}"
                )));
            }
            if byte_rate != expected_byte_rate {
                return Err(ConversionError::MalformedInput(format!(
                    "WAV byte_rate {byte_rate} does not match expected {expected_byte_rate}"
                )));
            }
            parsed_fmt = Some((
                effective_audio_format,
                channels,
                sample_rate,
                byte_rate,
                block_align,
                bits_per_sample,
            ));
        } else if chunk_id == b"data" {
            if chunk_len > limits.max_output_bytes {
                return Err(ConversionError::OutputTooLarge {
                    actual: chunk_len,
                    max: limits.max_output_bytes,
                });
            }
            data_len = Some(chunk_len);
        }
        offset = data_end.saturating_add(chunk_len & 1).min(riff_end);
    }

    let (audio_format, channels, sample_rate, byte_rate, block_align, bits_per_sample) = parsed_fmt
        .ok_or_else(|| ConversionError::MalformedInput("WAV missing fmt chunk".to_owned()))?;
    let data_len = data_len
        .ok_or_else(|| ConversionError::MalformedInput("WAV missing data chunk".to_owned()))?;
    if !data_len.is_multiple_of(usize::from(block_align)) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV data length {data_len} is not aligned to block_align {block_align}"
        )));
    }
    let data_bytes = u32::try_from(data_len)
        .map_err(|_| ConversionError::MalformedInput("WAV data size exceeds u32".to_owned()))?;

    Ok((
        WavHeader {
            audio_format,
            channels,
            sample_rate,
            byte_rate,
            block_align,
            bits_per_sample,
            data_bytes,
        },
        riff_end,
    ))
}

/// Validates and decodes a linear PCM (`audio_format == 1`) or 32-bit IEEE float
/// (`audio_format == 3`) RIFF/WAVE audio container via `hound 3.5`.
pub fn decode_wav_pcm(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedWav, ConversionError> {
    let limits = limits.sanitized();
    let (_header, riff_end) = parse_wav_header_with_riff_end(bytes, limits)?;

    let mut reader = hound::WavReader::new(Cursor::new(&bytes[..riff_end]))
        .map_err(|e| ConversionError::MalformedInput(format!("WAV decode failed: {e}")))?;
    let spec = reader.spec();
    validate_wav_params(spec.sample_rate, spec.channels, spec.bits_per_sample)?;

    let audio_format: u16 = match spec.sample_format {
        hound::SampleFormat::Int => 1,
        hound::SampleFormat::Float => {
            if spec.bits_per_sample != 32 {
                return Err(ConversionError::MalformedInput(format!(
                    "unsupported IEEE float WAV bit depth {}",
                    spec.bits_per_sample
                )));
            }
            3
        }
    };

    let bytes_per_sample = usize::from(spec.bits_per_sample / 8);
    let block_align = spec.channels.saturating_mul(spec.bits_per_sample / 8);
    let byte_rate = spec.sample_rate.saturating_mul(u32::from(block_align));
    let expected_samples = reader.len() as usize;
    let expected_bytes = expected_samples
        .checked_mul(bytes_per_sample)
        .ok_or_else(|| {
            ConversionError::MalformedInput("WAV sample byte count overflow".to_owned())
        })?;
    if expected_bytes > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: expected_bytes,
            max: limits.max_output_bytes,
        });
    }

    let mut pcm_data = Vec::with_capacity(expected_bytes);
    match (spec.sample_format, spec.bits_per_sample) {
        (hound::SampleFormat::Float, 32) => {
            for sample in reader.samples::<f32>() {
                let s = sample.map_err(|e| {
                    ConversionError::MalformedInput(format!("WAV float sample error: {e}"))
                })?;
                pcm_data.extend_from_slice(&s.to_le_bytes());
            }
        }
        (hound::SampleFormat::Int, 8) => {
            for sample in reader.samples::<i8>() {
                let s = sample.map_err(|e| {
                    ConversionError::MalformedInput(format!("WAV 8-bit sample error: {e}"))
                })?;
                // Store canonical WAV unsigned 8-bit PCM byte.
                pcm_data.push((i16::from(s) + 128) as u8);
            }
        }
        (hound::SampleFormat::Int, 16) => {
            for sample in reader.samples::<i16>() {
                let s = sample.map_err(|e| {
                    ConversionError::MalformedInput(format!("WAV 16-bit sample error: {e}"))
                })?;
                pcm_data.extend_from_slice(&s.to_le_bytes());
            }
        }
        (hound::SampleFormat::Int, 24) => {
            for sample in reader.samples::<i32>() {
                let s = sample.map_err(|e| {
                    ConversionError::MalformedInput(format!("WAV 24-bit sample error: {e}"))
                })?;
                let le = s.to_le_bytes();
                pcm_data.extend_from_slice(&le[0..3]);
            }
        }
        (hound::SampleFormat::Int, 32) => {
            for sample in reader.samples::<i32>() {
                let s = sample.map_err(|e| {
                    ConversionError::MalformedInput(format!("WAV 32-bit sample error: {e}"))
                })?;
                pcm_data.extend_from_slice(&s.to_le_bytes());
            }
        }
        _ => {
            return Err(ConversionError::MalformedInput(format!(
                "unsupported WAV format {:?} / {} bits",
                spec.sample_format, spec.bits_per_sample
            )));
        }
    }

    if !pcm_data.len().is_multiple_of(usize::from(block_align)) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV data length {} is not aligned to block_align {block_align}",
            pcm_data.len()
        )));
    }
    let data_bytes = u32::try_from(pcm_data.len())
        .map_err(|_| ConversionError::MalformedInput("WAV data size exceeds u32".to_owned()))?;

    Ok(ParsedWav {
        header: WavHeader {
            audio_format,
            channels: spec.channels,
            sample_rate: spec.sample_rate,
            byte_rate,
            block_align,
            bits_per_sample: spec.bits_per_sample,
            data_bytes,
        },
        pcm_data,
    })
}

fn validate_wav_params(
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
) -> Result<(), ConversionError> {
    if !(MIN_WAV_SAMPLE_RATE..=MAX_WAV_SAMPLE_RATE).contains(&sample_rate) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV sample_rate {sample_rate} outside allowed range {MIN_WAV_SAMPLE_RATE}..={MAX_WAV_SAMPLE_RATE}"
        )));
    }
    if channels == 0 || channels > MAX_WAV_CHANNELS {
        return Err(ConversionError::MalformedInput(format!(
            "WAV channels {channels} outside allowed range 1..={MAX_WAV_CHANNELS}"
        )));
    }
    if !matches!(bits_per_sample, 8 | 16 | 24 | 32) {
        return Err(ConversionError::MalformedInput(format!(
            "WAV bits_per_sample {bits_per_sample} must be 8, 16, 24, or 32"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Video Frame Sequence Conversions: PFS1 <-> RIFF/AVI MPNG
// ---------------------------------------------------------------------------

pub(crate) struct ParsedFrameContainer {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) fps: u8,
    pub(crate) deduplicated_frame_count: u32,
    pub(crate) frames: Vec<ExtractedMediaFrame>,
}

pub(super) fn decode_pfs1(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    if bytes.len() < PFS_HEADER_BYTES || &bytes[0..4] != PFS_MAGIC {
        return Err(ConversionError::MalformedInput(
            "invalid PFS1 magic or truncated header".to_owned(),
        ));
    }
    let version = read_u16_le(bytes, 4)?;
    if version != 1 {
        return Err(ConversionError::MalformedInput(format!(
            "unsupported PFS1 format version {version}"
        )));
    }
    let fps_u16 = read_u16_le(bytes, 6)?;
    let fps = u8::try_from(fps_u16.clamp(1, 60)).unwrap_or(1);
    let width = read_u32_le(bytes, 8)?;
    let height = read_u32_le(bytes, 12)?;
    validate_dimensions(width, height, limits.max_dimension)?;
    let frame_count = read_u32_le(bytes, 16)? as usize;
    let deduplicated_frame_count = read_u32_le(bytes, 20)?;

    if frame_count > limits.max_frames {
        return Err(ConversionError::FrameLimitExceeded {
            actual: frame_count,
            max: limits.max_frames,
        });
    }

    let mut pos = PFS_HEADER_BYTES;
    let mut frames = Vec::with_capacity(frame_count.min(64));

    for _ in 0..frame_count {
        let header_end = pos.checked_add(PFS_PER_FRAME_HEADER_BYTES).ok_or_else(|| {
            ConversionError::MalformedInput("PFS1 frame header overflow".to_owned())
        })?;
        if header_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PFS1 frame header".to_owned(),
            ));
        }
        let timestamp_ms = read_u64_le(bytes, pos)?;
        let duration_ms = read_u64_le(bytes, pos + 8)?;
        let semantic_root_hash = read_u64_le(bytes, pos + 16)?;
        let pixel_hash = read_u64_le(bytes, pos + 24)?;
        let f_width = read_u32_le(bytes, pos + 32)?;
        let f_height = read_u32_le(bytes, pos + 36)?;
        validate_dimensions(f_width, f_height, limits.max_dimension)?;
        let som_marker_count = read_u32_le(bytes, pos + 40)?;
        let payload_len = read_u32_le(bytes, pos + 44)? as usize;

        let payload_end = header_end.checked_add(payload_len).ok_or_else(|| {
            ConversionError::MalformedInput("PFS1 payload length overflow".to_owned())
        })?;
        if payload_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PFS1 frame payload".to_owned(),
            ));
        }
        let png_slice = &bytes[header_end..payload_end];
        if !png_slice.starts_with(&PNG_SIGNATURE) {
            return Err(ConversionError::MalformedInput(
                "PFS1 frame payload does not start with PNG signature".to_owned(),
            ));
        }
        frames.push(ExtractedMediaFrame {
            timestamp_ms,
            duration_ms,
            semantic_root_hash,
            pixel_hash,
            width: f_width,
            height: f_height,
            som_marker_count,
            png_bytes: png_slice.to_vec(),
        });
        pos = payload_end;
    }

    Ok(ParsedFrameContainer {
        width,
        height,
        fps,
        deduplicated_frame_count,
        frames,
    })
}

pub(super) fn encode_pfs1(
    width: u32,
    height: u32,
    fps: u8,
    deduplicated_frame_count: u32,
    frames: &[ExtractedMediaFrame],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    validate_dimensions(width, height, limits.max_dimension)?;
    if frames.len() > limits.max_frames {
        return Err(ConversionError::FrameLimitExceeded {
            actual: frames.len(),
            max: limits.max_frames,
        });
    }
    let total_size = frames.iter().try_fold(PFS_HEADER_BYTES, |acc, f| {
        acc.checked_add(PFS_PER_FRAME_HEADER_BYTES)
            .and_then(|v| v.checked_add(f.png_bytes.len()))
            .ok_or_else(|| ConversionError::MalformedInput("PFS1 output size overflow".to_owned()))
    })?;
    if total_size > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_size,
            max: limits.max_output_bytes,
        });
    }

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(PFS_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&u16::from(fps.clamp(1, 60)).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(frames.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(&deduplicated_frame_count.to_le_bytes());

    for frame in frames {
        out.extend_from_slice(&frame.timestamp_ms.to_le_bytes());
        out.extend_from_slice(&frame.duration_ms.to_le_bytes());
        out.extend_from_slice(&frame.semantic_root_hash.to_le_bytes());
        out.extend_from_slice(&frame.pixel_hash.to_le_bytes());
        out.extend_from_slice(&frame.width.to_le_bytes());
        out.extend_from_slice(&frame.height.to_le_bytes());
        out.extend_from_slice(&frame.som_marker_count.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(frame.png_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&frame.png_bytes);
    }
    Ok(out)
}
