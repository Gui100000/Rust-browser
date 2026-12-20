use super::image::validate_dimensions;
use super::read_u32_le;
use super::types::{ConversionError, ConversionLimits, ExtractedMediaFrame, PNG_SIGNATURE};
use super::video_audio::ParsedFrameContainer;

/// Standard AVI main header flag indicating an `idx1` index chunk is present (`AVIF_HASINDEX`).
const AVIF_HASINDEX: u32 = 0x0000_0010;

/// Standard AVI index entry flag marking an intra-coded keyframe (`AVIIF_KEYFRAME`).
const AVIIF_KEYFRAME: u32 = 0x0000_0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AviPngHeader {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) fps: u8,
    pub(crate) frame_count: u32,
}

fn parse_avi_riff_end(bytes: &[u8]) -> Result<usize, ConversionError> {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"AVI " {
        return Err(ConversionError::MalformedInput(
            "invalid RIFF/AVI header magic".to_owned(),
        ));
    }
    let riff_size = read_u32_le(bytes, 4)? as usize;
    let riff_end = 8usize
        .checked_add(riff_size)
        .ok_or_else(|| ConversionError::MalformedInput("AVI RIFF size overflow".to_owned()))?;
    if riff_end > bytes.len() {
        return Err(ConversionError::MalformedInput(
            "AVI RIFF size exceeds payload length".to_owned(),
        ));
    }
    Ok(riff_end)
}

pub(crate) fn inspect_avi_png_header(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<AviPngHeader, ConversionError> {
    let limits = limits.sanitized();
    let riff_end = parse_avi_riff_end(bytes)?;

    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut fps: u8 = 1;
    let mut saw_mpng = false;
    let mut frame_count: usize = 0;

    let mut pos = 12usize;
    while pos < riff_end {
        if pos.saturating_add(8) > riff_end {
            return Err(ConversionError::MalformedInput(
                "truncated AVI top-level chunk".to_owned(),
            ));
        }
        let fourcc = &bytes[pos..pos + 4];
        let chunk_len = read_u32_le(bytes, pos + 4)? as usize;
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI chunk size overflow".to_owned()))?;
        if data_end > riff_end {
            return Err(ConversionError::MalformedInput(
                "AVI chunk extends past RIFF boundary".to_owned(),
            ));
        }
        if fourcc == b"LIST" && chunk_len >= 4 {
            let list_type = &bytes[data_start..data_start + 4];
            if list_type == b"hdrl" {
                parse_avi_hdrl(
                    &bytes[data_start + 4..data_end],
                    &mut width,
                    &mut height,
                    &mut fps,
                    &mut saw_mpng,
                )?;
            } else if list_type == b"movi" {
                count_avi_movi_frames(&bytes[data_start + 4..data_end], limits, &mut frame_count)?;
            }
        }
        pos = data_end.saturating_add(chunk_len & 1).min(riff_end);
    }

    if !saw_mpng {
        return Err(ConversionError::MalformedInput(
            "AVI container does not declare an MPNG video stream".to_owned(),
        ));
    }
    let width = width.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    let height = height.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    validate_dimensions(width, height, limits.max_dimension)?;

    Ok(AviPngHeader {
        width,
        height,
        fps,
        frame_count: u32::try_from(frame_count).unwrap_or(u32::MAX),
    })
}

pub(super) fn decode_avi_png(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<ParsedFrameContainer, ConversionError> {
    let limits = limits.sanitized();
    let riff_end = parse_avi_riff_end(bytes)?;

    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut fps: u8 = 1;
    let mut saw_mpng = false;
    let mut frames: Vec<ExtractedMediaFrame> = Vec::new();

    let mut pos = 12usize;
    while pos < riff_end {
        if pos.saturating_add(8) > riff_end {
            return Err(ConversionError::MalformedInput(
                "truncated AVI top-level chunk".to_owned(),
            ));
        }
        let fourcc = &bytes[pos..pos + 4];
        let chunk_len = read_u32_le(bytes, pos + 4)? as usize;
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(chunk_len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI chunk size overflow".to_owned()))?;
        if data_end > riff_end {
            return Err(ConversionError::MalformedInput(
                "AVI chunk extends past RIFF boundary".to_owned(),
            ));
        }

        if fourcc == b"LIST" && chunk_len >= 4 {
            let list_type = &bytes[data_start..data_start + 4];
            if list_type == b"hdrl" {
                parse_avi_hdrl(
                    &bytes[data_start + 4..data_end],
                    &mut width,
                    &mut height,
                    &mut fps,
                    &mut saw_mpng,
                )?;
            } else if list_type == b"movi" {
                let w = width.unwrap_or(1);
                let h = height.unwrap_or(1);
                parse_avi_movi(
                    &bytes[data_start + 4..data_end],
                    w,
                    h,
                    fps,
                    limits,
                    &mut frames,
                )?;
            }
        }

        pos = data_end.saturating_add(chunk_len & 1).min(riff_end);
    }

    if !saw_mpng {
        return Err(ConversionError::MalformedInput(
            "AVI container does not declare an MPNG video stream".to_owned(),
        ));
    }
    let width = width.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    let height = height.ok_or_else(|| {
        ConversionError::MalformedInput("AVI container missing avih header".to_owned())
    })?;
    validate_dimensions(width, height, limits.max_dimension)?;

    for frame in &mut frames {
        frame.width = width;
        frame.height = height;
    }

    Ok(ParsedFrameContainer {
        width,
        height,
        fps,
        deduplicated_frame_count: 0,
        frames,
    })
}

fn parse_avi_hdrl(
    hdrl: &[u8],
    width: &mut Option<u32>,
    height: &mut Option<u32>,
    fps: &mut u8,
    saw_mpng: &mut bool,
) -> Result<(), ConversionError> {
    let mut pos = 0usize;
    while pos < hdrl.len() {
        if pos.saturating_add(8) > hdrl.len() {
            return Err(ConversionError::MalformedInput(
                "truncated AVI hdrl subchunk".to_owned(),
            ));
        }
        let id = &hdrl[pos..pos + 4];
        let len = read_u32_le(hdrl, pos + 4)? as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI hdrl chunk overflow".to_owned()))?;
        if end > hdrl.len() {
            return Err(ConversionError::MalformedInput(
                "AVI hdrl chunk extends past boundary".to_owned(),
            ));
        }
        if id == b"avih" && len >= 40 {
            let usec_per_frame = read_u32_le(hdrl, start)?;
            if let Some(raw_fps) = 1_000_000u32.checked_div(usec_per_frame) {
                let computed = raw_fps.clamp(1, 60);
                *fps = u8::try_from(computed).unwrap_or(1);
            }
            *width = Some(read_u32_le(hdrl, start + 32)?);
            *height = Some(read_u32_le(hdrl, start + 36)?);
        } else if id == b"LIST" && len >= 4 && &hdrl[start..start + 4] == b"strl" {
            let mut spos = start + 4;
            while spos < end {
                if spos.saturating_add(8) > end {
                    return Err(ConversionError::MalformedInput(
                        "truncated AVI strl subchunk".to_owned(),
                    ));
                }
                let sid = &hdrl[spos..spos + 4];
                let slen = read_u32_le(hdrl, spos + 4)? as usize;
                let sstart = spos + 8;
                let send = sstart.checked_add(slen).ok_or_else(|| {
                    ConversionError::MalformedInput("AVI strl chunk overflow".to_owned())
                })?;
                if send > end {
                    return Err(ConversionError::MalformedInput(
                        "AVI strl chunk extends past boundary".to_owned(),
                    ));
                }
                if sid == b"strh" && slen >= 28 && &hdrl[sstart..sstart + 8] == b"vidsMPNG" {
                    *saw_mpng = true;
                    let scale = read_u32_le(hdrl, sstart + 20)?;
                    let rate = read_u32_le(hdrl, sstart + 24)?;
                    if scale > 0 && rate > 0 {
                        *fps = u8::try_from((rate / scale).clamp(1, 60)).unwrap_or(1);
                    }
                } else if sid == b"strf" && slen >= 20 && &hdrl[sstart + 16..sstart + 20] == b"MPNG"
                {
                    *saw_mpng = true;
                }
                spos = send.saturating_add(slen & 1).min(end);
            }
        }
        pos = end.saturating_add(len & 1).min(hdrl.len());
    }
    Ok(())
}

fn count_avi_movi_frames(
    movi: &[u8],
    limits: ConversionLimits,
    frame_count: &mut usize,
) -> Result<(), ConversionError> {
    let mut pos = 0usize;
    while pos < movi.len() {
        if pos.saturating_add(8) > movi.len() {
            return Err(ConversionError::MalformedInput(
                "truncated AVI movi chunk".to_owned(),
            ));
        }
        let id = &movi[pos..pos + 4];
        let len = read_u32_le(movi, pos + 4)? as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI movi chunk overflow".to_owned()))?;
        if end > movi.len() {
            return Err(ConversionError::MalformedInput(
                "AVI movi chunk extends past boundary".to_owned(),
            ));
        }
        if id == b"00dc" {
            if *frame_count >= limits.max_frames {
                return Err(ConversionError::FrameLimitExceeded {
                    actual: frame_count.saturating_add(1),
                    max: limits.max_frames,
                });
            }
            let payload = &movi[start..end];
            if payload.is_empty() {
                if *frame_count == 0 {
                    return Err(ConversionError::MalformedInput(
                        "AVI zero-byte 00dc drop frame before first keyframe".to_owned(),
                    ));
                }
            } else if !payload.starts_with(&PNG_SIGNATURE) {
                return Err(ConversionError::MalformedInput(
                    "AVI 00dc frame does not start with PNG signature".to_owned(),
                ));
            }
            *frame_count += 1;
        }
        pos = end.saturating_add(len & 1).min(movi.len());
    }
    Ok(())
}

fn parse_avi_movi(
    movi: &[u8],
    width: u32,
    height: u32,
    fps: u8,
    limits: ConversionLimits,
    frames: &mut Vec<ExtractedMediaFrame>,
) -> Result<(), ConversionError> {
    let mut pos = 0usize;
    let duration_ms = 1_000u64 / u64::from(fps.max(1));
    let max_expanded_bytes = limits.max_output_bytes.max(limits.max_input_bytes);
    let mut expanded_png_bytes = 0usize;

    while pos < movi.len() {
        if pos.saturating_add(8) > movi.len() {
            return Err(ConversionError::MalformedInput(
                "truncated AVI movi chunk".to_owned(),
            ));
        }
        let id = &movi[pos..pos + 4];
        let len = read_u32_le(movi, pos + 4)? as usize;
        let start = pos + 8;
        let end = start
            .checked_add(len)
            .ok_or_else(|| ConversionError::MalformedInput("AVI movi chunk overflow".to_owned()))?;
        if end > movi.len() {
            return Err(ConversionError::MalformedInput(
                "AVI movi chunk extends past boundary".to_owned(),
            ));
        }
        if id == b"00dc" {
            if frames.len() >= limits.max_frames {
                return Err(ConversionError::FrameLimitExceeded {
                    actual: frames.len().saturating_add(1),
                    max: limits.max_frames,
                });
            }
            let png_slice = &movi[start..end];
            let png_bytes = if png_slice.is_empty() {
                let Some(prev) = frames.last() else {
                    return Err(ConversionError::MalformedInput(
                        "AVI zero-byte 00dc drop frame before first keyframe".to_owned(),
                    ));
                };
                let next_bytes = expanded_png_bytes.saturating_add(prev.png_bytes.len());
                if next_bytes > max_expanded_bytes {
                    return Err(ConversionError::OutputTooLarge {
                        actual: next_bytes,
                        max: max_expanded_bytes,
                    });
                }
                expanded_png_bytes = next_bytes;
                prev.png_bytes.clone()
            } else if png_slice.starts_with(&PNG_SIGNATURE) {
                expanded_png_bytes = expanded_png_bytes.saturating_add(png_slice.len());
                png_slice.to_vec()
            } else {
                return Err(ConversionError::MalformedInput(
                    "AVI 00dc frame does not start with PNG signature".to_owned(),
                ));
            };
            let idx = frames.len() as u64;
            frames.push(ExtractedMediaFrame {
                timestamp_ms: idx.saturating_mul(duration_ms),
                duration_ms,
                semantic_root_hash: 0,
                pixel_hash: 0,
                width,
                height,
                som_marker_count: 0,
                png_bytes,
            });
        }
        pos = end.saturating_add(len & 1).min(movi.len());
    }
    Ok(())
}

pub(super) fn encode_avi_png(
    width: u32,
    height: u32,
    fps: u8,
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
    let fps_u32 = u32::from(fps.clamp(1, 60));
    let total_frames = u32::try_from(frames.len()).unwrap_or(u32::MAX);
    let max_frame_size = frames
        .iter()
        .map(|f| u32::try_from(f.png_bytes.len()).unwrap_or(u32::MAX))
        .max()
        .unwrap_or(0);
    let micro_sec_per_frame = 1_000_000u32 / fps_u32;
    let max_bytes_per_sec = max_frame_size.saturating_mul(fps_u32);
    let bi_size_image = width.saturating_mul(height).saturating_mul(4);

    let mut movi_data_len = 4usize;
    for frame in frames {
        let padded = frame
            .png_bytes
            .len()
            .saturating_add(frame.png_bytes.len() & 1);
        movi_data_len = movi_data_len.saturating_add(8).saturating_add(padded);
    }
    let idx1_data_len = frames.len().saturating_mul(16);

    const STRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + 40);
    const HDRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + STRL_DATA_LEN);

    let riff_data_len = 4usize
        .saturating_add(8 + HDRL_DATA_LEN as usize)
        .saturating_add(8 + movi_data_len)
        .saturating_add(8 + idx1_data_len);
    let total_len = 8usize.saturating_add(riff_data_len);
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(
        &u32::try_from(riff_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"AVI ");

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&HDRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"hdrl");

    out.extend_from_slice(b"avih");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(&micro_sec_per_frame.to_le_bytes());
    out.extend_from_slice(&max_bytes_per_sec.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&AVIF_HASINDEX.to_le_bytes());
    out.extend_from_slice(&total_frames.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&max_frame_size.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&STRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"strl");

    out.extend_from_slice(b"strh");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(b"vids");
    out.extend_from_slice(b"MPNG");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&fps_u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&total_frames.to_le_bytes());
    out.extend_from_slice(&max_frame_size.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    let rc_right = i16::try_from(width.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    let rc_bottom = i16::try_from(height.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    out.extend_from_slice(&0i16.to_le_bytes());
    out.extend_from_slice(&0i16.to_le_bytes());
    out.extend_from_slice(&rc_right.to_le_bytes());
    out.extend_from_slice(&rc_bottom.to_le_bytes());

    out.extend_from_slice(b"strf");
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    let bi_width = i32::try_from(width.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    let bi_height = i32::try_from(height.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    out.extend_from_slice(&bi_width.to_le_bytes());
    out.extend_from_slice(&bi_height.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(b"MPNG");
    out.extend_from_slice(&bi_size_image.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    out.extend_from_slice(b"LIST");
    out.extend_from_slice(
        &u32::try_from(movi_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"movi");

    let mut index_entries = Vec::with_capacity(frames.len());
    let mut movi_rel_offset = 4u32;
    for frame in frames {
        let len_u32 = u32::try_from(frame.png_bytes.len()).unwrap_or(u32::MAX);
        index_entries.push((movi_rel_offset, len_u32));
        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&frame.png_bytes);
        let pad = (frame.png_bytes.len() & 1) as u32;
        if pad == 1 {
            out.push(0x00);
        }
        movi_rel_offset = movi_rel_offset
            .saturating_add(8)
            .saturating_add(len_u32)
            .saturating_add(pad);
    }

    out.extend_from_slice(b"idx1");
    out.extend_from_slice(
        &u32::try_from(idx1_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for (offset, length) in index_entries {
        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&AVIIF_KEYFRAME.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
    }

    Ok(out)
}
