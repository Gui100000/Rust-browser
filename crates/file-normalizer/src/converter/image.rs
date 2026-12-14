use miniz_oxide::inflate::TINFLStatus;

use super::read_u32_be;
use super::types::{ConversionError, ConversionLimits, PNG_SIGNATURE};

/// Fast RFC 1950 zlib DEFLATE compression level (`1..=3` balances speed and high ratio).
const PNG_DEFLATE_LEVEL: u8 = 2;

/// Precomputed 256-entry IEEE 802.3 CRC-32 lookup table (polynomial `0xEDB88320`).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

// ---------------------------------------------------------------------------
// Image Conversions: RawRgba <-> Ppm (P6) <-> Png
// ---------------------------------------------------------------------------

pub(super) fn validate_dimensions(
    width: u32,
    height: u32,
    max_dim: u32,
) -> Result<(), ConversionError> {
    if width == 0 || height == 0 {
        return Err(ConversionError::InvalidDimensions {
            width,
            height,
            reason: "width and height must be non-zero".to_owned(),
        });
    }
    if width > max_dim || height > max_dim {
        return Err(ConversionError::InvalidDimensions {
            width,
            height,
            reason: format!("dimension exceeds maximum allowed {max_dim}"),
        });
    }
    Ok(())
}

pub(super) fn checked_pixel_bytes(
    width: u32,
    height: u32,
    channels: usize,
    max_dim: u32,
) -> Result<usize, ConversionError> {
    validate_dimensions(width, height, max_dim)?;
    (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(channels))
        .ok_or_else(|| ConversionError::InvalidDimensions {
            width,
            height,
            reason: "pixel buffer byte count overflow".to_owned(),
        })
}

pub(super) fn rgba_to_ppm(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let rgb_len = checked_pixel_bytes(width, height, 3, limits.max_dimension)?;
    let header = format!("P6\n{width} {height}\n255\n");
    let total_len = header
        .len()
        .checked_add(rgb_len)
        .ok_or_else(|| ConversionError::MalformedInput("PPM output size overflow".to_owned()))?;
    if total_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_len,
            max: limits.max_output_bytes,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(header.as_bytes());
    for pixel in rgba.as_chunks::<4>().0 {
        out.extend_from_slice(&pixel[0..3]);
    }
    Ok(out)
}

pub(super) fn ppm_to_rgba(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    let mut pos = 0usize;
    let magic = next_ppm_token(bytes, &mut pos)?;
    if magic != b"P6" {
        return Err(ConversionError::MalformedInput(
            "PPM header must start with binary P6 magic".to_owned(),
        ));
    }
    let w_tok = next_ppm_token(bytes, &mut pos)?;
    let h_tok = next_ppm_token(bytes, &mut pos)?;
    let maxval_tok = next_ppm_token(bytes, &mut pos)?;

    let width: u32 = std::str::from_utf8(w_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM width".to_owned()))?;
    let height: u32 = std::str::from_utf8(h_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM height".to_owned()))?;
    let maxval: u32 = std::str::from_utf8(maxval_tok)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ConversionError::MalformedInput("invalid PPM maxval".to_owned()))?;

    if maxval != 255 {
        return Err(ConversionError::MalformedInput(format!(
            "unsupported PPM maxval {maxval}; only 8-bit maxval 255 is supported"
        )));
    }
    validate_dimensions(width, height, limits.max_dimension)?;

    // Exactly one single whitespace byte separates maxval from raw RGB raster bytes.
    if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
        return Err(ConversionError::MalformedInput(
            "missing whitespace delimiter after PPM maxval".to_owned(),
        ));
    }
    pos += 1;

    let expected_rgb = checked_pixel_bytes(width, height, 3, limits.max_dimension)?;
    let rgb = &bytes[pos..];
    if rgb.len() != expected_rgb {
        return Err(ConversionError::MalformedInput(format!(
            "PPM pixel data length {} does not match {}x{}x3 ({expected_rgb} bytes)",
            rgb.len(),
            width,
            height
        )));
    }

    let rgba_len = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: rgba_len,
            max: limits.max_output_bytes,
        });
    }

    let mut rgba = Vec::with_capacity(rgba_len);
    for px in rgb.as_chunks::<3>().0 {
        rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
    }
    Ok((width, height, rgba))
}

fn next_ppm_token<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ConversionError> {
    loop {
        while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos < bytes.len() && bytes[*pos] == b'#' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }
    let start = *pos;
    while *pos < bytes.len() && !bytes[*pos].is_ascii_whitespace() && bytes[*pos] != b'#' {
        *pos += 1;
    }
    if *pos == start {
        return Err(ConversionError::MalformedInput(
            "unexpected EOF while parsing PPM header".to_owned(),
        ));
    }
    Ok(&bytes[start..*pos])
}

// --- Pure-Rust PNG Encoder & Validated Decoder ---

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = png_crc32(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

pub(super) fn encode_rgba_png(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let expected_rgba = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba.len() != expected_rgba {
        return Err(ConversionError::MalformedInput(format!(
            "RGBA pixel buffer length {} does not match {}x{}x4 ({expected_rgba} bytes)",
            rgba.len(),
            width,
            height
        )));
    }
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| ConversionError::MalformedInput("PNG row width overflow".to_owned()))?;
    let total_scanlines = (height as usize)
        .checked_mul(row_bytes.saturating_add(1))
        .ok_or_else(|| ConversionError::MalformedInput("PNG scanline size overflow".to_owned()))?;

    let mut scanlines = Vec::with_capacity(total_scanlines);
    let first_pixel_len = row_bytes.min(4);
    for y in 0..(height as usize) {
        let start = y * row_bytes;
        let row = &rgba[start..start + row_bytes];
        // Filter type 1 (Sub): each byte stores `raw[x] - raw[x - 4] (mod 256)`.
        scanlines.push(1u8);
        scanlines.extend_from_slice(&row[..first_pixel_len]);
        for i in first_pixel_len..row_bytes {
            scanlines.push(row[i].wrapping_sub(row[i - 4]));
        }
    }

    let idat_payload = miniz_oxide::deflate::compress_to_vec_zlib(&scanlines, PNG_DEFLATE_LEVEL);
    let total_png_bytes = (8 + 25 + 12 + 12usize)
        .checked_add(idat_payload.len())
        .ok_or_else(|| ConversionError::MalformedInput("PNG output size overflow".to_owned()))?;
    if total_png_bytes > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: total_png_bytes,
            max: limits.max_output_bytes,
        });
    }

    let mut png = Vec::with_capacity(total_png_bytes);
    png.extend_from_slice(&PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth 8
    ihdr[9] = 6; // color type 6 (RGBA)
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat_payload);
    write_png_chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

pub(super) fn validate_png_header(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32), ConversionError> {
    if bytes.len() < 33 || !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(ConversionError::MalformedInput(
            "invalid PNG signature or truncated file".to_owned(),
        ));
    }
    let ihdr_len = read_u32_be(bytes, 8)?;
    if ihdr_len != 13 || &bytes[12..16] != b"IHDR" {
        return Err(ConversionError::MalformedInput(
            "PNG missing valid 13-byte IHDR chunk".to_owned(),
        ));
    }
    let ihdr_data = &bytes[16..29];
    let expected_crc = read_u32_be(bytes, 29)?;
    if png_crc32(b"IHDR", ihdr_data) != expected_crc {
        return Err(ConversionError::MalformedInput(
            "PNG IHDR CRC-32 mismatch".to_owned(),
        ));
    }
    let width = read_u32_be(ihdr_data, 0)?;
    let height = read_u32_be(ihdr_data, 4)?;
    validate_dimensions(width, height, limits.max_dimension)?;
    Ok((width, height))
}

pub(super) fn decode_png_to_rgba(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    let (width, height) = validate_png_header(bytes, limits)?;
    let bit_depth = bytes[24];
    let color_type = bytes[25];
    let compression = bytes[26];
    let filter = bytes[27];
    let interlace = bytes[28];

    if bit_depth != 8
        || !matches!(color_type, 2 | 6)
        || compression != 0
        || filter != 0
        || interlace != 0
    {
        return Err(ConversionError::MalformedInput(
            "PNG decoder supports 8-bit non-interlaced RGB/RGBA images only".to_owned(),
        ));
    }
    let bpp = if color_type == 6 { 4usize } else { 3usize };
    let row_bytes = (width as usize)
        .checked_mul(bpp)
        .ok_or_else(|| ConversionError::MalformedInput("PNG row bytes overflow".to_owned()))?;
    let expected_scanlines = (height as usize)
        .checked_mul(row_bytes.saturating_add(1))
        .ok_or_else(|| ConversionError::MalformedInput("PNG scanlines overflow".to_owned()))?;
    let rgba_len = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba_len > limits.max_output_bytes || expected_scanlines > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: rgba_len.max(expected_scanlines),
            max: limits.max_output_bytes,
        });
    }

    let mut pos = 8usize;
    let mut idat = Vec::new();
    let mut saw_iend = false;

    while pos < bytes.len() {
        if pos.saturating_add(12) > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "truncated PNG chunk".to_owned(),
            ));
        }
        let len = read_u32_be(bytes, pos)? as usize;
        let chunk_type: [u8; 4] = bytes
            .get(pos + 4..pos + 8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| ConversionError::MalformedInput("truncated PNG chunk".to_owned()))?;
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len).ok_or_else(|| {
            ConversionError::MalformedInput("PNG chunk length overflow".to_owned())
        })?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or_else(|| ConversionError::MalformedInput("PNG chunk CRC overflow".to_owned()))?;
        if crc_end > bytes.len() {
            return Err(ConversionError::MalformedInput(
                "PNG chunk extends past EOF".to_owned(),
            ));
        }
        let data = &bytes[data_start..data_end];
        let crc = read_u32_be(bytes, data_end)?;
        if png_crc32(&chunk_type, data) != crc {
            return Err(ConversionError::MalformedInput(
                "PNG chunk CRC-32 mismatch".to_owned(),
            ));
        }
        if &chunk_type == b"IDAT" {
            if idat.len().saturating_add(data.len()) > limits.max_input_bytes {
                return Err(ConversionError::InputTooLarge {
                    actual: idat.len().saturating_add(data.len()),
                    max: limits.max_input_bytes,
                });
            }
            idat.extend_from_slice(data);
        } else if &chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
        pos = crc_end;
    }

    if !saw_iend || idat.is_empty() {
        return Err(ConversionError::MalformedInput(
            "PNG missing IDAT or IEND chunk".to_owned(),
        ));
    }

    let raw_scanlines = decode_zlib_stream(&idat, expected_scanlines)?;
    if raw_scanlines.len() != expected_scanlines {
        return Err(ConversionError::MalformedInput(format!(
            "PNG decompressed scanline size {} does not match expected {expected_scanlines}",
            raw_scanlines.len()
        )));
    }

    let mut rgba = Vec::with_capacity(rgba_len);
    let mut prev_row = vec![0u8; row_bytes];
    let mut curr_row = vec![0u8; row_bytes];

    for y in 0..(height as usize) {
        let base = y * (row_bytes + 1);
        let filter_type = raw_scanlines[base];
        let src = &raw_scanlines[base + 1..base + 1 + row_bytes];
        for i in 0..row_bytes {
            let a = if i >= bpp { curr_row[i - bpp] } else { 0 };
            let b = prev_row[i];
            let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
            curr_row[i] = match filter_type {
                0 => src[i],
                1 => src[i].wrapping_add(a),
                2 => src[i].wrapping_add(b),
                3 => src[i].wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => src[i].wrapping_add(paeth_predictor(a, b, c)),
                other => {
                    return Err(ConversionError::MalformedInput(format!(
                        "unsupported PNG scanline filter {other}"
                    )));
                }
            };
        }
        if bpp == 4 {
            rgba.extend_from_slice(&curr_row);
        } else {
            for px in curr_row.as_chunks::<3>().0 {
                rgba.extend_from_slice(&[px[0], px[1], px[2], 255]);
            }
        }
        prev_row.copy_from_slice(&curr_row);
    }

    Ok((width, height, rgba))
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a_i = i32::from(a);
    let b_i = i32::from(b);
    let c_i = i32::from(c);
    let p = a_i + b_i - c_i;
    let pa = (p - a_i).abs();
    let pb = (p - b_i).abs();
    let pc = (p - c_i).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

fn decode_zlib_stream(zlib: &[u8], max_out: usize) -> Result<Vec<u8>, ConversionError> {
    if zlib.len() < 6 {
        return Err(ConversionError::MalformedInput(
            "zlib stream too short".to_owned(),
        ));
    }
    let cmf = zlib[0];
    let flg = zlib[1];
    if (cmf & 0x0F) != 8 || !((u16::from(cmf) * 256 + u16::from(flg)).is_multiple_of(31)) {
        return Err(ConversionError::MalformedInput(
            "invalid zlib header".to_owned(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(ConversionError::MalformedInput(
            "zlib preset dictionary is not supported".to_owned(),
        ));
    }

    miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(zlib, max_out).map_err(|err| {
        if err.status == TINFLStatus::HasMoreOutput {
            ConversionError::OutputTooLarge {
                actual: max_out.saturating_add(1),
                max: max_out,
            }
        } else {
            ConversionError::MalformedInput(format!("zlib decompression failed: {err}"))
        }
    })
}
