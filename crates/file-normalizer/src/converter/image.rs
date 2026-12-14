use super::types::{ConversionError, ConversionLimits, PNG_SIGNATURE};
use super::{read_u16_le, read_u32_be};

/// Maximum payload length for a single RFC 1951 Deflate stored block (`u16::MAX`).
const MAX_DEFLATE_STORED_BLOCK: usize = 65_535;

/// Adler-32 prime modulus (RFC 1950).
const ADLER32_MOD: u32 = 65_521;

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
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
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
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| ConversionError::MalformedInput("PNG row width overflow".to_owned()))?;
    let total_scanlines = (height as usize)
        .checked_mul(row_bytes.saturating_add(1))
        .ok_or_else(|| ConversionError::MalformedInput("PNG scanline size overflow".to_owned()))?;

    let blocks = (total_scanlines / MAX_DEFLATE_STORED_BLOCK) + 1;
    let estimated = total_scanlines
        .saturating_add(blocks.saturating_mul(5))
        .saturating_add(64);
    if estimated > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: estimated,
            max: limits.max_output_bytes,
        });
    }

    let mut zlib = Vec::with_capacity(total_scanlines + blocks * 5 + 6);
    zlib.push(0x78);
    zlib.push(0x01);

    let mut pending = Vec::with_capacity(total_scanlines.min(MAX_DEFLATE_STORED_BLOCK));
    let mut s1 = 1u32;
    let mut s2 = 0u32;

    let mut push_zlib = |mut data: &[u8]| {
        while !data.is_empty() {
            if pending.len() == MAX_DEFLATE_STORED_BLOCK {
                let len = pending.len() as u16;
                zlib.push(0x00);
                zlib.extend_from_slice(&len.to_le_bytes());
                zlib.extend_from_slice(&(!len).to_le_bytes());
                zlib.extend_from_slice(&pending);
                pending.clear();
            }
            let take = (MAX_DEFLATE_STORED_BLOCK - pending.len()).min(data.len());
            let slice = &data[..take];
            pending.extend_from_slice(slice);
            for &b in slice {
                s1 = (s1 + u32::from(b)) % ADLER32_MOD;
                s2 = (s2 + s1) % ADLER32_MOD;
            }
            data = &data[take..];
        }
    };

    for y in 0..(height as usize) {
        push_zlib(&[0u8]);
        let start = y * row_bytes;
        push_zlib(&rgba[start..start + row_bytes]);
    }
    let len = pending.len() as u16;
    zlib.push(0x01);
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&pending);
    let adler = (s2 << 16) | s1;
    zlib.extend_from_slice(&adler.to_be_bytes());

    let mut png = Vec::with_capacity(8 + 25 + 12 + zlib.len() + 12);
    png.extend_from_slice(&PNG_SIGNATURE);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth 8
    ihdr[9] = 6; // color type 6 (RGBA)
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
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

    let raw_scanlines = decode_zlib_stored(&idat, expected_scanlines)?;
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

fn decode_zlib_stored(zlib: &[u8], max_out: usize) -> Result<Vec<u8>, ConversionError> {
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

    let mut pos = 2usize;
    let mut out = Vec::new();
    let mut s1 = 1u32;
    let mut s2 = 0u32;

    loop {
        if pos >= zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "truncated deflate stream".to_owned(),
            ));
        }
        let header = zlib[pos];
        pos += 1;
        let bfinal = (header & 0x01) != 0;
        let btype = (header >> 1) & 0x03;
        if btype != 0 {
            return Err(ConversionError::MalformedInput(
                "Pure-Rust PNG decoder supports uncompressed stored-block zlib streams only"
                    .to_owned(),
            ));
        }
        if pos.saturating_add(4) > zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "truncated deflate stored block header".to_owned(),
            ));
        }
        let len = read_u16_le(zlib, pos)?;
        let nlen = read_u16_le(zlib, pos + 2)?;
        if len != !nlen {
            return Err(ConversionError::MalformedInput(
                "deflate stored block LEN/NLEN mismatch".to_owned(),
            ));
        }
        pos += 4;
        let len_usize = usize::from(len);
        if pos.saturating_add(len_usize) > zlib.len().saturating_sub(4) {
            return Err(ConversionError::MalformedInput(
                "deflate stored block extends past stream".to_owned(),
            ));
        }
        if out.len().saturating_add(len_usize) > max_out {
            return Err(ConversionError::OutputTooLarge {
                actual: out.len().saturating_add(len_usize),
                max: max_out,
            });
        }
        let block = &zlib[pos..pos + len_usize];
        out.extend_from_slice(block);
        for &b in block {
            s1 = (s1 + u32::from(b)) % ADLER32_MOD;
            s2 = (s2 + s1) % ADLER32_MOD;
        }
        pos += len_usize;
        if bfinal {
            break;
        }
    }

    if pos.saturating_add(4) > zlib.len() {
        return Err(ConversionError::MalformedInput(
            "missing zlib Adler-32 checksum".to_owned(),
        ));
    }
    let expected_adler = read_u32_be(zlib, pos)?;
    let actual_adler = (s2 << 16) | s1;
    if actual_adler != expected_adler {
        return Err(ConversionError::MalformedInput(
            "zlib Adler-32 checksum mismatch".to_owned(),
        ));
    }

    Ok(out)
}
