use std::io::Cursor;

use image::error::{ImageError, LimitErrorKind};
use image::{DynamicImage, ImageFormat, ImageReader, Limits, RgbImage, RgbaImage};

use super::read_u32_be;
use super::types::{ConversionError, ConversionLimits, MediaFormat, PNG_SIGNATURE};

/// Precomputed 256-entry IEEE 802.3 CRC-32 lookup table (polynomial `0xEDB88320`) for fast IHDR validation.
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
// Image Conversions: RawRgba <-> Ppm <-> Png <-> Jpeg <-> Webp <-> Gif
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

fn build_image_limits(limits: ConversionLimits) -> Limits {
    let mut img_limits = Limits::default();
    img_limits.max_image_width = Some(limits.max_dimension);
    img_limits.max_image_height = Some(limits.max_dimension);
    // Cap pixel allocation to max_output_bytes (with a small floor for intermediate codec tables).
    let alloc_cap = (limits.max_output_bytes as u64).max(4 * 1024 * 1024);
    img_limits.max_alloc = Some(alloc_cap);
    img_limits
}

fn map_image_error(err: ImageError, limits: ConversionLimits) -> ConversionError {
    match err {
        ImageError::Limits(limit_err) => match limit_err.kind() {
            LimitErrorKind::DimensionError => ConversionError::InvalidDimensions {
                width: limits.max_dimension.saturating_add(1),
                height: limits.max_dimension.saturating_add(1),
                reason: format!(
                    "image exceeds maximum allowed dimension {}",
                    limits.max_dimension
                ),
            },
            LimitErrorKind::InsufficientMemory => ConversionError::OutputTooLarge {
                actual: limits.max_output_bytes.saturating_add(1),
                max: limits.max_output_bytes,
            },
            _ => ConversionError::MalformedInput(format!("image limit exceeded: {limit_err}")),
        },
        other => ConversionError::MalformedInput(format!("image codec error: {other}")),
    }
}

fn media_to_image_format(format: &MediaFormat) -> Result<ImageFormat, ConversionError> {
    match format {
        MediaFormat::Png => Ok(ImageFormat::Png),
        MediaFormat::Jpeg => Ok(ImageFormat::Jpeg),
        MediaFormat::Webp => Ok(ImageFormat::WebP),
        MediaFormat::Gif => Ok(ImageFormat::Gif),
        MediaFormat::Ppm => Ok(ImageFormat::Pnm),
        other => Err(ConversionError::UnsupportedConversion {
            source_format: other.clone(),
            target_format: MediaFormat::RawRgba,
            reason: "format is not a supported Pure-Rust raster image codec".to_owned(),
        }),
    }
}

pub(super) fn decode_image_to_rgba(
    bytes: &[u8],
    format: &MediaFormat,
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    let limits = limits.sanitized();
    if bytes.len() > limits.max_input_bytes {
        return Err(ConversionError::InputTooLarge {
            actual: bytes.len(),
            max: limits.max_input_bytes,
        });
    }
    if *format == MediaFormat::Png {
        validate_png_header(bytes, limits)?;
        check_png_idat_decompression_bomb(bytes, limits)?;
    }

    let img_fmt = media_to_image_format(format)?;
    let mut reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    reader.limits(build_image_limits(limits));

    let (width, height) = reader
        .into_dimensions()
        .map_err(|e| map_image_error(e, limits))?;
    validate_dimensions(width, height, limits.max_dimension)?;

    let rgba_len = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba_len > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: rgba_len,
            max: limits.max_output_bytes,
        });
    }

    let mut reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    reader.limits(build_image_limits(limits));
    let dynamic = reader.decode().map_err(|e| map_image_error(e, limits))?;
    let rgba = dynamic.to_rgba8();
    Ok((rgba.width(), rgba.height(), rgba.into_raw()))
}

pub(super) fn encode_rgba_to_format(
    width: u32,
    height: u32,
    rgba: &[u8],
    target: &MediaFormat,
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    let limits = limits.sanitized();
    let expected_rgba = checked_pixel_bytes(width, height, 4, limits.max_dimension)?;
    if rgba.len() != expected_rgba {
        return Err(ConversionError::MalformedInput(format!(
            "RGBA pixel buffer length {} does not match {}x{}x4 ({expected_rgba} bytes)",
            rgba.len(),
            width,
            height
        )));
    }

    if *target == MediaFormat::Ppm {
        return rgba_to_ppm(width, height, rgba, limits);
    }

    let img_fmt = media_to_image_format(target)?;
    let rgba_img = RgbaImage::from_raw(width, height, rgba.to_vec()).ok_or_else(|| {
        ConversionError::MalformedInput("failed to construct RGBA image buffer".to_owned())
    })?;

    let mut out = Cursor::new(Vec::new());
    match img_fmt {
        ImageFormat::Jpeg => {
            // JPEG has no alpha channel; convert RGBA -> RGB cleanly.
            let rgb: RgbImage = DynamicImage::ImageRgba8(rgba_img).to_rgb8();
            rgb.write_to(&mut out, ImageFormat::Jpeg)
                .map_err(|e| map_image_error(e, limits))?;
        }
        ImageFormat::Png | ImageFormat::WebP | ImageFormat::Gif => {
            DynamicImage::ImageRgba8(rgba_img)
                .write_to(&mut out, img_fmt)
                .map_err(|e| map_image_error(e, limits))?;
        }
        other => {
            DynamicImage::ImageRgba8(rgba_img)
                .write_to(&mut out, other)
                .map_err(|e| map_image_error(e, limits))?;
        }
    }

    let bytes = out.into_inner();
    if bytes.len() > limits.max_output_bytes {
        return Err(ConversionError::OutputTooLarge {
            actual: bytes.len(),
            max: limits.max_output_bytes,
        });
    }
    Ok(bytes)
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
    // Validate P6/PNM dimensions before decoding so exact width/height appear in InvalidDimensions.
    if bytes.len() >= 3 && &bytes[0..2] == b"P6" && bytes[2].is_ascii_whitespace() {
        let mut pos = 2usize;
        if let (Ok(w_tok), Ok(h_tok)) = (
            next_ppm_token(bytes, &mut pos),
            next_ppm_token(bytes, &mut pos),
        ) && let (Ok(w), Ok(h)) = (
            std::str::from_utf8(w_tok).unwrap_or("").parse::<u32>(),
            std::str::from_utf8(h_tok).unwrap_or("").parse::<u32>(),
        ) {
            validate_dimensions(w, h, limits.max_dimension)?;
        }
    }
    decode_image_to_rgba(bytes, &MediaFormat::Ppm, limits)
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

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

pub(super) fn encode_rgba_png(
    width: u32,
    height: u32,
    rgba: &[u8],
    limits: ConversionLimits,
) -> Result<Vec<u8>, ConversionError> {
    encode_rgba_to_format(width, height, rgba, &MediaFormat::Png, limits)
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
    let bit_depth = ihdr_data[8];
    let color_type = ihdr_data[9];
    let valid_depth = match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    };
    if !valid_depth {
        return Err(ConversionError::MalformedInput(format!(
            "invalid PNG IHDR bit_depth={bit_depth} for color_type={color_type}"
        )));
    }
    Ok((width, height))
}

/// Rejects non-interlaced PNGs whose concatenated IDAT zlib stream inflates past the exact
/// scanline byte budget implied by IHDR (blocking trailing decompression bombs).
fn check_png_idat_decompression_bomb(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(), ConversionError> {
    if bytes.len() < 33 {
        return Ok(());
    }
    let ihdr = &bytes[16..29];
    let width = u64::from(read_u32_be(ihdr, 0)?);
    let height = u64::from(read_u32_be(ihdr, 4)?);
    let bit_depth = u64::from(ihdr[8]);
    let color_type = ihdr[9];
    let interlace = ihdr[12];
    if interlace != 0 {
        return Ok(());
    }
    let channels: u64 = match color_type {
        0 | 3 => 1,
        2 => 3,
        4 => 2,
        6 => 4,
        _ => return Ok(()),
    };
    let bits_per_row = width
        .checked_mul(channels)
        .and_then(|v| v.checked_mul(bit_depth));
    let Some(bits_per_row) = bits_per_row else {
        return Ok(());
    };
    let bytes_per_row = bits_per_row.div_ceil(8).saturating_add(1);
    let Some(expected_scanlines) = bytes_per_row
        .checked_mul(height)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return Ok(());
    };
    let inflate_cap = expected_scanlines.min(limits.max_output_bytes);

    let mut idat = Vec::new();
    let mut offset = 8usize;
    while offset.saturating_add(12) <= bytes.len() {
        let chunk_len = read_u32_be(bytes, offset)? as usize;
        let chunk_type = &bytes[offset + 4..offset + 8];
        let data_start = offset + 8;
        let Some(data_end) = data_start.checked_add(chunk_len) else {
            break;
        };
        let Some(next_offset) = data_end.checked_add(4) else {
            break;
        };
        if next_offset > bytes.len() {
            break;
        }
        if chunk_type == b"IDAT" {
            if idat.len().saturating_add(chunk_len) > limits.max_input_bytes {
                return Err(ConversionError::InputTooLarge {
                    actual: idat.len().saturating_add(chunk_len),
                    max: limits.max_input_bytes,
                });
            }
            idat.extend_from_slice(&bytes[data_start..data_end]);
        } else if chunk_type == b"IEND" {
            break;
        }
        offset = next_offset;
    }

    if !idat.is_empty()
        && let Err(err) =
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(&idat, inflate_cap)
        && err.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput
    {
        return Err(ConversionError::OutputTooLarge {
            actual: inflate_cap.saturating_add(1),
            max: inflate_cap,
        });
    }
    Ok(())
}

pub(super) fn decode_png_to_rgba(
    bytes: &[u8],
    limits: ConversionLimits,
) -> Result<(u32, u32, Vec<u8>), ConversionError> {
    decode_image_to_rgba(bytes, &MediaFormat::Png, limits)
}
