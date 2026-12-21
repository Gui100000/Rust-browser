//! Bounded Pure-Rust HTTP `Content-Encoding` decompression (`gzip`, `deflate`, `br`, `zstd`).

use std::borrow::Cow;
#[cfg(feature = "net")]
use std::io::Read;

use crate::net::HttpFetchError;

/// Maximum number of stacked `Content-Encoding` tokens accepted in a single HTTP response
/// (counting repeated `identity` tokens) to prevent chained decompression DoS.
pub(crate) const MAX_CONTENT_ENCODING_LAYERS: usize = 4;

/// Maximum cumulative decoded bytes multiplier across stacked `Content-Encoding` layers
/// relative to `max_body_bytes`.
const MAX_CUMULATIVE_DECODED_BYTES_MULTIPLIER: usize = 2;

/// Decodes `gzip` / `x-gzip` / `deflate` / `br` (when `net` is enabled) / `identity` content
/// encodings with a strict upper bound on stacked layers and cumulative decompressed size to
/// prevent decompression-bomb memory/CPU exhaustion, borrowing `raw` without copying when only
/// `identity` (or empty) encodings apply.
pub(crate) fn decode_content_encoding_cow<'a>(
    raw: &'a [u8],
    encoding_header: &str,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<Cow<'a, [u8]>, HttpFetchError> {
    if encoding_header.trim().is_empty() {
        return Ok(Cow::Borrowed(raw));
    }

    let encodings: Vec<&str> = encoding_header
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if encodings.len() > MAX_CONTENT_ENCODING_LAYERS {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: format!(
                "Content-Encoding chain has {} layers, exceeding maximum of {MAX_CONTENT_ENCODING_LAYERS}",
                encodings.len()
            ),
        });
    }

    let cumulative_budget = max_body_bytes.saturating_mul(MAX_CUMULATIVE_DECODED_BYTES_MULTIPLIER);
    let mut cumulative_decoded_bytes = 0usize;

    // Apply decoders in reverse order of Content-Encoding application (RFC 9110 §8.4).
    let mut current: Cow<'a, [u8]> = Cow::Borrowed(raw);
    for &enc in encodings.iter().rev() {
        if enc.eq_ignore_ascii_case("identity") {
            continue;
        }

        let remaining_budget = cumulative_budget.saturating_sub(cumulative_decoded_bytes);
        let layer_limit = max_body_bytes.min(remaining_budget);

        let decoded_res = if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip")
        {
            decompress_gzip_bounded(&current, redacted_url, layer_limit)
        } else if enc.eq_ignore_ascii_case("deflate") || enc.eq_ignore_ascii_case("x-deflate") {
            decompress_deflate_bounded(&current, redacted_url, layer_limit)
        } else if enc.eq_ignore_ascii_case("br") {
            #[cfg(feature = "net")]
            {
                decompress_brotli_bounded(&current, redacted_url, layer_limit)
            }
            #[cfg(not(feature = "net"))]
            {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason:
                        "Brotli (br) Content-Encoding requires the opt-in `web-engine/net` Cargo feature"
                            .to_owned(),
                });
            }
        } else if enc.eq_ignore_ascii_case("zstd") {
            #[cfg(feature = "net")]
            {
                crate::net::zstd_codec::decompress_zstd_bounded(&current, redacted_url, layer_limit)
            }
            #[cfg(not(feature = "net"))]
            {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason:
                        "Zstandard (zstd) Content-Encoding requires the opt-in `web-engine/net` Cargo feature"
                            .to_owned(),
                });
            }
        } else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: format!(
                    "unsupported Content-Encoding '{}'",
                    enc.to_ascii_lowercase()
                ),
            });
        };

        let decoded = match decoded_res {
            Ok(bytes) => bytes,
            Err(HttpFetchError::ResponseTooLarge { redacted_url, .. })
                if layer_limit < max_body_bytes =>
            {
                return Err(HttpFetchError::ResponseTooLarge {
                    redacted_url,
                    limit_bytes: cumulative_budget,
                });
            }
            Err(err) => return Err(err),
        };

        cumulative_decoded_bytes = cumulative_decoded_bytes
            .checked_add(decoded.len())
            .filter(|&total| total <= cumulative_budget)
            .ok_or_else(|| HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: cumulative_budget,
            })?;
        current = Cow::Owned(decoded);
    }
    Ok(current)
}

/// Decodes `gzip` / `x-gzip` / `deflate` / `br` / `zstd` (when `net` is enabled) / `identity`
/// content encodings with a strict upper bound on decompressed size to prevent decompression-bomb
/// memory exhaustion.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_content_encoding(
    raw: &[u8],
    encoding_header: &str,
    redacted_url: &str,
    max_body_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    decode_content_encoding_cow(raw, encoding_header, redacted_url, max_body_bytes)
        .map(Cow::into_owned)
}

/// Pure-Rust bounded Brotli (`br`) decompression using `brotli-decompressor` with strict
/// decompression-bomb enforcement against `max_output_bytes`.
#[cfg(feature = "net")]
pub(crate) fn decompress_brotli_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    if data.is_empty() {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "empty Brotli stream".to_owned(),
        });
    }

    let mut decoder = brotli_decompressor::Decompressor::new(data, 4096);
    let mut output = Vec::new();
    let mut chunk = [0u8; 8192];

    loop {
        let remaining = max_output_bytes.saturating_sub(output.len());
        let read_len = chunk.len().min(remaining.saturating_add(1));
        let n = decoder.read(&mut chunk[..read_len]).map_err(|err| {
            HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: format!("Brotli decompression failed: {err}"),
            }
        })?;
        if n == 0 {
            break;
        }
        if output.len().saturating_add(n) > max_output_bytes {
            return Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_output_bytes,
            });
        }
        output.extend_from_slice(&chunk[..n]);
    }

    Ok(output)
}

/// Pure-Rust RFC 1952 single- and multi-member gzip decompression using `miniz_oxide` with
/// strict cumulative output size bound and per-member CRC-32 / ISIZE integrity verification.
pub(crate) fn decompress_gzip_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    if data.len() < 18 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header".to_owned(),
        });
    }

    let mut output = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        let remaining_data = &data[offset..];
        let header_len = parse_gzip_member_header(remaining_data, redacted_url)?;
        let deflate_input = &remaining_data[header_len..];
        let remaining_budget = max_output_bytes.saturating_sub(output.len());

        let (member_out, in_consumed) = inflate_raw_deflate_member(
            deflate_input,
            redacted_url,
            remaining_budget,
            max_output_bytes,
        )?;

        let trailer_start = header_len + in_consumed;
        if trailer_start + 8 > remaining_data.len() {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip member trailer".to_owned(),
            });
        }

        let expected_crc = u32::from_le_bytes([
            remaining_data[trailer_start],
            remaining_data[trailer_start + 1],
            remaining_data[trailer_start + 2],
            remaining_data[trailer_start + 3],
        ]);
        let expected_isize = u32::from_le_bytes([
            remaining_data[trailer_start + 4],
            remaining_data[trailer_start + 5],
            remaining_data[trailer_start + 6],
            remaining_data[trailer_start + 7],
        ]);

        let actual_crc = crc32_ieee(&member_out);
        let actual_isize = (member_out.len() as u64 & 0xffff_ffff) as u32;
        if actual_crc != expected_crc || actual_isize != expected_isize {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "gzip trailer CRC32/ISIZE mismatch".to_owned(),
            });
        }

        output.extend_from_slice(&member_out);
        offset += trailer_start + 8;
    }

    Ok(output)
}

fn parse_gzip_member_header(data: &[u8], redacted_url: &str) -> Result<usize, HttpFetchError> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header".to_owned(),
        });
    }

    let flags = data[3];
    // Reserved flag bits (bits 5..7) must be zero per RFC 1952.
    if (flags & 0xe0) != 0 {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid gzip header flags".to_owned(),
        });
    }

    let mut pos = 10usize;
    let max_header_end = data.len() - 8;

    // FEXTRA
    if (flags & 0x04) != 0 {
        if pos + 2 > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FEXTRA header".to_owned(),
            });
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FEXTRA payload".to_owned(),
            });
        }
        pos += xlen;
    }

    // FNAME (null-terminated)
    if (flags & 0x08) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "unterminated gzip FNAME field".to_owned(),
            });
        };
        pos += nul + 1;
    }

    // FCOMMENT (null-terminated)
    if (flags & 0x10) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "unterminated gzip FCOMMENT field".to_owned(),
            });
        };
        pos += nul + 1;
    }

    // FHCRC (2-byte header CRC16)
    if (flags & 0x02) != 0 {
        if pos + 2 > max_header_end {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "truncated gzip FHCRC field".to_owned(),
            });
        }
        pos += 2;
    }

    Ok(pos)
}

fn inflate_raw_deflate_member(
    deflate_input: &[u8],
    redacted_url: &str,
    remaining_budget: usize,
    total_limit_bytes: usize,
) -> Result<(Vec<u8>, usize), HttpFetchError> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    let mut decompressor = DecompressorOxide::new();
    let initial_cap = remaining_budget.min(4096);
    let mut out_buf = vec![0u8; initial_cap];
    let mut in_pos = 0usize;
    let mut out_pos = 0usize;

    loop {
        let (status, in_consumed, out_written) = decompress(
            &mut decompressor,
            &deflate_input[in_pos..],
            &mut out_buf,
            out_pos,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        in_pos += in_consumed;
        out_pos += out_written;

        match status {
            TINFLStatus::Done => {
                out_buf.truncate(out_pos);
                return Ok((out_buf, in_pos));
            }
            TINFLStatus::HasMoreOutput => {
                if out_buf.len() >= remaining_budget {
                    return Err(HttpFetchError::ResponseTooLarge {
                        redacted_url: redacted_url.to_owned(),
                        limit_bytes: total_limit_bytes,
                    });
                }
                let next_len = out_buf
                    .len()
                    .saturating_mul(2)
                    .max(4096)
                    .min(remaining_budget);
                out_buf.resize(next_len, 0);
            }
            other => {
                return Err(HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!("gzip inflate failed ({})", tinfl_status_description(other)),
                });
            }
        }
    }
}

/// Pure-Rust bounded `deflate` decompression using `miniz_oxide` (RFC 1950 zlib-wrapped first,
/// falling back to RFC 1951 raw deflate for non-compliant servers).
pub(crate) fn decompress_deflate_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(data, max_output_bytes) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
            Err(HttpFetchError::ResponseTooLarge {
                redacted_url: redacted_url.to_owned(),
                limit_bytes: max_output_bytes,
            })
        }
        Err(_) => miniz_oxide::inflate::decompress_to_vec_with_limit(data, max_output_bytes)
            .map_err(|err| match err.status {
                miniz_oxide::inflate::TINFLStatus::HasMoreOutput => {
                    HttpFetchError::ResponseTooLarge {
                        redacted_url: redacted_url.to_owned(),
                        limit_bytes: max_output_bytes,
                    }
                }
                _ => HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!(
                        "deflate inflate failed ({})",
                        tinfl_status_description(err.status)
                    ),
                },
            }),
    }
}

fn tinfl_status_description(status: miniz_oxide::inflate::TINFLStatus) -> &'static str {
    use miniz_oxide::inflate::TINFLStatus;
    match status {
        TINFLStatus::FailedCannotMakeProgress => "stream cannot make progress",
        TINFLStatus::BadParam => "invalid decompression parameters",
        TINFLStatus::Adler32Mismatch => "Adler-32 checksum mismatch",
        TINFLStatus::Failed => "corrupted compressed stream",
        TINFLStatus::NeedsMoreInput => "truncated compressed stream",
        TINFLStatus::HasMoreOutput => "decompressed output exceeded buffer limit",
        TINFLStatus::Done => "completed",
        _ => "decompression error",
    }
}

/// Computes standard IEEE 802.3 CRC-32 (used for RFC 1952 gzip trailer verification).
pub(crate) fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}
