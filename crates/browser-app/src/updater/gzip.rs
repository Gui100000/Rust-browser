//! Bounded Pure-Rust RFC 1952 gzip decompression and SHA-256 payload verification for updates.

#[cfg(all(feature = "updater", any(feature = "net", test)))]
use browser_core::{VerifiedUpdate, verify_reader_sha256};

/// Maximum decompressed executable size allowed for `.bin.gz` update payloads (512 MiB).
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub const MAX_DECOMPRESSED_UPDATE_BYTES: usize = 512 * 1024 * 1024;

/// Pure-Rust RFC 1952 single- and multi-member gzip decompression using `miniz_oxide` with
/// strict cumulative output cap (blocking decompression bombs) and per-member CRC-32 / ISIZE
/// verification.
#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub fn decompress_gzip_bounded(data: &[u8], max_output_bytes: usize) -> Result<Vec<u8>, String> {
    if data.len() < 18 {
        return Err("invalid gzip update payload: file is shorter than a gzip header".to_owned());
    }
    let mut output = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining_data = &data[offset..];
        let header_len = parse_gzip_member_header(remaining_data)?;
        let deflate_input = &remaining_data[header_len..];
        let remaining_budget = max_output_bytes.saturating_sub(output.len());
        let (member_out, in_consumed) =
            inflate_raw_deflate_member(deflate_input, remaining_budget, max_output_bytes)?;
        let trailer_start = header_len + in_consumed;
        if trailer_start + 8 > remaining_data.len() {
            return Err("invalid gzip update payload: truncated gzip trailer".to_owned());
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
            return Err(
                "invalid gzip update payload: CRC-32 or uncompressed size trailer mismatch"
                    .to_owned(),
            );
        }
        output.extend_from_slice(&member_out);
        offset += trailer_start + 8;
    }
    if output.is_empty() {
        return Err("invalid gzip update payload: decompressed executable is empty".to_owned());
    }
    Ok(output)
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn parse_gzip_member_header(data: &[u8]) -> Result<usize, String> {
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err(
            "invalid gzip update payload: bad magic bytes or compression method".to_owned(),
        );
    }
    let flags = data[3];
    if (flags & 0xe0) != 0 {
        return Err("invalid gzip update payload: reserved header flags are set".to_owned());
    }
    let mut pos = 10usize;
    let max_header_end = data.len() - 8;
    if (flags & 0x04) != 0 {
        if pos + 2 > max_header_end {
            return Err("invalid gzip update payload: truncated FEXTRA length".to_owned());
        }
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > max_header_end {
            return Err("invalid gzip update payload: truncated FEXTRA field".to_owned());
        }
        pos += xlen;
    }
    if (flags & 0x08) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err("invalid gzip update payload: unterminated FNAME field".to_owned());
        };
        pos += nul + 1;
    }
    if (flags & 0x10) != 0 {
        let Some(nul) = data[pos..max_header_end].iter().position(|&b| b == 0) else {
            return Err("invalid gzip update payload: unterminated FCOMMENT field".to_owned());
        };
        pos += nul + 1;
    }
    if (flags & 0x02) != 0 {
        if pos + 2 > max_header_end {
            return Err("invalid gzip update payload: truncated FHCRC field".to_owned());
        }
        pos += 2;
    }
    Ok(pos)
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
fn inflate_raw_deflate_member(
    deflate_input: &[u8],
    remaining_budget: usize,
    total_limit_bytes: usize,
) -> Result<(Vec<u8>, usize), String> {
    use miniz_oxide::inflate::TINFLStatus;
    use miniz_oxide::inflate::core::{DecompressorOxide, decompress, inflate_flags};

    let mut decompressor = DecompressorOxide::new();
    let mut out_buf = vec![0u8; remaining_budget.min(64 * 1024)];
    let (mut in_pos, mut out_pos) = (0usize, 0usize);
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
                    return Err(format!(
                        "decompressed update binary exceeded maximum allowed size of {total_limit_bytes} bytes"
                    ));
                }
                let next_len = out_buf
                    .len()
                    .saturating_mul(2)
                    .max(64 * 1024)
                    .min(remaining_budget);
                out_buf.resize(next_len, 0);
            }
            other => {
                let reason = match other {
                    TINFLStatus::FailedCannotMakeProgress => "stream cannot make progress",
                    TINFLStatus::BadParam => "invalid decompression parameters",
                    TINFLStatus::Adler32Mismatch => "checksum mismatch",
                    TINFLStatus::Failed => "corrupted compressed stream",
                    TINFLStatus::NeedsMoreInput => "truncated compressed stream",
                    _ => "decompression error",
                };
                return Err(format!("gzip update decompression failed: {reason}"));
            }
        }
    }
}

#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub(super) fn crc32_ieee(bytes: &[u8]) -> u32 {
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

#[cfg(all(feature = "updater", any(feature = "net", test)))]
pub(super) fn decode_verified_update_payload(
    payload_bytes: &[u8],
    verified: &VerifiedUpdate,
    max_decompressed_bytes: usize,
) -> Result<(Vec<u8>, u64), String> {
    let verified_bytes = verify_reader_sha256(
        payload_bytes,
        &verified.artifact.sha256,
        verified.artifact.size_bytes,
    )
    .map_err(|err| err.to_string())?;
    let format = verified.artifact.archive_format.trim().to_ascii_lowercase();
    let executable_bytes = match format.as_str() {
        "bin" => {
            if payload_bytes.is_empty() {
                return Err("update executable payload must not be empty".to_owned());
            }
            payload_bytes.to_vec()
        }
        "bin.gz" => decompress_gzip_bounded(payload_bytes, max_decompressed_bytes)?,
        "tar.gz" | "zip" => {
            return Err(format!(
                "unsupported update archive format '{format}'; --apply-update requires a standalone 'bin.gz' or 'bin' executable asset"
            ));
        }
        other => {
            return Err(format!(
                "unsupported update archive format '{other}'; expected 'bin.gz' or 'bin'"
            ));
        }
    };
    Ok((executable_bytes, verified_bytes))
}
