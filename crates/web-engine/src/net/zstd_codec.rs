//! Pure-Rust bounded RFC 8878 Zstandard (`zstd`) decompression using `ruzstd`.
//!
//! Enforces both a strict per-frame window size cap before allocation (via
//! `StreamingDecoder::new_with_max_window_size`) and a cumulative `max_output_bytes`
//! ceiling across single-frame and concatenated multi-frame payloads.

use std::io::Read;

use super::HttpFetchError;

/// Maximum RFC 8878 window size cap (8 MiB) to reject oversized window descriptors before
/// allocation (RFC 8878 allows descriptors up to 3.75 GiB).
const MAX_ZSTD_WINDOW_BYTES: usize = 8 * 1024 * 1024;

/// Chunk size used when streaming decompressed bytes out of `ruzstd`.
const ZSTD_READ_CHUNK_BYTES: usize = 8192;

/// Pure-Rust bounded RFC 8878 Zstandard (`zstd`) decompression using `ruzstd` with a fixed
/// 8 MiB window-size cap and cumulative decompression-bomb enforcement against
/// `max_output_bytes`.
pub(crate) fn decompress_zstd_bounded(
    data: &[u8],
    redacted_url: &str,
    max_output_bytes: usize,
) -> Result<Vec<u8>, HttpFetchError> {
    if data.is_empty() {
        return Err(HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: "empty Zstandard response stream".to_owned(),
        });
    }

    let max_window_size = MAX_ZSTD_WINDOW_BYTES as u64;
    let mut output = Vec::new();
    let mut chunk = [0u8; ZSTD_READ_CHUNK_BYTES];
    let mut remaining = data;

    while !remaining.is_empty() {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new_with_max_window_size(
            remaining,
            max_window_size,
        )
        .map_err(|err| HttpFetchError::DecompressionError {
            redacted_url: redacted_url.to_owned(),
            reason: format!(
                "invalid or oversized Zstandard frame header (max window {MAX_ZSTD_WINDOW_BYTES} bytes): {err}"
            ),
        })?;

        loop {
            let budget = max_output_bytes.saturating_sub(output.len());
            let read_len = chunk.len().min(budget.saturating_add(1));
            let n = decoder.read(&mut chunk[..read_len]).map_err(|err| {
                HttpFetchError::DecompressionError {
                    redacted_url: redacted_url.to_owned(),
                    reason: format!("Zstandard decompression failed: {err}"),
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

        let next_remaining = decoder.into_inner();
        if next_remaining.len() >= remaining.len() {
            return Err(HttpFetchError::DecompressionError {
                redacted_url: redacted_url.to_owned(),
                reason: "Zstandard stream ended with unconsumed trailing data".to_owned(),
            });
        }
        remaining = next_remaining;
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8878 Window_Descriptor for 128 KiB (`Exponent = 7`, `Mantissa = 0`).
    const WINDOW_DESC_128_KIB: u8 = 7 << 3;

    /// RFC 8878 Window_Descriptor for exact 8 MiB (`Exponent = 13`, `Mantissa = 0`).
    const WINDOW_DESC_8_MIB: u8 = 13 << 3;

    /// RFC 8878 Window_Descriptor for 9 MiB (`Exponent = 13`, `Mantissa = 1`, smallest step > 8 MiB).
    const WINDOW_DESC_9_MIB: u8 = (13 << 3) | 1;

    /// RFC 8878 Window_Descriptor for maximum 3.75 GiB (`Exponent = 31`, `Mantissa = 7`).
    const WINDOW_DESC_3_75_GIB: u8 = 0xFF;

    /// Encodes `payload` into a valid RFC 8878 streaming Zstandard frame declaring an explicit
    /// `window_descriptor` byte (no `Single_Segment_flag`, no `Frame_Content_Size`).
    fn zstd_streaming_raw_frame(window_descriptor: u8, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= 128 * 1024);
        let mut out = Vec::with_capacity(9 + payload.len());
        // RFC 8878 Zstandard magic number (0xFD2FB528 LE).
        out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        // Frame_Header_Descriptor: Single_Segment_flag=0 (Window_Descriptor present), no FCS, no checksum.
        out.push(0x00);
        out.push(window_descriptor);
        // Block_Header (3 bytes LE): Last_Block=1, Block_Type=0 (Raw), Block_Size=payload.len().
        let block_header = 1u32 | ((payload.len() as u32) << 3);
        out.push((block_header & 0xff) as u8);
        out.push(((block_header >> 8) & 0xff) as u8);
        out.push(((block_header >> 16) & 0xff) as u8);
        out.extend_from_slice(payload);
        out
    }

    /// Encodes an RFC 8878 streaming Zstandard frame with `num_blocks` RLE blocks of 1024 bytes each.
    fn zstd_streaming_rle_frame(window_descriptor: u8, byte: u8, num_blocks: usize) -> Vec<u8> {
        assert!(num_blocks > 0);
        let mut out = Vec::with_capacity(6 + num_blocks * 4);
        out.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        out.push(0x00);
        out.push(window_descriptor);
        for idx in 0..num_blocks {
            let is_last = u32::from(idx + 1 == num_blocks);
            // Block_Type = 1 (RLE_Block), Block_Size = 1024.
            let block_header = is_last | (1u32 << 1) | (1024u32 << 3);
            out.push((block_header & 0xff) as u8);
            out.push(((block_header >> 8) & 0xff) as u8);
            out.push(((block_header >> 16) & 0xff) as u8);
            out.push(byte);
        }
        out
    }

    #[test]
    fn decompresses_streaming_frames_within_8_mib_window_under_small_output_budget() {
        let payload = b"<html><body><h1>Streaming RFC 8878 zstd</h1></body></html>";

        // 128 KiB streaming window under a 4 KiB output budget (previously rejected when
        // max_window_size was clamped to max_output_bytes).
        let frame_128k = zstd_streaming_raw_frame(WINDOW_DESC_128_KIB, payload);
        let decoded_128k =
            decompress_zstd_bounded(&frame_128k, "https://example.org/zstd-128k", 4096)
                .expect("128 KiB streaming window frame must decode under 4 KiB output budget");
        assert_eq!(decoded_128k, payload);

        // Exact 8 MiB window boundary under a tiny 64-byte output budget.
        let frame_8m = zstd_streaming_raw_frame(WINDOW_DESC_8_MIB, payload);
        let decoded_8m = decompress_zstd_bounded(&frame_8m, "https://example.org/zstd-8m", 64)
            .expect("exact 8 MiB window frame must decode under small output budget");
        assert_eq!(decoded_8m, payload);

        // Zero-byte streaming frame with a 128 KiB window and max_output_bytes = 0.
        let empty_streaming = zstd_streaming_raw_frame(WINDOW_DESC_128_KIB, &[]);
        let decoded_empty =
            decompress_zstd_bounded(&empty_streaming, "https://example.org/zstd-empty", 0)
                .expect("zero-byte streaming frame must decode even when max_output_bytes is 0");
        assert!(decoded_empty.is_empty());
    }

    #[test]
    fn rejects_crafted_window_descriptors_above_8_mib_before_allocation() {
        // 9 MiB (smallest RFC 8878 descriptor step above 8 MiB) must fail closed.
        let frame_9m = zstd_streaming_raw_frame(WINDOW_DESC_9_MIB, b"hello");
        let err_9m =
            decompress_zstd_bounded(&frame_9m, "https://example.org/zstd-9m", 16 * 1024 * 1024)
                .expect_err("9 MiB window descriptor must be rejected");
        assert!(
            matches!(
                err_9m,
                HttpFetchError::DecompressionError { ref reason, .. }
                    if reason.contains("max window 8388608 bytes")
            ),
            "expected descriptive DecompressionError for 9 MiB window, got: {err_9m:?}"
        );

        // 3.75 GiB crafted header must fail closed immediately without excessive allocation.
        let frame_max = [
            0x28,
            0xB5,
            0x2F,
            0xFD,
            0x00,
            WINDOW_DESC_3_75_GIB,
            0x01,
            0x00,
            0x00,
        ];
        let err_max = decompress_zstd_bounded(&frame_max, "https://example.org/zstd-375g", 4096)
            .expect_err("3.75 GiB window descriptor must be rejected");
        assert!(
            matches!(err_max, HttpFetchError::DecompressionError { .. }),
            "expected DecompressionError for 3.75 GiB window, got: {err_max:?}"
        );
    }

    #[test]
    fn enforces_max_output_bytes_alongside_8_mib_window_cap() {
        // Single streaming frame with 128 KiB window exceeding max_output_bytes -> ResponseTooLarge.
        let payload = b"0123456789abcdef0123456789abcdef";
        let frame = zstd_streaming_raw_frame(WINDOW_DESC_128_KIB, payload);
        let limit = 16;
        let err = decompress_zstd_bounded(&frame, "https://example.org/zstd-limit", limit)
            .expect_err("payload exceeding max_output_bytes must return ResponseTooLarge");
        assert!(matches!(
            err,
            HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == limit
        ));

        // RLE decompression bomb with 128 KiB window (16 KiB output) under 128-byte cap.
        let rle_bomb = zstd_streaming_rle_frame(WINDOW_DESC_128_KIB, b'A', 16);
        let bomb_limit = 128;
        let bomb_err =
            decompress_zstd_bounded(&rle_bomb, "https://example.org/zstd-bomb", bomb_limit)
                .expect_err("RLE bomb exceeding max_output_bytes must return ResponseTooLarge");
        assert!(matches!(
            bomb_err,
            HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == bomb_limit
        ));

        // Concatenated multi-frame streaming payload where each frame fits within 8 MiB window:
        // succeeds within budget and fails with ResponseTooLarge once cumulative output exceeds it.
        let part1 = b"first-streaming-frame;";
        let part2 = b"second-streaming-frame;";
        let mut multi = zstd_streaming_raw_frame(WINDOW_DESC_128_KIB, part1);
        multi.extend_from_slice(&zstd_streaming_raw_frame(WINDOW_DESC_128_KIB, part2));

        let expected = [part1.as_slice(), part2.as_slice()].concat();
        let decoded =
            decompress_zstd_bounded(&multi, "https://example.org/zstd-multi-ok", expected.len())
                .expect("multi-frame streaming payload within cumulative budget must decode");
        assert_eq!(decoded, expected);

        let tight_limit = part1.len() + 4;
        let multi_err =
            decompress_zstd_bounded(&multi, "https://example.org/zstd-multi-over", tight_limit)
                .expect_err("multi-frame payload exceeding cumulative limit must fail");
        assert!(matches!(
            multi_err,
            HttpFetchError::ResponseTooLarge { limit_bytes, .. } if limit_bytes == tight_limit
        ));
    }
}
