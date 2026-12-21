//! Pure-Rust bounded RFC 8878 Zstandard (`zstd`) decompression using `ruzstd`.
//!
//! Enforces both a strict per-frame window size cap before allocation (via
//! `StreamingDecoder::new_with_max_window_size`) and a cumulative `max_output_bytes`
//! ceiling across single-frame and concatenated multi-frame payloads.

use std::io::Read;

use super::HttpFetchError;

/// Minimum RFC 8878 window size cap (1 KiB).
const MIN_ZSTD_WINDOW_BYTES: usize = 1024;

/// Maximum RFC 8878 window size cap (8 MiB) to reject oversized window descriptors before
/// allocation (RFC 8878 allows descriptors up to 3.75 GiB).
const MAX_ZSTD_WINDOW_BYTES: usize = 8 * 1024 * 1024;

/// Chunk size used when streaming decompressed bytes out of `ruzstd`.
const ZSTD_READ_CHUNK_BYTES: usize = 8192;

/// Pure-Rust bounded RFC 8878 Zstandard (`zstd`) decompression using `ruzstd` with strict
/// window-size and cumulative decompression-bomb enforcement against `max_output_bytes`.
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

    let max_window_size =
        u64::try_from(max_output_bytes.clamp(MIN_ZSTD_WINDOW_BYTES, MAX_ZSTD_WINDOW_BYTES))
            .unwrap_or(MAX_ZSTD_WINDOW_BYTES as u64);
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
            reason: format!("invalid or oversized Zstandard frame header: {err}"),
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
