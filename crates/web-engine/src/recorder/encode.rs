use super::config::{MAX_RECORDING_FPS, MIN_RECORDING_FPS, PFS_MAGIC, clamp_u8};
use super::session::RecordedFrame;

/// Fixed byte overhead of an `AviPng` RIFF/AVI container with zero frames:
/// `RIFF` header (12) + `LIST hdrl` (200) + `LIST movi` header (12) + `idx1` header (8) = 232 bytes.
pub(super) const AVI_BASE_OVERHEAD_BYTES: usize = 232;

/// Per-frame overhead in `AviPng`: `00dc` chunk header (8) + `idx1` entry (16) = 24 bytes
/// (plus 1 padding byte when the frame payload length is odd).
pub(super) const AVI_PER_FRAME_OVERHEAD_BYTES: usize = 24;

/// Fixed header size of a `PngFrameSequence` (`PFS1`) container in bytes.
pub(super) const PFS_HEADER_BYTES: usize = 24;

/// Per-frame header size in a `PngFrameSequence` (`PFS1`) container in bytes.
pub(super) const PFS_PER_FRAME_HEADER_BYTES: usize = 48;

/// Standard AVI main header flag indicating an `idx1` index chunk is present (`AVIF_HASINDEX`).
const AVIF_HASINDEX: u32 = 0x0000_0010;

/// Standard AVI index entry flag marking an intra-coded keyframe (`AVIIF_KEYFRAME`).
const AVIIF_KEYFRAME: u32 = 0x0000_0010;

/// Standard AVI index entry flags for a zero-byte drop frame (`0` — non-keyframe repeat).
const AVI_DROP_FRAME_FLAGS: u32 = 0;

/// Deterministic cumulative duration-to-tick quantizer for constant-FPS AVI streams.
///
/// Tracks cumulative elapsed milliseconds across frames so rounding error does not drift over
/// multi-frame spans, while clamping every unique frame to at least one tick.
#[derive(Debug, Clone, Copy)]
pub(super) struct AviTickQuantizer {
    fps: u128,
    cumulative_ms: u128,
    emitted_ticks: u128,
}

impl AviTickQuantizer {
    /// Creates a new quantizer for the clamped target frame rate `fps`.
    pub(super) const fn new(fps: u8) -> Self {
        Self {
            fps: clamp_u8(fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS) as u128,
            cumulative_ms: 0,
            emitted_ticks: 0,
        }
    }

    /// Advances the quantizer by `duration_ms` and returns the quantized AVI tick count (`>= 1`).
    pub(super) fn next_ticks(&mut self, duration_ms: u64) -> usize {
        self.cumulative_ms = self.cumulative_ms.saturating_add(u128::from(duration_ms));
        let target_ticks = self
            .cumulative_ms
            .saturating_mul(self.fps)
            .saturating_add(500)
            / 1_000;
        let raw_ticks = target_ticks.saturating_sub(self.emitted_ticks).max(1);
        self.emitted_ticks = self.emitted_ticks.saturating_add(raw_ticks);
        usize::try_from(raw_ticks).unwrap_or(usize::MAX)
    }
}

/// Quantizes each frame's `duration_ms` into an AVI tick count (`>= 1`) using cumulative duration
/// quantization against `fps`.
pub(super) fn quantize_avi_frame_ticks(fps: u8, frames: &[RecordedFrame]) -> Vec<usize> {
    let mut quantizer = AviTickQuantizer::new(fps);
    let mut ticks_per_frame = Vec::with_capacity(frames.len());
    for frame in frames {
        ticks_per_frame.push(quantizer.next_ticks(frame.duration_ms));
    }
    ticks_per_frame
}

/// Encodes `frames` into a standard little-endian RIFF/AVI container using `MPNG` (PNG) video
/// frames, complete `hdrl` (`avih` + `strl`/`strh`/`strf`), `movi` (`00dc`), and `idx1` index.
///
/// Held frame durations spanning multiple ticks at `fps` emit one full PNG `00dc` keyframe chunk
/// (`AVIIF_KEYFRAME`) followed by `ticks - 1` standard zero-byte `00dc` drop-frame chunks
/// (`len = 0`, `idx1` flags `0`) so constant-FPS players preserve real-time playback timing.
pub(super) fn encode_avi_png(
    width: u32,
    height: u32,
    fps: u8,
    frames: &[RecordedFrame],
) -> Vec<u8> {
    let fps_u32 = u32::from(clamp_u8(fps, MIN_RECORDING_FPS, MAX_RECORDING_FPS));
    let ticks_per_frame = quantize_avi_frame_ticks(fps, frames);
    let total_ticks = ticks_per_frame
        .iter()
        .copied()
        .fold(0usize, usize::saturating_add);
    let total_frames = u32::try_from(total_ticks).unwrap_or(u32::MAX);
    let max_frame_size = frames
        .iter()
        .map(|f| u32::try_from(f.payload.len()).unwrap_or(u32::MAX))
        .max()
        .unwrap_or(0);
    let micro_sec_per_frame = 1_000_000u32 / fps_u32;
    let max_bytes_per_sec = max_frame_size.saturating_mul(fps_u32);
    let bi_size_image = width.saturating_mul(height).saturating_mul(4);

    // Precompute exact movi and idx1 payload lengths (including zero-byte drop frames).
    let mut movi_data_len = 4usize; // "movi" list type
    for (frame, &ticks) in frames.iter().zip(&ticks_per_frame) {
        let padded = frame.payload.len().saturating_add(frame.payload.len() & 1);
        let drop_ticks = ticks.saturating_sub(1);
        movi_data_len = movi_data_len
            .saturating_add(8)
            .saturating_add(padded)
            .saturating_add(drop_ticks.saturating_mul(8));
    }
    let idx1_data_len = total_ticks.saturating_mul(16);

    // hdrl LIST payload: "hdrl" (4) + avih chunk (64) + strl LIST (124) = 192 bytes.
    const STRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + 40); // 116
    const HDRL_DATA_LEN: u32 = 4 + (8 + 56) + (8 + STRL_DATA_LEN); // 192

    let riff_data_len = 4usize
        .saturating_add(8 + HDRL_DATA_LEN as usize)
        .saturating_add(8 + movi_data_len)
        .saturating_add(8 + idx1_data_len);

    let mut out = Vec::with_capacity(8usize.saturating_add(riff_data_len));

    // Top-level RIFF AVI header.
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(
        &u32::try_from(riff_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"AVI ");

    // LIST hdrl
    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&HDRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"hdrl");

    // avih (AVIMAINHEADER, 56 bytes)
    out.extend_from_slice(b"avih");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(&micro_sec_per_frame.to_le_bytes()); // dwMicroSecPerFrame
    out.extend_from_slice(&max_bytes_per_sec.to_le_bytes()); // dwMaxBytesPerSec
    out.extend_from_slice(&0u32.to_le_bytes()); // dwPaddingGranularity
    out.extend_from_slice(&AVIF_HASINDEX.to_le_bytes()); // dwFlags
    out.extend_from_slice(&total_frames.to_le_bytes()); // dwTotalFrames
    out.extend_from_slice(&0u32.to_le_bytes()); // dwInitialFrames
    out.extend_from_slice(&1u32.to_le_bytes()); // dwStreams
    out.extend_from_slice(&max_frame_size.to_le_bytes()); // dwSuggestedBufferSize
    out.extend_from_slice(&width.to_le_bytes()); // dwWidth
    out.extend_from_slice(&height.to_le_bytes()); // dwHeight
    out.extend_from_slice(&[0u8; 16]); // dwReserved[4]

    // LIST strl
    out.extend_from_slice(b"LIST");
    out.extend_from_slice(&STRL_DATA_LEN.to_le_bytes());
    out.extend_from_slice(b"strl");

    // strh (AVISTREAMHEADER, 56 bytes)
    out.extend_from_slice(b"strh");
    out.extend_from_slice(&56u32.to_le_bytes());
    out.extend_from_slice(b"vids"); // fccType
    out.extend_from_slice(b"MPNG"); // fccHandler
    out.extend_from_slice(&0u32.to_le_bytes()); // dwFlags
    out.extend_from_slice(&0u16.to_le_bytes()); // wPriority
    out.extend_from_slice(&0u16.to_le_bytes()); // wLanguage
    out.extend_from_slice(&0u32.to_le_bytes()); // dwInitialFrames
    out.extend_from_slice(&1u32.to_le_bytes()); // dwScale
    out.extend_from_slice(&fps_u32.to_le_bytes()); // dwRate
    out.extend_from_slice(&0u32.to_le_bytes()); // dwStart
    out.extend_from_slice(&total_frames.to_le_bytes()); // dwLength
    out.extend_from_slice(&max_frame_size.to_le_bytes()); // dwSuggestedBufferSize
    out.extend_from_slice(&u32::MAX.to_le_bytes()); // dwQuality (default)
    out.extend_from_slice(&0u32.to_le_bytes()); // dwSampleSize (variable)
    let rc_right = i16::try_from(width.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    let rc_bottom = i16::try_from(height.min(i16::MAX as u32)).unwrap_or(i16::MAX);
    out.extend_from_slice(&0i16.to_le_bytes()); // rcFrame.left
    out.extend_from_slice(&0i16.to_le_bytes()); // rcFrame.top
    out.extend_from_slice(&rc_right.to_le_bytes()); // rcFrame.right
    out.extend_from_slice(&rc_bottom.to_le_bytes()); // rcFrame.bottom

    // strf (BITMAPINFOHEADER, 40 bytes)
    out.extend_from_slice(b"strf");
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    let bi_width = i32::try_from(width.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    let bi_height = i32::try_from(height.min(i32::MAX as u32)).unwrap_or(i32::MAX);
    out.extend_from_slice(&bi_width.to_le_bytes()); // biWidth
    out.extend_from_slice(&bi_height.to_le_bytes()); // biHeight
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount (RGBA8)
    out.extend_from_slice(b"MPNG"); // biCompression
    out.extend_from_slice(&bi_size_image.to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    out.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    out.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // LIST movi
    out.extend_from_slice(b"LIST");
    out.extend_from_slice(
        &u32::try_from(movi_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(b"movi");

    let mut index_entries: Vec<(u32, u32, u32)> = Vec::with_capacity(total_ticks);
    let mut movi_rel_offset = 4u32; // Offset relative to the start of "movi"
    for (frame, &ticks) in frames.iter().zip(&ticks_per_frame) {
        let len_u32 = u32::try_from(frame.payload.len()).unwrap_or(u32::MAX);
        index_entries.push((AVIIF_KEYFRAME, movi_rel_offset, len_u32));

        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&len_u32.to_le_bytes());
        out.extend_from_slice(&frame.payload);
        let pad = (frame.payload.len() & 1) as u32;
        if pad == 1 {
            out.push(0x00);
        }
        movi_rel_offset = movi_rel_offset
            .saturating_add(8)
            .saturating_add(len_u32)
            .saturating_add(pad);

        // Emit zero-byte 00dc drop frames for held ticks beyond the initial keyframe tick.
        for _ in 1..ticks {
            index_entries.push((AVI_DROP_FRAME_FLAGS, movi_rel_offset, 0));
            out.extend_from_slice(b"00dc");
            out.extend_from_slice(&0u32.to_le_bytes());
            movi_rel_offset = movi_rel_offset.saturating_add(8);
        }
    }

    // idx1 index table
    out.extend_from_slice(b"idx1");
    out.extend_from_slice(
        &u32::try_from(idx1_data_len)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for (flags, offset, length) in index_entries {
        out.extend_from_slice(b"00dc");
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&length.to_le_bytes());
    }

    out
}

/// Encodes `frames` into a deterministic `PFS1` binary PNG frame sequence container.
pub(super) fn encode_png_frame_sequence(
    width: u32,
    height: u32,
    fps: u8,
    deduplicated_frame_count: usize,
    frames: &[RecordedFrame],
) -> Vec<u8> {
    let total_size = frames.iter().fold(PFS_HEADER_BYTES, |acc, f| {
        acc.saturating_add(PFS_PER_FRAME_HEADER_BYTES)
            .saturating_add(f.payload.len())
    });

    let mut out = Vec::with_capacity(total_size);
    out.extend_from_slice(PFS_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes()); // format version 1
    out.extend_from_slice(&u16::from(fps).to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(
        &u32::try_from(frames.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u32::try_from(deduplicated_frame_count)
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );

    for frame in frames {
        out.extend_from_slice(&frame.timestamp_ms.to_le_bytes());
        out.extend_from_slice(&frame.duration_ms.to_le_bytes());
        out.extend_from_slice(&frame.semantic_root_hash.to_le_bytes());
        out.extend_from_slice(&frame.pixel_hash.to_le_bytes());
        out.extend_from_slice(&frame.width.to_le_bytes());
        out.extend_from_slice(&frame.height.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(frame.som_marker_count)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u32::try_from(frame.payload.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(&frame.payload);
    }

    out
}
