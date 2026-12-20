use super::encode::{
    AVI_BASE_OVERHEAD_BYTES, AVI_PER_FRAME_OVERHEAD_BYTES, PFS_HEADER_BYTES,
    quantize_avi_frame_ticks,
};
use super::*;
use crate::render::RenderMode;

struct ParsedAvi<'a> {
    avih_total_frames: u32,
    strh_length: u32,
    movi_chunks: Vec<(u32, &'a [u8])>,
    idx1_entries: Vec<(u32, u32, u32)>,
}

fn parse_avi(bytes: &[u8]) -> ParsedAvi<'_> {
    assert!(bytes.len() >= 12);
    assert_eq!(&bytes[0..4], b"RIFF");
    let riff_size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    assert_eq!(riff_size + 8, bytes.len());
    assert_eq!(&bytes[8..12], b"AVI ");

    let mut pos = 12usize;
    let mut avih_total_frames = 0u32;
    let mut strh_length = 0u32;
    let mut movi_chunks = Vec::new();
    let mut idx1_entries = Vec::new();

    while pos < bytes.len() {
        let fourcc = &bytes[pos..pos + 4];
        let size = u32::from_le_bytes(bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let payload_start = pos + 8;
        let payload_end = payload_start + size;
        match fourcc {
            b"LIST" => match &bytes[payload_start..payload_start + 4] {
                b"hdrl" => {
                    let mut hpos = payload_start + 4;
                    while hpos < payload_end {
                        let hcc = &bytes[hpos..hpos + 4];
                        let hsize =
                            u32::from_le_bytes(bytes[hpos + 4..hpos + 8].try_into().unwrap())
                                as usize;
                        let hdata = &bytes[hpos + 8..hpos + 8 + hsize];
                        if hcc == b"avih" {
                            avih_total_frames =
                                u32::from_le_bytes(hdata[16..20].try_into().unwrap());
                        } else if hcc == b"LIST" && &hdata[0..4] == b"strl" {
                            let mut spos = 4usize;
                            while spos < hdata.len() {
                                let scc = &hdata[spos..spos + 4];
                                let ssize = u32::from_le_bytes(
                                    hdata[spos + 4..spos + 8].try_into().unwrap(),
                                ) as usize;
                                let sdata = &hdata[spos + 8..spos + 8 + ssize];
                                if scc == b"strh" {
                                    strh_length =
                                        u32::from_le_bytes(sdata[32..36].try_into().unwrap());
                                }
                                spos += 8 + ssize + (ssize & 1);
                            }
                        }
                        hpos += 8 + hsize + (hsize & 1);
                    }
                }
                b"movi" => {
                    let movi_start = payload_start;
                    let mut mpos = payload_start + 4;
                    while mpos < payload_end {
                        assert_eq!(&bytes[mpos..mpos + 4], b"00dc");
                        let msize =
                            u32::from_le_bytes(bytes[mpos + 4..mpos + 8].try_into().unwrap())
                                as usize;
                        let rel_offset = (mpos - movi_start) as u32;
                        movi_chunks.push((rel_offset, &bytes[mpos + 8..mpos + 8 + msize]));
                        mpos += 8 + msize + (msize & 1);
                    }
                }
                _ => {}
            },
            b"idx1" => {
                let mut ipos = payload_start;
                while ipos < payload_end {
                    assert_eq!(&bytes[ipos..ipos + 4], b"00dc");
                    let flags = u32::from_le_bytes(bytes[ipos + 4..ipos + 8].try_into().unwrap());
                    let offset = u32::from_le_bytes(bytes[ipos + 8..ipos + 12].try_into().unwrap());
                    let length =
                        u32::from_le_bytes(bytes[ipos + 12..ipos + 16].try_into().unwrap());
                    idx1_entries.push((flags, offset, length));
                    ipos += 16;
                }
            }
            _ => {}
        }
        pos = payload_end + (size & 1);
    }

    ParsedAvi {
        avih_total_frames,
        strh_length,
        movi_chunks,
        idx1_entries,
    }
}

fn dummy_frame(
    width: u32,
    height: u32,
    payload: Vec<u8>,
    som_marker_count: usize,
) -> RenderedFrame {
    RenderedFrame {
        width,
        height,
        mode_used: RenderMode::CpuSoftware,
        png_bytes: payload,
        som_marker_count,
    }
}

#[test]
fn config_sanitization_clamps_extreme_values() {
    let zero = VideoRecordingConfig {
        fps: 0,
        max_frames: 0,
        max_duration_ms: 0,
        max_bytes: 0,
        include_set_of_mark: false,
        deduplicate_unchanged_frames: true,
        format: VideoContainerFormat::AviPng,
    }
    .sanitized();
    assert_eq!(zero.fps, MIN_RECORDING_FPS);
    assert_eq!(zero.max_frames, 1);
    assert_eq!(zero.max_duration_ms, 1);
    assert_eq!(zero.max_bytes, 0);

    let huge = VideoRecordingConfig {
        fps: 255,
        max_frames: usize::MAX,
        max_duration_ms: u64::MAX,
        max_bytes: usize::MAX,
        include_set_of_mark: true,
        deduplicate_unchanged_frames: false,
        format: VideoContainerFormat::PngFrameSequence,
    }
    .sanitized();
    assert_eq!(huge.fps, MAX_RECORDING_FPS);
    assert_eq!(huge.max_frames, HARD_MAX_RECORDING_FRAMES);
    assert_eq!(huge.max_bytes, HARD_MAX_RECORDING_BYTES);
}

#[test]
fn avi_png_size_estimate_matches_encoded_length_for_even_and_odd_payloads() {
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(VideoRecordingConfig::default().with_deduplicate_unchanged_frames(false))
        .expect("start");
    assert_eq!(
        recorder.estimated_container_bytes(),
        AVI_BASE_OVERHEAD_BYTES
    );

    // Odd-length payload (5 bytes -> padded to 6 bytes in RIFF)
    recorder
        .capture_rendered_frame(
            "https://example.org",
            1,
            dummy_frame(16, 16, vec![1, 2, 3, 4, 5], 0),
            0,
        )
        .expect("frame 0");
    // Even-length payload (4 bytes -> no pad byte)
    recorder
        .capture_rendered_frame(
            "https://example.org",
            2,
            dummy_frame(16, 16, vec![6, 7, 8, 9], 1),
            100,
        )
        .expect("frame 1");

    let estimated = recorder.estimated_container_bytes();
    let recording = recorder.stop().expect("stop");
    assert_eq!(recording.container_bytes.len(), estimated);
    assert_eq!(&recording.container_bytes[0..4], b"RIFF");
    assert_eq!(&recording.container_bytes[8..12], b"AVI ");
    let riff_size =
        u32::from_le_bytes(recording.container_bytes[4..8].try_into().unwrap()) as usize;
    assert_eq!(riff_size + 8, recording.container_bytes.len());
}

#[test]
fn pfs_size_estimate_matches_encoded_length() {
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_format(VideoContainerFormat::PngFrameSequence)
                .with_deduplicate_unchanged_frames(false),
        )
        .expect("start");
    assert_eq!(recorder.estimated_container_bytes(), PFS_HEADER_BYTES);

    recorder
        .capture_rendered_frame(
            "https://example.org",
            10,
            dummy_frame(8, 8, vec![0xAB; 7], 2),
            0,
        )
        .expect("frame 0");
    let estimated = recorder.estimated_container_bytes();
    let recording = recorder.stop().expect("stop");
    assert_eq!(recording.container_bytes.len(), estimated);
    assert_eq!(&recording.container_bytes[0..4], PFS_MAGIC);
}

#[test]
fn bounded_debug_omits_raw_container_and_frame_bytes() {
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(VideoRecordingConfig::default())
        .expect("start");
    recorder
        .capture_rendered_frame(
            "https://example.org",
            42,
            dummy_frame(32, 32, vec![0xCC; 4096], 1),
            0,
        )
        .expect("frame");
    let recording = recorder.stop().expect("stop");

    let frame_dbg = format!("{:?}", recording.frames[0]);
    assert!(frame_dbg.contains("payload_len: 4096"));
    assert!(frame_dbg.len() < 300);

    let rec_dbg = format!("{recording:?}");
    assert!(rec_dbg.contains("container_bytes_len:"));
    assert!(rec_dbg.len() < 400);
}

#[test]
fn lifecycle_errors_are_enforced_without_panicking() {
    let mut recorder = ViewportRecorder::new();
    assert!(!recorder.is_active());
    assert_eq!(recorder.stop(), Err(RecordingError::NotActive));
    assert_eq!(
        recorder.capture_rendered_frame("https://example.org", 1, dummy_frame(8, 8, vec![1], 0), 0),
        Err(RecordingError::NotActive)
    );

    recorder
        .start(VideoRecordingConfig::default())
        .expect("start");
    assert!(recorder.is_active());
    assert_eq!(
        recorder.start(VideoRecordingConfig::default()),
        Err(RecordingError::AlreadyActive)
    );

    let empty_recording = recorder.stop().expect("stop empty session");
    assert!(!recorder.is_active());
    assert_eq!(empty_recording.frame_count, 0);
    assert_eq!(empty_recording.total_duration_ms, 0);
    assert_eq!(
        empty_recording.container_bytes.len(),
        AVI_BASE_OVERHEAD_BYTES
    );
}

#[test]
fn avi_png_deduplicated_frames_emit_zero_byte_drop_frames_and_match_estimate() {
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_deduplicate_unchanged_frames(true)
                .with_format(VideoContainerFormat::AviPng),
        )
        .expect("start");

    let payload0 = vec![1, 2, 3, 4, 5]; // odd length -> padded to 6
    let payload1 = vec![6, 7, 8, 9]; // even length -> 4

    // Frame 0 at t=0ms (1 tick)
    assert!(matches!(
        recorder
            .capture_rendered_frame(
                "https://example.org",
                1,
                dummy_frame(16, 16, payload0.clone(), 0),
                0,
            )
            .expect("frame 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    let after_f0 = AVI_BASE_OVERHEAD_BYTES + 6 + AVI_PER_FRAME_OVERHEAD_BYTES;
    assert_eq!(recorder.estimated_container_bytes(), after_f0);

    // Deduplicate at t=100ms (200ms -> 2 ticks: +1 drop frame = +24 bytes)
    assert_eq!(
        recorder
            .capture_rendered_frame(
                "https://example.org",
                1,
                dummy_frame(16, 16, payload0.clone(), 0),
                100,
            )
            .expect("dedup 1"),
        CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 200,
        }
    );
    assert_eq!(
        recorder.estimated_container_bytes(),
        after_f0 + AVI_PER_FRAME_OVERHEAD_BYTES
    );

    // Deduplicate via pre-render path at t=200ms (300ms -> 3 ticks: +2 drop frames)
    assert_eq!(
        recorder
            .try_deduplicate_before_render("https://example.org", 1, 16, 16, 200)
            .expect("pre-render dedup 2"),
        Some(CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 300,
        })
    );
    assert_eq!(
        recorder.estimated_container_bytes(),
        after_f0 + 2 * AVI_PER_FRAME_OVERHEAD_BYTES
    );

    // Frame 1 at t=300ms (1 tick) + deduplicated at t=400ms (200ms -> 2 ticks)
    assert!(matches!(
        recorder
            .capture_rendered_frame(
                "https://example.org",
                2,
                dummy_frame(16, 16, payload1.clone(), 1),
                300,
            )
            .expect("frame 1"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));
    assert_eq!(
        recorder
            .try_deduplicate_before_render("https://example.org", 2, 16, 16, 400)
            .expect("pre-render dedup frame 1"),
        Some(CaptureOutcome::Deduplicated {
            frame_index: 1,
            extended_duration_ms: 200,
        })
    );

    let estimated = recorder.estimated_container_bytes();
    let recording = recorder.stop().expect("stop");
    assert_eq!(recording.frame_count, 2);
    assert_eq!(recording.deduplicated_frame_count, 3);
    assert_eq!(recording.total_duration_ms, 500);
    assert_eq!(recording.container_bytes.len(), estimated);

    let parsed = parse_avi(&recording.container_bytes);
    assert_eq!(parsed.avih_total_frames, 5);
    assert_eq!(parsed.strh_length, 5);
    assert_eq!(parsed.movi_chunks.len(), 5);
    assert_eq!(parsed.idx1_entries.len(), 5);

    // Tick 0: keyframe payload0
    assert_eq!(parsed.movi_chunks[0].1, payload0.as_slice());
    assert_eq!(parsed.idx1_entries[0].0, 0x10);
    assert_eq!(parsed.idx1_entries[0].1, parsed.movi_chunks[0].0);
    assert_eq!(parsed.idx1_entries[0].2, payload0.len() as u32);

    // Ticks 1 & 2: zero-byte drop frames for frame 0
    for tick in [1usize, 2] {
        assert!(parsed.movi_chunks[tick].1.is_empty());
        assert_eq!(parsed.idx1_entries[tick].0, 0);
        assert_eq!(parsed.idx1_entries[tick].1, parsed.movi_chunks[tick].0);
        assert_eq!(parsed.idx1_entries[tick].2, 0);
    }

    // Tick 3: keyframe payload1
    assert_eq!(parsed.movi_chunks[3].1, payload1.as_slice());
    assert_eq!(parsed.idx1_entries[3].0, 0x10);
    assert_eq!(parsed.idx1_entries[3].1, parsed.movi_chunks[3].0);
    assert_eq!(parsed.idx1_entries[3].2, payload1.len() as u32);

    // Tick 4: zero-byte drop frame for frame 1
    assert!(parsed.movi_chunks[4].1.is_empty());
    assert_eq!(parsed.idx1_entries[4].0, 0);
    assert_eq!(parsed.idx1_entries[4].1, parsed.movi_chunks[4].0);
    assert_eq!(parsed.idx1_entries[4].2, 0);
}

#[test]
fn avi_tick_quantization_cumulative_avoids_drift_and_clamps_short_intervals() {
    // Empty slice produces zero ticks without underflow.
    assert!(quantize_avi_frame_ticks(10, &[]).is_empty());

    let make_frame = |duration_ms: u64| RecordedFrame {
        timestamp_ms: 0,
        duration_ms,
        width: 8,
        height: 8,
        semantic_root_hash: 0,
        pixel_hash: 0,
        som_marker_count: 0,
        payload: vec![1, 2],
    };

    // Very short intervals clamp to at least 1 tick each.
    let short_frames = vec![make_frame(0), make_frame(1), make_frame(5)];
    assert_eq!(quantize_avi_frame_ticks(10, &short_frames), vec![1, 1, 1]);

    // 24 FPS cumulative quantization: two 60ms frames = 120ms (~2.88 ticks -> 3 ticks total).
    // Individual rounding would produce [1, 1] = 2 ticks (drifting), while cumulative produces [1, 2].
    let frames_24fps = vec![make_frame(60), make_frame(60)];
    assert_eq!(quantize_avi_frame_ticks(24, &frames_24fps), vec![1, 2]);
}

#[test]
fn avi_png_deduplication_and_sparse_gaps_enforce_max_bytes() {
    // Budget allows: base (232) + frame0 padded payload (4) + 2 ticks (48) = 284 bytes.
    // A 3rd tick would require 308 bytes and must be rejected without mutating session state.
    let payload0 = vec![0xAA; 4];
    let max_bytes = AVI_BASE_OVERHEAD_BYTES + 4 + 2 * AVI_PER_FRAME_OVERHEAD_BYTES;

    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_max_bytes(max_bytes)
                .with_deduplicate_unchanged_frames(true)
                .with_format(VideoContainerFormat::AviPng),
        )
        .expect("start");

    recorder
        .capture_rendered_frame(
            "https://example.org",
            7,
            dummy_frame(8, 8, payload0.clone(), 0),
            0,
        )
        .expect("frame 0 fits");

    // 1st deduplication (200ms -> 2 ticks) fits exactly at max_bytes.
    assert_eq!(
        recorder
            .try_deduplicate_before_render("https://example.org", 7, 8, 8, 100)
            .expect("first dedup fits"),
        Some(CaptureOutcome::Deduplicated {
            frame_index: 0,
            extended_duration_ms: 200,
        })
    );
    assert_eq!(recorder.estimated_container_bytes(), max_bytes);

    // 2nd deduplication via pre-render path (300ms -> 3 ticks) exceeds max_bytes.
    assert_eq!(
        recorder.try_deduplicate_before_render("https://example.org", 7, 8, 8, 200),
        Err(RecordingError::ByteBudgetExceeded {
            attempted_bytes: max_bytes + AVI_PER_FRAME_OVERHEAD_BYTES,
            max_bytes,
        })
    );

    // 2nd deduplication via capture_rendered_frame also fails closed without mutating state.
    assert_eq!(
        recorder.capture_rendered_frame(
            "https://example.org",
            7,
            dummy_frame(8, 8, payload0, 0),
            200,
        ),
        Err(RecordingError::ByteBudgetExceeded {
            attempted_bytes: max_bytes + AVI_PER_FRAME_OVERHEAD_BYTES,
            max_bytes,
        })
    );

    // Session state was not mutated by rejected deduplications and estimate matches encoded bytes.
    assert_eq!(recorder.deduplicated_frame_count(), 1);
    assert_eq!(recorder.estimated_container_bytes(), max_bytes);
    let recording = recorder.stop().expect("stop after budget rejection");
    assert_eq!(recording.total_duration_ms, 200);
    assert_eq!(recording.container_bytes.len(), max_bytes);

    // Also verify sparse timestamp gaps between distinct frames match estimated_container_bytes().
    let mut sparse = ViewportRecorder::new();
    sparse
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_deduplicate_unchanged_frames(false)
                .with_format(VideoContainerFormat::AviPng),
        )
        .expect("start sparse");
    sparse
        .capture_rendered_frame(
            "https://example.org",
            1,
            dummy_frame(8, 8, vec![1; 5], 0),
            0,
        )
        .expect("sparse frame 0");
    sparse
        .capture_rendered_frame(
            "https://example.org",
            2,
            dummy_frame(8, 8, vec![2; 4], 0),
            500,
        )
        .expect("sparse frame 1");
    let sparse_est = sparse.estimated_container_bytes();
    let sparse_rec = sparse.stop().expect("stop sparse");
    assert_eq!(sparse_rec.container_bytes.len(), sparse_est);
    let parsed_sparse = parse_avi(&sparse_rec.container_bytes);
    assert_eq!(parsed_sparse.avih_total_frames, 6);
    assert_eq!(parsed_sparse.strh_length, 6);
}
