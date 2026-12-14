use super::encode::{AVI_BASE_OVERHEAD_BYTES, PFS_HEADER_BYTES};
use super::*;
use crate::render::RenderMode;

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
