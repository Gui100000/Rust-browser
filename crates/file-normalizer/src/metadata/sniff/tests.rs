use crate::converter::{
    ConversionError, ConversionLimits, ExtractedMediaFrame, encode_avi_png_for_internal,
    encode_rgba_png_for_internal, encode_wav_pcm, inspect_avi_png_header_for_internal,
};
use crate::format_sniff::PNG_SIGNATURE as PNG_SIG;

use super::super::embedded::find_subslice;
use super::audio_video::{inspect_avi_png, inspect_wav};

#[test]
fn header_only_wav_inspection_validates_and_extracts_metadata() {
    let pcm = vec![0u8; 22_050 * 2]; // 1.0s of 22.05kHz mono 16-bit PCM
    let wav = encode_wav_pcm(22_050, 1, 16, &pcm, ConversionLimits::default())
        .expect("valid wav should encode");

    let mut warnings = Vec::new();
    let meta = inspect_wav(&wav, &mut warnings);
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(meta.sample_rate, Some(22_050));
    assert_eq!(meta.channels, Some(1));
    assert_eq!(meta.bits_per_sample, Some(16));
    assert_eq!(meta.estimated_duration_ms, Some(1_000));

    // Malformed WAV (unaligned data chunk length) must fail closed with a warning.
    let mut unaligned = wav.clone();
    // Append 1 byte to data chunk length and RIFF length so data_len % block_align != 0.
    let riff_len = u32::from_le_bytes([unaligned[4], unaligned[5], unaligned[6], unaligned[7]]);
    unaligned[4..8].copy_from_slice(&(riff_len + 1).to_le_bytes());
    let data_len = u32::from_le_bytes([unaligned[40], unaligned[41], unaligned[42], unaligned[43]]);
    unaligned[40..44].copy_from_slice(&(data_len + 1).to_le_bytes());
    unaligned.push(0);

    let mut bad_warnings = Vec::new();
    let bad_meta = inspect_wav(&unaligned, &mut bad_warnings);
    assert!(bad_meta.sample_rate.is_none());
    assert!(
        !bad_warnings.is_empty(),
        "unaligned WAV data chunk must emit warning"
    );
}

#[test]
fn header_only_avi_png_inspection_counts_frames_and_enforces_limits() {
    let rgba = [
        255u8, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
    ];
    let png = encode_rgba_png_for_internal(2, 2, &rgba, ConversionLimits::default())
        .expect("valid 2x2 png");
    let frames = vec![
        ExtractedMediaFrame {
            timestamp_ms: 0,
            duration_ms: 100,
            semantic_root_hash: 0,
            pixel_hash: 0,
            width: 2,
            height: 2,
            som_marker_count: 0,
            png_bytes: png.clone(),
        },
        ExtractedMediaFrame {
            timestamp_ms: 100,
            duration_ms: 100,
            semantic_root_hash: 0,
            pixel_hash: 0,
            width: 2,
            height: 2,
            som_marker_count: 0,
            png_bytes: png,
        },
    ];
    let avi = encode_avi_png_for_internal(2, 2, 10, &frames, ConversionLimits::default())
        .expect("valid avi mpng");

    let mut warnings = Vec::new();
    let meta = inspect_avi_png(&avi, &mut warnings);
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    assert_eq!(meta.width, Some(2));
    assert_eq!(meta.height, Some(2));
    assert_eq!(meta.fps, Some(10));
    assert_eq!(meta.frame_count, Some(2));
    assert_eq!(meta.estimated_duration_ms, Some(200));

    // Enforce limits.max_frames in header-only AVI parser.
    let one_frame_limit = ConversionLimits {
        max_frames: 1,
        ..ConversionLimits::default()
    };
    let limit_err = inspect_avi_png_header_for_internal(&avi, one_frame_limit)
        .expect_err("2-frame AVI must fail when max_frames == 1");
    assert!(matches!(
        limit_err,
        ConversionError::FrameLimitExceeded { actual: 2, max: 1 }
    ));

    // Corrupt the PNG signature of the first 00dc frame and confirm fail-closed behavior.
    let mut corrupt_avi = avi.clone();
    let pos = find_subslice(&corrupt_avi, &PNG_SIG).expect("png signature must exist in avi");
    corrupt_avi[pos] ^= 0xFF;
    let mut corrupt_warnings = Vec::new();
    let corrupt_meta = inspect_avi_png(&corrupt_avi, &mut corrupt_warnings);
    assert!(corrupt_meta.frame_count.is_none());
    assert!(
        !corrupt_warnings.is_empty(),
        "corrupt 00dc PNG signature must emit warning"
    );
}
