use super::*;
use crate::converter::{ConversionLimits, encode_wav_pcm};

#[test]
fn wav_fallback_inspect_audio_parses_header_and_enforces_limits() {
    let pcm = vec![0u8; 44_100 * 2 * 2 / 10]; // 0.1s of 44.1kHz stereo 16-bit PCM
    let wav = encode_wav_pcm(44_100, 2, 16, &pcm, ConversionLimits::default())
        .expect("valid wav should encode");

    let info = WavFallbackAudioDecoder
        .inspect_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/tone.wav",
            AudioDecodeLimits::default(),
        )
        .expect("header-only WAV inspection should succeed");
    assert_eq!(info.mime_type, "audio/wav");
    assert_eq!(info.codec.as_deref(), Some("pcm_s16le"));
    assert_eq!(info.sample_rate, 44_100);
    assert_eq!(info.channels, 2);
    assert_eq!(info.bits_per_sample, 16);
    assert_eq!(info.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(info.provenance, "https://example.org/tone.wav");
    let dur = info.duration_secs.expect("duration should be computed");
    assert!((dur - 0.1).abs() < 1e-3, "unexpected duration: {dur}");

    // Reject WAV whose data chunk exceeds max_decoded_pcm_bytes.
    let tight = AudioDecodeLimits {
        max_input_bytes: DEFAULT_MAX_AUDIO_INPUT_BYTES,
        max_decoded_pcm_bytes: 64,
    };
    let err = WavFallbackAudioDecoder
        .inspect_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/tone.wav",
            tight,
        )
        .expect_err("data chunk exceeding max_decoded_pcm_bytes must fail closed");
    assert!(matches!(err, NormalizerError::ConversionFailed(_)));

    // Reject malformed WAV with mismatched block_align.
    let mut bad_wav = wav.clone();
    bad_wav[32..34].copy_from_slice(&99u16.to_le_bytes());
    let bad_err = WavFallbackAudioDecoder
        .inspect_audio(
            &bad_wav,
            Some("audio/wav"),
            "https://example.org/bad.wav",
            AudioDecodeLimits::default(),
        )
        .expect_err("mismatched block_align must fail closed");
    assert!(matches!(bad_err, NormalizerError::ConversionFailed(_)));

    // Non-WAV input returns structured feature-disabled diagnostic.
    let non_wav_err = WavFallbackAudioDecoder
        .inspect_audio(
            b"fLaC\x00\x00\x00\x22",
            Some("audio/flac"),
            "https://example.org/track.flac",
            AudioDecodeLimits::default(),
        )
        .expect_err("compressed audio must error on WavFallbackAudioDecoder");
    assert!(matches!(non_wav_err, NormalizerError::ConversionFailed(_)));
    assert!(non_wav_err.to_string().contains("media"));
}

#[cfg(feature = "media")]
#[test]
fn symphonia_inspect_audio_wav_fast_path_and_non_wav_packet_scan() {
    // 1. WAV fast path via parse_wav_header (zero copy, zero PCM allocation).
    let pcm = vec![0u8; 48_000 * 2 * 2 / 20]; // 0.05s of 48kHz stereo 16-bit PCM
    let wav = encode_wav_pcm(48_000, 2, 16, &pcm, ConversionLimits::default())
        .expect("valid wav should encode");
    let wav_info = SymphoniaAudioDecoder
        .inspect_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/fast.wav",
            AudioDecodeLimits::default(),
        )
        .expect("Symphonia WAV fast path should succeed");
    assert_eq!(wav_info.mime_type, "audio/wav");
    assert_eq!(wav_info.codec.as_deref(), Some("pcm_s16le"));
    assert_eq!(wav_info.sample_rate, 48_000);
    assert_eq!(wav_info.channels, 2);
    assert_eq!(wav_info.bits_per_sample, 16);
    assert!((wav_info.duration_secs.unwrap_or(0.0) - 0.05).abs() < 1e-3);

    // WAV exceeding max_decoded_pcm_bytes fails closed without falling through.
    let tight = AudioDecodeLimits {
        max_input_bytes: DEFAULT_MAX_AUDIO_INPUT_BYTES,
        max_decoded_pcm_bytes: 32,
    };
    let cap_err = SymphoniaAudioDecoder
        .inspect_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/fast.wav",
            tight,
        )
        .expect_err("WAV exceeding max_decoded_pcm_bytes must fail closed");
    assert!(matches!(cap_err, NormalizerError::ConversionFailed(_)));

    // 2. Non-WAV (raw MPEG-1 Layer III frames without Xing/VBRI header) exercises the
    //    single-probe bounded packet scan without retaining PCM buffers.
    // Header: 0xFF 0xFB 0x90 0x00 => MPEG-1, Layer III, 128 kbps, 44100 Hz, Stereo (417 bytes/frame).
    let mut mp3 = Vec::with_capacity(417 * 3);
    for _ in 0..3 {
        let mut frame = vec![0u8; 417];
        frame[0] = 0xFF;
        frame[1] = 0xFB;
        frame[2] = 0x90;
        frame[3] = 0x00;
        mp3.extend_from_slice(&frame);
    }
    let mp3_info = SymphoniaAudioDecoder
        .inspect_audio(
            &mp3,
            Some("audio/mpeg"),
            "https://example.org/sample.mp3",
            AudioDecodeLimits::default(),
        )
        .expect("MP3 inspection should succeed via single-probe packet scan");
    assert_eq!(mp3_info.mime_type, "audio/mpeg");
    assert_eq!(mp3_info.sample_rate, 44_100);
    assert_eq!(mp3_info.channels, 2);
    assert_eq!(mp3_info.trust, TrustLevel::UntrustedWebContent);
    assert!(
        mp3_info.duration_secs.is_some_and(|d| d > 0.0),
        "packet scan should compute positive duration: {:?}",
        mp3_info.duration_secs
    );

    // Tight PCM cap stops packet scan cleanly without panicking and preserves header metadata.
    let capped_info = SymphoniaAudioDecoder
        .inspect_audio(
            &mp3,
            Some("audio/mpeg"),
            "https://example.org/sample.mp3",
            tight,
        )
        .expect("capped MP3 inspection should return header metadata cleanly");
    assert_eq!(capped_info.sample_rate, 44_100);
    assert_eq!(capped_info.channels, 2);
    assert!(capped_info.duration_secs.is_none());
}
