use browser_core::{DeviceFormFactor, TrustLevel};
use web_engine::recorder::PFS_MAGIC;

use super::types::PNG_SIGNATURE;
use super::*;

fn sample_rgba_2x2() -> Vec<u8> {
    vec![
        255, 0, 0, 255, // red
        0, 255, 0, 255, // green
        0, 0, 255, 255, // blue
        128, 64, 32, 255, // brown
    ]
}

#[test]
fn format_detection_prefers_magic_bytes_over_spoofed_extension() {
    let converter = BidirectionalFormatConverter::new();
    let mut req = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, sample_rgba_2x2());
    req.metadata.width = Some(2);
    req.metadata.height = Some(2);
    let png = converter.convert(&req).expect("PNG encode").output_bytes;

    assert_eq!(
        MediaFormat::detect(&png, Some("fake.txt")),
        Some(MediaFormat::Png)
    );
    assert_eq!(
        MediaFormat::detect(b"P6\n1 1\n255\n\x00\x00\x00", Some("fake.json")),
        Some(MediaFormat::Ppm)
    );
    assert_eq!(
        MediaFormat::detect(b"PFS1\x01\x00\x01\x00", None),
        Some(MediaFormat::PngFrameSequence)
    );
    assert_eq!(
        MediaFormat::detect(b"RIFF\x24\x00\x00\x00WAVEfmt ", None),
        Some(MediaFormat::Wav)
    );
    assert_eq!(
        MediaFormat::detect(b"RIFF\x24\x00\x00\x00AVI LIST", None),
        Some(MediaFormat::AviPng)
    );
    assert_eq!(
        MediaFormat::detect(b"\x00\x00\x00\x18ftypisom", None),
        Some(MediaFormat::ExternalMedia("mp4".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"%PDF-1.7\n", None),
        Some(MediaFormat::ExternalMedia("pdf".to_owned()))
    );
    assert_eq!(
        MediaFormat::detect(b"plain text", Some("notes.md")),
        Some(MediaFormat::Markdown)
    );
    assert_eq!(
        MediaFormat::detect(b"PK\x03\x04dummy", Some("report.docx")),
        Some(MediaFormat::ExternalMedia("docx".to_owned()))
    );
}

#[test]
fn markdown_html_plaintext_round_trip_preserves_code_indentation() {
    let converter = BidirectionalFormatConverter::new();
    let md =
        "# Indentation Test\n\n```python\ndef outer():\n    if True:\n        return 42\n```\n";

    // Markdown -> Html
    let to_html = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        md.as_bytes().to_vec(),
    );
    let html_res = converter.convert(&to_html).expect("Markdown -> Html");
    assert_eq!(html_res.route, ConversionRoute::PureRustInProcess);
    let html = String::from_utf8(html_res.output_bytes.clone()).expect("valid utf8");
    assert!(html.contains("<pre><code class=\"language-python\">"));
    assert!(html.contains("    if True:\n        return 42"));

    // Html -> Markdown (preserving 100% indentation)
    let back_to_md = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::Markdown,
        html_res.output_bytes.clone(),
    );
    let md_res = converter.convert(&back_to_md).expect("Html -> Markdown");
    let round_tripped_md = String::from_utf8(md_res.output_bytes.clone()).expect("valid utf8");
    assert!(round_tripped_md.contains("def outer():\n    if True:\n        return 42"));

    // Html -> PlainText (preserving 100% indentation)
    let to_plain = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::PlainText,
        html_res.output_bytes.clone(),
    );
    let plain_res = converter.convert(&to_plain).expect("Html -> PlainText");
    let plain = String::from_utf8(plain_res.output_bytes).expect("valid utf8");
    assert!(plain.contains("    if True:\n        return 42"));

    // When preserve_code_indentation is false, leading indentation inside code blocks is stripped.
    let mut strip_req = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::Markdown,
        html_res.output_bytes,
    );
    strip_req.preserve_code_indentation = false;
    let stripped = String::from_utf8(
        converter
            .convert(&strip_req)
            .expect("Html -> Markdown without indent")
            .output_bytes,
    )
    .expect("valid utf8");
    assert!(stripped.contains("def outer():\nif True:\nreturn 42"));
}

#[test]
fn conversion_direction_reverse_swaps_source_and_target() {
    let converter = BidirectionalFormatConverter::new();
    let mut req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        b"<html><body><h1>Reverse</h1><pre><code>  indented()</code></pre></body></html>".to_vec(),
    );
    req.direction = ConversionDirection::Reverse;

    let res = converter.convert(&req).expect("Reverse Html -> Markdown");
    assert_eq!(res.source_format, MediaFormat::Html);
    assert_eq!(res.target_format, MediaFormat::Markdown);
    let md = String::from_utf8(res.output_bytes).expect("utf8");
    assert!(md.contains("# Reverse"));
    assert!(md.contains("  indented()"));
}

#[test]
fn json_csv_round_trip_handles_rfc4180_quoting_and_newlines() {
    let converter = BidirectionalFormatConverter::new();
    let json = serde_json::json!([
        {
            "name": "Alice, \"The Coder\"",
            "note": "line1\nline2",
            "score": "100"
        },
        {
            "name": "Bob",
            "note": "plain",
            "score": "95"
        }
    ]);
    let req = ConversionRequest::new(
        MediaFormat::Json,
        MediaFormat::Csv,
        serde_json::to_vec(&json).expect("serialize"),
    );
    let csv_res = converter.convert(&req).expect("Json -> Csv");
    let csv_str = String::from_utf8(csv_res.output_bytes.clone()).expect("utf8");
    assert!(csv_str.contains("\"Alice, \"\"The Coder\"\"\""));
    assert!(csv_str.contains("\"line1\nline2\""));

    // Csv -> Json round-trip
    let back_req =
        ConversionRequest::new(MediaFormat::Csv, MediaFormat::Json, csv_res.output_bytes);
    let json_res = converter.convert(&back_req).expect("Csv -> Json");
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_res.output_bytes).expect("valid json");
    assert_eq!(parsed, json);
}

#[test]
fn malformed_csv_is_rejected() {
    let converter = BidirectionalFormatConverter::new();
    let req = ConversionRequest::new(
        MediaFormat::Csv,
        MediaFormat::Json,
        b"a,b\n\"unclosed,1".to_vec(),
    );
    assert!(matches!(
        converter.convert(&req),
        Err(ConversionError::MalformedInput(_))
    ));
}

#[test]
fn raw_rgba_ppm_png_bidirectional_round_trip() {
    let converter = BidirectionalFormatConverter::new();
    let rgba = sample_rgba_2x2();

    // RawRgba -> Ppm
    let mut to_ppm = ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Ppm, rgba.clone());
    to_ppm.metadata.width = Some(2);
    to_ppm.metadata.height = Some(2);
    let ppm_res = converter.convert(&to_ppm).expect("RawRgba -> Ppm");
    assert!(ppm_res.output_bytes.starts_with(b"P6\n2 2\n255\n"));

    // Ppm -> RawRgba
    let back_rgba = ConversionRequest::new(
        MediaFormat::Ppm,
        MediaFormat::RawRgba,
        ppm_res.output_bytes.clone(),
    );
    let rgba_res = converter.convert(&back_rgba).expect("Ppm -> RawRgba");
    assert_eq!(rgba_res.metadata.width, Some(2));
    assert_eq!(rgba_res.metadata.height, Some(2));
    assert_eq!(rgba_res.output_bytes, rgba);

    // Ppm -> Png -> RawRgba
    let to_png = ConversionRequest::new(MediaFormat::Ppm, MediaFormat::Png, ppm_res.output_bytes);
    let png_res = converter.convert(&to_png).expect("Ppm -> Png");
    assert!(png_res.output_bytes.starts_with(&PNG_SIGNATURE));

    let png_to_rgba =
        ConversionRequest::new(MediaFormat::Png, MediaFormat::RawRgba, png_res.output_bytes);
    let decoded = converter.convert(&png_to_rgba).expect("Png -> RawRgba");
    assert_eq!(decoded.output_bytes, rgba);
}

#[test]
fn pfs1_and_avi_png_round_trip_and_frame_extraction() {
    let converter = BidirectionalFormatConverter::new();
    let mut png_req =
        ConversionRequest::new(MediaFormat::RawRgba, MediaFormat::Png, sample_rgba_2x2());
    png_req.metadata.width = Some(2);
    png_req.metadata.height = Some(2);
    let png_bytes = converter
        .convert(&png_req)
        .expect("PNG encode")
        .output_bytes;

    // Png -> PFS1
    let mut to_pfs = ConversionRequest::new(
        MediaFormat::Png,
        MediaFormat::PngFrameSequence,
        png_bytes.clone(),
    );
    to_pfs.metadata.fps = Some(10);
    let pfs_res = converter.convert(&to_pfs).expect("Png -> PFS1");
    assert!(pfs_res.output_bytes.starts_with(PFS_MAGIC));
    assert_eq!(pfs_res.metadata.frame_count, Some(1));

    // PFS1 -> AviPng
    let to_avi = ConversionRequest::new(
        MediaFormat::PngFrameSequence,
        MediaFormat::AviPng,
        pfs_res.output_bytes,
    );
    let avi_res = converter.convert(&to_avi).expect("PFS1 -> AviPng");
    assert_eq!(&avi_res.output_bytes[0..4], b"RIFF");
    assert_eq!(&avi_res.output_bytes[8..12], b"AVI ");

    // AviPng -> PFS1
    let back_pfs = ConversionRequest::new(
        MediaFormat::AviPng,
        MediaFormat::PngFrameSequence,
        avi_res.output_bytes.clone(),
    );
    let pfs_round = converter.convert(&back_pfs).expect("AviPng -> PFS1");
    let extracted = converter
        .extract_frames(&MediaFormat::PngFrameSequence, &pfs_round.output_bytes)
        .expect("extract frames");
    assert_eq!(extracted.len(), 1);
    assert_eq!(extracted[0].png_bytes, png_bytes);
    assert_eq!(extracted[0].width, 2);
    assert_eq!(extracted[0].height, 2);

    // AviPng -> single Png frame
    let to_png =
        ConversionRequest::new(MediaFormat::AviPng, MediaFormat::Png, avi_res.output_bytes);
    let single_png = converter.convert(&to_png).expect("AviPng -> Png");
    assert_eq!(single_png.output_bytes, png_bytes);
}

#[test]
fn wav_pcm_encode_decode_validation_and_malformed_rejection() {
    let converter = BidirectionalFormatConverter::new();
    let samples = vec![0x00, 0x01, 0xFF, 0x7F, 0x10, 0x20, 0x30, 0x40];
    let wav =
        encode_wav_pcm(44_100, 2, 16, &samples, ConversionLimits::default()).expect("encode WAV");

    let req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, wav.clone());
    let res = converter.convert(&req).expect("validate WAV");
    assert_eq!(res.metadata.sample_rate, Some(44_100));
    assert_eq!(res.metadata.channels, Some(2));
    assert_eq!(res.metadata.bits_per_sample, Some(16));
    assert_eq!(res.output_bytes, wav);

    // Adversarial: corrupt audio_format to non-PCM (format = 3 IEEE float)
    let mut bad_wav = wav.clone();
    bad_wav[20] = 3;
    let bad_req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, bad_wav);
    assert!(matches!(
        converter.convert(&bad_req),
        Err(ConversionError::MalformedInput(_))
    ));

    // Adversarial: declared RIFF length larger than payload
    let mut truncated_wav = wav;
    truncated_wav.truncate(40);
    let trunc_req = ConversionRequest::new(MediaFormat::Wav, MediaFormat::Wav, truncated_wav);
    assert!(matches!(
        converter.convert(&trunc_req),
        Err(ConversionError::MalformedInput(_))
    ));
}

#[test]
fn resource_caps_block_oversized_inputs_and_extreme_dimensions() {
    let tight_limits = ConversionLimits {
        max_input_bytes: 32,
        max_output_bytes: 64,
        max_dimension: 16,
        max_frames: 2,
        max_csv_rows: 4,
        max_csv_columns: 4,
    };
    let converter = BidirectionalFormatConverter::with_limits(tight_limits);

    // Oversized input
    let big = ConversionRequest::new(
        MediaFormat::PlainText,
        MediaFormat::Markdown,
        vec![b'a'; 33],
    );
    assert!(matches!(
        converter.convert(&big),
        Err(ConversionError::InputTooLarge {
            actual: 33,
            max: 32
        })
    ));

    // Extreme PPM dimensions claiming 9999x9999 in a tiny header
    let ppm_bomb = ConversionRequest::new(
        MediaFormat::Ppm,
        MediaFormat::RawRgba,
        b"P6\n9999 9999\n255\n\x00".to_vec(),
    );
    assert!(matches!(
        converter.convert(&ppm_bomb),
        Err(ConversionError::InvalidDimensions {
            width: 9999,
            height: 9999,
            ..
        })
    ));

    // Adversarial PFS1 claiming 500 frames (> max_frames 2)
    let mut pfs_bomb = Vec::new();
    pfs_bomb.extend_from_slice(PFS_MAGIC);
    pfs_bomb.extend_from_slice(&1u16.to_le_bytes());
    pfs_bomb.extend_from_slice(&10u16.to_le_bytes());
    pfs_bomb.extend_from_slice(&2u32.to_le_bytes());
    pfs_bomb.extend_from_slice(&2u32.to_le_bytes());
    pfs_bomb.extend_from_slice(&500u32.to_le_bytes());
    pfs_bomb.extend_from_slice(&0u32.to_le_bytes());
    let pfs_req =
        ConversionRequest::new(MediaFormat::PngFrameSequence, MediaFormat::AviPng, pfs_bomb);
    assert!(matches!(
        converter.convert(&pfs_req),
        Err(ConversionError::FrameLimitExceeded {
            actual: 500,
            max: 2
        })
    ));
}

#[test]
fn taint_level_is_preserved_and_never_upgraded() {
    let converter = BidirectionalFormatConverter::new();
    let mut req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::FourChannelBundle,
        b"# Untrusted\n\n```rust\nfn x() {}\n```".to_vec(),
    );
    req.trust = TrustLevel::UntrustedWebContent;
    req.provenance = "https://untrusted.example/page".to_owned();

    let bundle_res = converter.convert(&req).expect("Markdown -> 4CB");
    assert_eq!(bundle_res.trust, TrustLevel::UntrustedWebContent);

    // Even if a subsequent caller claims UserDirect when unpacking an UntrustedWebContent bundle,
    // trust must NOT be upgraded.
    let mut unpack_req = ConversionRequest::new(
        MediaFormat::FourChannelBundle,
        MediaFormat::Html,
        bundle_res.output_bytes,
    );
    unpack_req.trust = TrustLevel::UserDirect;
    let html_res = converter.convert(&unpack_req).expect("4CB -> Html");
    assert_eq!(html_res.trust, TrustLevel::UntrustedWebContent);
    let tainted = html_res.into_tainted_bytes();
    assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
}

#[test]
fn external_codecs_fail_closed_on_mobile_tablet_and_return_safe_argv_on_desktop() {
    let converter = BidirectionalFormatConverter::new();

    for mobile_class in [DeviceClass::Phone, DeviceClass::Tablet] {
        let mut req = ConversionRequest::new(
            MediaFormat::ExternalMedia("mp4".to_owned()),
            MediaFormat::Wav,
            b"\x00\x00\x00\x18ftypisom".to_vec(),
        );
        req.device_class = mobile_class;
        let err = converter
            .convert(&req)
            .expect_err("mobile/tablet must fail closed");
        assert!(matches!(
            err,
            ConversionError::MobileFallbackDenied { device_class, .. }
                if device_class == mobile_class
        ));
    }

    // Desktop returns structured shell-free fallback descriptor and preserves taint.
    let mut desktop_req = ConversionRequest::new(
        MediaFormat::ExternalMedia("mp4".to_owned()),
        MediaFormat::Wav,
        b"\x00\x00\x00\x18ftypisom".to_vec(),
    );
    desktop_req.device_class = DeviceClass::Desktop;
    desktop_req.trust = TrustLevel::UntrustedWebContent;
    let res = converter.convert(&desktop_req).expect("desktop fallback");
    assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
    assert!(res.output_bytes.is_empty());
    match res.route {
        ConversionRoute::RequiresDesktopConverterFallback {
            suggested_argv,
            reason,
        } => {
            assert_eq!(suggested_argv.first().map(String::as_str), Some("ffmpeg"));
            assert!(!suggested_argv.iter().any(|a| a == "sh" || a == "-c"));
            assert!(reason.contains("HITL"));
        }
        other => panic!("expected RequiresDesktopConverterFallback, got {other:?}"),
    }

    // Adversarial external format name with shell injection must be rejected even on Desktop.
    let mut injected = ConversionRequest::new(
        MediaFormat::ExternalMedia("mp4;rm -rf /".to_owned()),
        MediaFormat::Wav,
        vec![1, 2, 3],
    );
    injected.device_class = DeviceClass::Desktop;
    assert!(matches!(
        converter.convert(&injected),
        Err(ConversionError::MalformedInput(_))
    ));
}

#[test]
fn device_class_converts_losslessly_with_device_form_factor() {
    for ff in [
        DeviceFormFactor::Desktop,
        DeviceFormFactor::Tablet,
        DeviceFormFactor::Phone,
    ] {
        let dc = DeviceClass::from(ff);
        assert_eq!(DeviceFormFactor::from(dc), ff);
    }
    assert!(!DeviceClass::Desktop.is_mobile_or_tablet());
    assert!(DeviceClass::Tablet.is_mobile_or_tablet());
    assert!(DeviceClass::Phone.is_mobile_or_tablet());
}

#[test]
fn markdown_non_heading_hash_lines_terminate_and_render_as_paragraphs() {
    let converter = BidirectionalFormatConverter::new();

    for (input, expected_snippet) in [
        ("#a", "<p>#a</p>"),
        ("#hashtag", "<p>#hashtag</p>"),
        ("#", "<h1></h1>"),
        ("#######", "<p>#######</p>"),
        ("##no-space", "<p>##no-space</p>"),
        ("   #a", "<p>#a</p>"),
        ("#🔥", "<p>#🔥</p>"),
        ("# a", "<h1>a</h1>"),
    ] {
        // Direct Markdown -> Html
        let req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            input.as_bytes().to_vec(),
        );
        let res = converter
            .convert(&req)
            .expect("Markdown -> Html must terminate cleanly");
        let html = String::from_utf8(res.output_bytes).expect("valid utf8");
        assert!(
            html.contains(expected_snippet),
            "Markdown -> Html for {input:?} expected {expected_snippet:?}, got {html:?}"
        );

        // FourChannelBundle -> Html
        let bundle_req = ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::FourChannelBundle,
            input.as_bytes().to_vec(),
        );
        let bundle_bytes = converter
            .convert(&bundle_req)
            .expect("Markdown -> 4CB")
            .output_bytes;
        let bundle_to_html = ConversionRequest::new(
            MediaFormat::FourChannelBundle,
            MediaFormat::Html,
            bundle_bytes,
        );
        let bundle_html = String::from_utf8(
            converter
                .convert(&bundle_to_html)
                .expect("4CB -> Html must terminate cleanly")
                .output_bytes,
        )
        .expect("valid utf8");
        assert!(
            bundle_html.contains(expected_snippet),
            "4CB -> Html for {input:?} expected {expected_snippet:?}, got {bundle_html:?}"
        );
    }

    // Multi-line paragraph containing a #hashtag followed immediately by a valid ATX heading.
    let mixed = "#hashtag\n# Heading\n";
    let res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            mixed.as_bytes().to_vec(),
        ))
        .expect("mixed hashtag + heading must convert");
    let html = String::from_utf8(res.output_bytes).expect("valid utf8");
    assert!(
        html.contains("<p>#hashtag</p>") && html.contains("<h1>Heading</h1>"),
        "got {html}"
    );
}

#[test]
fn device_class_and_media_format_display_and_conversion_errors_omit_debug_syntax() {
    for (class, expected) in [
        (DeviceClass::Desktop, "desktop"),
        (DeviceClass::Tablet, "tablet"),
        (DeviceClass::Phone, "phone"),
    ] {
        assert_eq!(class.to_string(), expected);
    }

    let format_cases = [
        (MediaFormat::PlainText, "plain text"),
        (MediaFormat::Markdown, "markdown"),
        (MediaFormat::Html, "html"),
        (MediaFormat::Json, "json"),
        (MediaFormat::Csv, "csv"),
        (MediaFormat::FourChannelBundle, "4-channel bundle"),
        (MediaFormat::Png, "png"),
        (MediaFormat::Jpeg, "jpeg"),
        (MediaFormat::Webp, "webp"),
        (MediaFormat::Gif, "gif"),
        (MediaFormat::Ppm, "ppm"),
        (MediaFormat::RawRgba, "raw rgba"),
        (MediaFormat::Wav, "wav"),
        (MediaFormat::Mp3, "mp3"),
        (MediaFormat::Flac, "flac"),
        (MediaFormat::Ogg, "ogg"),
        (MediaFormat::Aac, "aac"),
        (MediaFormat::AviPng, "avi png"),
        (MediaFormat::PngFrameSequence, "png frame sequence"),
        (MediaFormat::ExternalMedia("mp4".to_owned()), "mp4"),
        (MediaFormat::ExternalMedia("  MP4  ".to_owned()), "mp4"),
        (MediaFormat::ExternalMedia(String::new()), "external media"),
        (
            MediaFormat::ExternalMedia("   \t\n ".to_owned()),
            "external media",
        ),
    ];
    for (format, expected) in format_cases {
        assert_eq!(format.to_string(), expected);
    }

    let unsupported = ConversionError::UnsupportedConversion {
        source_format: MediaFormat::FourChannelBundle,
        target_format: MediaFormat::ExternalMedia(String::new()),
        reason: "no pure-rust encoder".to_owned(),
    }
    .to_string();
    assert_eq!(
        unsupported,
        "unsupported conversion from 4-channel bundle to external media: no pure-rust encoder"
    );
    assert!(!unsupported.contains("FourChannelBundle"));
    assert!(!unsupported.contains("ExternalMedia("));

    let denied = ConversionError::MobileFallbackDenied {
        source_format: MediaFormat::ExternalMedia("  MP4 ".to_owned()),
        target_format: MediaFormat::Png,
        device_class: DeviceClass::Phone,
        reason: "external runners disabled on mobile".to_owned(),
    }
    .to_string();
    assert_eq!(
        denied,
        "external converter fallback from mp4 to png denied on phone: external runners disabled on mobile"
    );
    assert!(!denied.contains("ExternalMedia("));
    assert!(!denied.contains("DeviceClass"));
    assert!(!denied.contains("Phone"));
}

#[test]
fn avi_png_zero_byte_drop_frames_decode_inspect_and_reject_leading_drop() {
    use web_engine::recorder::{VideoContainerFormat, VideoRecordingConfig, ViewportRecorder};
    use web_engine::render::{RenderMode, RenderedFrame};

    let converter = BidirectionalFormatConverter::new();
    let png_a = encode_rgba_png(
        2,
        2,
        &[255u8, 0, 0, 255].repeat(4),
        ConversionLimits::default(),
    )
    .expect("encode png_a");
    let png_b = encode_rgba_png(
        2,
        2,
        &[0u8, 0, 255, 255].repeat(4),
        ConversionLimits::default(),
    )
    .expect("encode png_b");
    let make_frame = |png: &[u8]| RenderedFrame {
        width: 2,
        height: 2,
        png_bytes: png.to_vec(),
        mode_used: RenderMode::CpuSoftware,
        som_marker_count: 0,
    };

    // Build a real deduplicated AviPng recording from ViewportRecorder:
    // 10 fps (100ms/tick), frame 0 held for 300ms (1 keyframe + 2 drop frames),
    // frame 1 held for 200ms (1 keyframe + 1 drop frame) => 5 total ticks.
    let mut recorder = ViewportRecorder::new();
    recorder
        .start(
            VideoRecordingConfig::default()
                .with_fps(10)
                .with_deduplicate_unchanged_frames(true)
                .with_format(VideoContainerFormat::AviPng),
        )
        .expect("start recorder");
    recorder
        .capture_rendered_frame("https://example.org", 1, make_frame(&png_a), 0)
        .expect("t=0");
    recorder
        .capture_rendered_frame("https://example.org", 1, make_frame(&png_a), 100)
        .expect("t=100 dedup");
    recorder
        .capture_rendered_frame("https://example.org", 1, make_frame(&png_a), 200)
        .expect("t=200 dedup");
    recorder
        .capture_rendered_frame("https://example.org", 2, make_frame(&png_b), 300)
        .expect("t=300");
    recorder
        .capture_rendered_frame("https://example.org", 2, make_frame(&png_b), 400)
        .expect("t=400 dedup");
    let recording = recorder.stop().expect("stop recorder");
    assert_eq!(recording.frame_count, 2);
    assert_eq!(recording.deduplicated_frame_count, 3);

    // Header inspection counts all 5 ticks (keyframes + drop frames).
    let header = inspect_avi_png_header(&recording.container_bytes, ConversionLimits::default())
        .expect("inspect AVI with drop frames");
    assert_eq!(header.width, 2);
    assert_eq!(header.height, 2);
    assert_eq!(header.fps, 10);
    assert_eq!(header.frame_count, 5);

    // Frame extraction materializes all 5 ticks with repeated keyframe payloads.
    let frames = converter
        .extract_frames(&MediaFormat::AviPng, &recording.container_bytes)
        .expect("extract AVI drop frames");
    assert_eq!(frames.len(), 5);
    assert_eq!(frames[0].png_bytes, frames[1].png_bytes);
    assert_eq!(frames[0].png_bytes, frames[2].png_bytes);
    assert_ne!(frames[0].png_bytes, frames[3].png_bytes);
    assert_eq!(frames[3].png_bytes, frames[4].png_bytes);
    assert_eq!(frames[4].timestamp_ms, 400);

    // AviPng -> PFS1 round-trip preserves all 5 ticks.
    let pfs_res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::AviPng,
            MediaFormat::PngFrameSequence,
            recording.container_bytes.clone(),
        ))
        .expect("AviPng with drop frames -> PFS1");
    assert_eq!(pfs_res.metadata.frame_count, Some(5));

    // Leading zero-byte 00dc drop frame before any keyframe must fail closed in both
    // header inspection and full decode.
    let mut bad_avi = recording.container_bytes.clone();
    let movi_pos = bad_avi
        .windows(4)
        .position(|w| w == b"movi")
        .expect("movi fourcc");
    let first_00dc_pos = movi_pos + 4;
    assert_eq!(&bad_avi[first_00dc_pos..first_00dc_pos + 4], b"00dc");
    let first_len = u32::from_le_bytes([
        bad_avi[first_00dc_pos + 4],
        bad_avi[first_00dc_pos + 5],
        bad_avi[first_00dc_pos + 6],
        bad_avi[first_00dc_pos + 7],
    ]) as usize;
    let first_padded = first_len + (first_len & 1);
    // Replace the first 00dc chunk payload with a zero-byte 00dc chunk and shrink LIST movi + RIFF.
    bad_avi.drain(first_00dc_pos + 8..first_00dc_pos + 8 + first_padded);
    bad_avi[first_00dc_pos + 4..first_00dc_pos + 8].copy_from_slice(&0u32.to_le_bytes());
    let old_movi_size = u32::from_le_bytes([
        bad_avi[movi_pos - 4],
        bad_avi[movi_pos - 3],
        bad_avi[movi_pos - 2],
        bad_avi[movi_pos - 1],
    ]);
    bad_avi[movi_pos - 4..movi_pos]
        .copy_from_slice(&(old_movi_size - first_padded as u32).to_le_bytes());
    let new_riff_size = (bad_avi.len() - 8) as u32;
    bad_avi[4..8].copy_from_slice(&new_riff_size.to_le_bytes());

    assert!(matches!(
        inspect_avi_png_header(&bad_avi, ConversionLimits::default()),
        Err(ConversionError::MalformedInput(_))
    ));
    assert!(matches!(
        converter.extract_frames(&MediaFormat::AviPng, &bad_avi),
        Err(ConversionError::MalformedInput(_))
    ));
}
