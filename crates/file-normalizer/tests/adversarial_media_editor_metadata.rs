#![forbid(unsafe_code)]
//! Comprehensive black-box adversarial security, fuzzing, and regression integration test suite
//! for [`file_normalizer::PostCaptureMediaEditor`] and [`file_normalizer::FileMetadataInspector`].
//!
//! Covers:
//! 1. `PostCaptureMediaEditor` zoom/crop bounds, focal clamping, 1x1 edge cases, dimension resize
//!    anti-OOM caps, video FPS retiming (`AviPng` & `PFS1`), universal export determinism,
//!    monotonic `UntrustedWebContent` taint preservation, and mobile/tablet fail-closed denial.
//! 2. `FileMetadataInspector` magic-byte vs. spoofed extension detection, polyglot headers,
//!    FIPS 180-4 SHA-256 verification, media/document/archive stats, secret redaction & bidi/control
//!    sanitization across PNG/HTML/JSON/PDF, huge-metadata truncation caps, and deterministic PRNG
//!    malformed binary fuzzing with zero panics.

use browser_core::TrustLevel;
use file_normalizer::{
    BidirectionalFormatConverter, ConversionError, ConversionLimits, ConversionRequest,
    ConversionRoute, CropRect, DEFAULT_METADATA_EMBEDDED_ENTRIES, DeviceClass,
    EmbeddedMetadataEntry, FileMetadataInspector, FocalAnchor, FpsAdjustment, MAX_EDIT_DIMENSION,
    MAX_EDIT_FPS, MAX_METADATA_EMBEDDED_ENTRIES, MAX_METADATA_EMBEDDED_SCAN_BYTES,
    MAX_METADATA_KEY_LEN, MAX_METADATA_VALUE_LEN, MAX_ZOOM_IN_FACTOR, MIN_EDIT_FPS,
    MIN_ZOOM_OUT_FACTOR, MediaEditError, MediaEditRequest, MediaFormat as F, MediaMetadata,
    MediaProperties, MetadataInspectionConfig, PostCaptureMediaEditor, ResampleFilter, ResizeMode,
    ResizeSpec, ZoomAdjustment, encode_wav_pcm, sha256_bytes, sha256_hex,
};

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const PFS_MAGIC: &[u8; 4] = b"PFS1";
const UNTRUSTED: TrustLevel = TrustLevel::UntrustedWebContent;

/// Deterministic SplitMix64 PRNG for zero-dependency reproducible fuzzing.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        (0..len).map(|_| (self.next_u64() & 0xFF) as u8).collect()
    }
}

fn edit_req(src: F, dst: F, payload: Vec<u8>) -> MediaEditRequest {
    MediaEditRequest::new(src, dst, payload)
}

fn make_rgba(w: u32, h: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            out.extend_from_slice(&[
                ((x * 41 + y * 13) & 0xFF) as u8,
                ((x * 19 + y * 59) & 0xFF) as u8,
                ((x * 73 + y * 23) & 0xFF) as u8,
                255,
            ]);
        }
    }
    out
}

fn encode_img(dst: F, w: u32, h: u32, rgba: Vec<u8>) -> Vec<u8> {
    let mut req = ConversionRequest::new(F::RawRgba, dst, rgba);
    req.metadata.width = Some(w);
    req.metadata.height = Some(h);
    BidirectionalFormatConverter::new()
        .convert(&req)
        .expect("valid RawRgba encode must succeed")
        .output_bytes
}

fn build_pfs1(w: u32, h: u32, fps: u16, frames: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(PFS_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&fps.to_le_bytes());
    for v in [w, h, frames.len() as u32, 0u32] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let dur = 1_000u64 / u64::from(fps.clamp(1, 60));
    for (idx, png) in frames.iter().enumerate() {
        for v in [
            (idx as u64) * dur,
            dur,
            0x100 + idx as u64,
            0x200 + idx as u64,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        for v in [w, h, 0u32, png.len() as u32] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(png);
    }
    out
}

fn build_avi(pfs1: Vec<u8>) -> Vec<u8> {
    let req = ConversionRequest::new(F::PngFrameSequence, F::AviPng, pfs1);
    BidirectionalFormatConverter::new()
        .convert(&req)
        .expect("valid PFS1 -> AviPng must succeed")
        .output_bytes
}

fn inject_png_chunks(base_png: &[u8], chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let iend = base_png.len() - 12;
    let mut out = Vec::with_capacity(base_png.len() + 256);
    out.extend_from_slice(&base_png[..iend]);
    for (tag, data) in chunks {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(*tag);
        out.extend_from_slice(data);
        out.extend_from_slice(&0u32.to_be_bytes());
    }
    out.extend_from_slice(&base_png[iend..]);
    out
}

fn zlib_chunk(prefix: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec_zlib(data, 6));
    out
}

fn assert_no_leaks(entries: &[EmbeddedMetadataEntry], secrets: &[&str], bad_chars: &[char]) {
    for entry in entries {
        for s in secrets {
            assert!(!entry.value.contains(s), "leaked {s} in {entry:?}");
        }
        for &c in bad_chars {
            assert!(!entry.value.contains(c), "unsanitized char in {entry:?}");
        }
    }
}

fn build_minimal_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut out = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut out));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, payload) in entries {
            writer.start_file(*name, opts).expect("start zip entry");
            writer.write_all(payload).expect("write zip entry");
        }
        writer.finish().expect("finish zip archive");
    }
    out
}

// ===========================================================================
// 1. PostCaptureMediaEditor Adversarial Tests
// ===========================================================================

#[test]
fn editor_rejects_invalid_zoom_factors_and_accepts_exact_boundaries() {
    let editor = PostCaptureMediaEditor::new();
    let png = encode_img(F::Png, 8, 8, make_rgba(8, 8));

    let invalid = [
        0.0f32,
        -0.0,
        -1.0,
        -0.25,
        f32::MIN_POSITIVE,
        MIN_ZOOM_OUT_FACTOR - 0.001,
        MAX_ZOOM_IN_FACTOR + 0.001,
        100.0,
        f32::MAX,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ];
    for factor in invalid {
        let req = edit_req(F::Png, F::Png, png.clone())
            .with_zoom(ZoomAdjustment::zoom(factor, FocalAnchor::Center));
        let err = editor.edit(&req).expect_err("invalid zoom must fail");
        assert!(
            matches!(err, MediaEditError::InvalidZoomFactor { .. }),
            "{factor:?}: {err:?}"
        );
    }

    for factor in [MIN_ZOOM_OUT_FACTOR, 1.0, MAX_ZOOM_IN_FACTOR] {
        let req = edit_req(F::Png, F::RawRgba, png.clone())
            .with_zoom(ZoomAdjustment::zoom(factor, FocalAnchor::Center));
        let res = editor.edit(&req).expect("boundary zoom succeeds");
        assert_eq!(
            (res.final_width, res.final_height, res.output_bytes.len()),
            (8, 8, 256)
        );
    }
}

#[test]
fn editor_focal_clamping_edges_nonfinite_anchors_and_1x1_images() {
    let editor = PostCaptureMediaEditor::new();
    let png_7x5 = encode_img(F::Png, 7, 5, make_rgba(7, 5));
    let anchors = [
        FocalAnchor::Center,
        FocalAnchor::TopLeft,
        FocalAnchor::TopCenter,
        FocalAnchor::TopRight,
        FocalAnchor::CenterLeft,
        FocalAnchor::CenterRight,
        FocalAnchor::BottomLeft,
        FocalAnchor::BottomCenter,
        FocalAnchor::BottomRight,
        FocalAnchor::Normalized {
            x: -100.0,
            y: 100.0,
        },
        FocalAnchor::Normalized {
            x: f32::NAN,
            y: f32::INFINITY,
        },
        FocalAnchor::Normalized {
            x: f32::NEG_INFINITY,
            y: f32::NAN,
        },
    ];

    for anchor in anchors {
        for &factor in &[0.25f32, 3.5, 8.0] {
            for filter in [
                ResampleFilter::NearestNeighbor,
                ResampleFilter::Bilinear,
                ResampleFilter::CatmullRom,
                ResampleFilter::Lanczos3,
            ] {
                let req = edit_req(F::Png, F::RawRgba, png_7x5.clone())
                    .with_zoom(ZoomAdjustment::zoom(factor, anchor))
                    .with_resample_filter(filter);
                let res = editor.edit(&req).expect("clamped focal zoom succeeds");
                assert_eq!(
                    (res.final_width, res.final_height, res.output_bytes.len()),
                    (7, 5, 140)
                );
            }
        }
    }

    // 1x1 image: zoom-in/out must never divide by zero or underflow.
    let png_1x1 = encode_img(F::Png, 1, 1, vec![12, 34, 56, 255]);
    for &factor in &[0.25f32, 1.0, 8.0] {
        for filter in [
            ResampleFilter::NearestNeighbor,
            ResampleFilter::Bilinear,
            ResampleFilter::CatmullRom,
            ResampleFilter::Lanczos3,
        ] {
            let req = edit_req(F::Png, F::RawRgba, png_1x1.clone())
                .with_zoom(ZoomAdjustment::zoom(factor, FocalAnchor::BottomRight))
                .with_resample_filter(filter);
            let res = editor.edit(&req).expect("1x1 zoom succeeds");
            assert_eq!((res.final_width, res.final_height), (1, 1));
            assert_eq!(res.output_bytes, vec![12, 34, 56, 255]);
        }
    }

    // Explicit CropRect edge clamping and invalid rect rejection.
    let clamp_req = edit_req(F::Png, F::RawRgba, png_7x5.clone()).with_zoom(ZoomAdjustment::Crop(
        CropRect::new(6, 4, u32::MAX, u32::MAX),
    ));
    let clamped = editor.edit(&clamp_req).expect("overflowing crop clamps");
    assert_eq!((clamped.final_width, clamped.final_height), (1, 1));

    for bad_rect in [
        CropRect::new(0, 0, 0, 2),
        CropRect::new(0, 0, 2, 0),
        CropRect::new(7, 0, 1, 1),
        CropRect::new(0, 5, 1, 1),
        CropRect::new(u32::MAX, u32::MAX, 1, 1),
    ] {
        let req =
            edit_req(F::Png, F::Png, png_7x5.clone()).with_zoom(ZoomAdjustment::Crop(bad_rect));
        assert!(matches!(
            editor.edit(&req),
            Err(MediaEditError::InvalidCropRect { .. })
        ));
    }
}

#[test]
fn editor_resize_anti_oom_overflow_and_odd_aspect_ratios() {
    let editor = PostCaptureMediaEditor::new();
    let png = encode_img(F::Png, 13, 7, make_rgba(13, 7));

    for (w, h) in [
        (0, 0),
        (0, 16),
        (16, 0),
        (u32::MAX, 1),
        (1, u32::MAX),
        (u32::MAX, u32::MAX),
        (MAX_EDIT_DIMENSION + 1, 1),
        (1, MAX_EDIT_DIMENSION + 1),
    ] {
        let req = edit_req(F::Png, F::Png, png.clone()).with_resize(ResizeSpec::new(
            w,
            h,
            ResizeMode::Exact,
        ));
        assert!(matches!(
            editor.edit(&req),
            Err(MediaEditError::InvalidResizeSpec { .. }
                | MediaEditError::PixelLimitExceeded { .. })
        ));
    }

    let tight = PostCaptureMediaEditor::with_limits(ConversionLimits {
        max_dimension: 16,
        ..ConversionLimits::default()
    });
    let over_cap = edit_req(F::Png, F::Png, png.clone()).with_resize(ResizeSpec::new(
        17,
        8,
        ResizeMode::Exact,
    ));
    assert!(matches!(
        tight.edit(&over_cap),
        Err(MediaEditError::InvalidResizeSpec { .. })
    ));

    for filter in [
        ResampleFilter::NearestNeighbor,
        ResampleFilter::Bilinear,
        ResampleFilter::CatmullRom,
        ResampleFilter::Lanczos3,
    ] {
        let res_e = editor
            .edit(
                &edit_req(F::Png, F::RawRgba, png.clone())
                    .with_resize(ResizeSpec::new(5, 11, ResizeMode::Exact).with_filter(filter)),
            )
            .expect("Exact resize succeeds");
        assert_eq!(
            (
                res_e.final_width,
                res_e.final_height,
                res_e.output_bytes.len()
            ),
            (5, 11, 220)
        );

        let req_f = edit_req(F::Png, F::RawRgba, png.clone())
            .with_resize(ResizeSpec::new(9, 9, ResizeMode::FitWithin).with_filter(filter));
        let res_f = editor.edit(&req_f).expect("FitWithin");
        assert!((1..=9).contains(&res_f.final_width) && (1..=9).contains(&res_f.final_height));
        assert_eq!(
            res_f.output_bytes.len(),
            (res_f.final_width * res_f.final_height * 4) as usize
        );

        let req_c = edit_req(F::Png, F::RawRgba, png.clone())
            .with_resize(ResizeSpec::new(5, 9, ResizeMode::Cover).with_filter(filter));
        let res_c = editor.edit(&req_c).expect("Cover");
        assert_eq!((res_c.final_width, res_c.final_height), (5, 9));
        assert_eq!(res_c.output_bytes.len(), 180);
    }

    // CatmullRom and Lanczos3 must also enforce anti-OOM dimension caps and preserve taint.
    for filter in [ResampleFilter::CatmullRom, ResampleFilter::Lanczos3] {
        let over_max = edit_req(F::Png, F::Png, png.clone()).with_resize(
            ResizeSpec::new(MAX_EDIT_DIMENSION + 1, 8, ResizeMode::Exact).with_filter(filter),
        );
        assert!(matches!(
            editor.edit(&over_max),
            Err(MediaEditError::InvalidResizeSpec { .. })
        ));

        let tight_over = edit_req(F::Png, F::Png, png.clone())
            .with_resize(ResizeSpec::new(17, 17, ResizeMode::Exact).with_filter(filter));
        assert!(matches!(
            tight.edit(&tight_over),
            Err(MediaEditError::InvalidResizeSpec { .. })
        ));
    }

    // Transparent-edge adversarial check: white opaque pixels adjacent to transparent black
    // must never bleed dark gray halos when downscaled with convolution filters.
    let mut edge_rgba = Vec::with_capacity(12 * 12 * 4);
    for _y in 0..12 {
        for x in 0..12 {
            edge_rgba.extend_from_slice(if x < 6 {
                &[255, 255, 255, 255]
            } else {
                &[0, 0, 0, 0]
            });
        }
    }
    let edge_meta = MediaMetadata {
        width: Some(12),
        height: Some(12),
        ..Default::default()
    };
    for filter in [
        ResampleFilter::Bilinear,
        ResampleFilter::CatmullRom,
        ResampleFilter::Lanczos3,
    ] {
        let req = edit_req(F::RawRgba, F::RawRgba, edge_rgba.clone())
            .with_metadata(edge_meta.clone())
            .with_resize(ResizeSpec::new(5, 5, ResizeMode::Exact).with_filter(filter));
        let res = editor.edit(&req).expect("transparent-edge resize succeeds");
        assert_eq!(res.trust, UNTRUSTED);
        for px in res.output_bytes.as_chunks::<4>().0 {
            if px[3] > 0 {
                assert!(
                    px[0] >= 250 && px[1] >= 250 && px[2] >= 250,
                    "alpha-fringing halo detected for {filter:?}: {px:?}"
                );
            }
        }
    }
}

#[test]
fn editor_video_fps_retiming_bounds_caps_and_malformed_containers() {
    let editor = PostCaptureMediaEditor::new();
    let f0 = encode_img(F::Png, 4, 4, [255, 0, 0, 255].repeat(16));
    let f1 = encode_img(F::Png, 4, 4, [0, 255, 0, 255].repeat(16));
    let f2 = encode_img(F::Png, 4, 4, [0, 0, 255, 255].repeat(16));
    let f3 = encode_img(F::Png, 4, 4, [255, 255, 0, 255].repeat(16));
    let pfs1 = build_pfs1(4, 4, 10, &[&f0, &f1, &f2, &f3]);
    let avi = build_avi(pfs1.clone());

    for bad_fps in [0u8, MAX_EDIT_FPS + 1, 120, u8::MAX] {
        for (fmt, data) in [
            (F::PngFrameSequence, pfs1.clone()),
            (F::AviPng, avi.clone()),
            (F::Png, f0.clone()),
        ] {
            let req = edit_req(fmt.clone(), fmt, data).with_fps(FpsAdjustment::new(bad_fps));
            assert!(matches!(
                editor.edit(&req),
                Err(MediaEditError::InvalidFps { .. })
            ));
        }
    }

    // Upsampling (duplication): 10 FPS (4 frames = 400ms) -> 60 FPS => 24 frames.
    let up_req = edit_req(F::AviPng, F::PngFrameSequence, avi.clone())
        .with_fps(FpsAdjustment::new(MAX_EDIT_FPS));
    let up = editor.edit(&up_req).expect("upsample 60 FPS");
    assert_eq!((up.original_fps, up.final_fps), (Some(10), Some(60)));
    assert_eq!((up.original_frame_count, up.final_frame_count), (4, 24));

    // Decimation: 10 FPS (4 frames = 400ms) -> 1 FPS (MIN_EDIT_FPS) => 1 frame.
    let down_req = edit_req(F::PngFrameSequence, F::AviPng, pfs1.clone())
        .with_fps(FpsAdjustment::new(MIN_EDIT_FPS));
    let down = editor.edit(&down_req).expect("decimate 1 FPS");
    assert_eq!((down.final_fps, down.final_frame_count), (Some(1), 1));

    // Non-duration-preserving re-stamp keeps frame count unchanged.
    let rs_req = edit_req(F::AviPng, F::AviPng, avi.clone())
        .with_fps(FpsAdjustment::new(30).with_preserve_duration(false));
    let rs = editor.edit(&rs_req).expect("restamp");
    assert_eq!((rs.final_fps, rs.final_frame_count), (Some(30), 4));

    // Frame-count cap and byte-size input cap enforcement.
    let capped = PostCaptureMediaEditor::with_limits(ConversionLimits {
        max_frames: 6,
        ..ConversionLimits::default()
    });
    assert!(matches!(
        capped.edit(&edit_req(F::AviPng, F::AviPng, avi.clone()).with_fps(FpsAdjustment::new(60))),
        Err(MediaEditError::Conversion(
            ConversionError::FrameLimitExceeded { .. }
        ))
    ));

    let tiny = PostCaptureMediaEditor::with_limits(ConversionLimits {
        max_input_bytes: 32,
        ..ConversionLimits::default()
    });
    assert!(matches!(
        tiny.edit(&edit_req(F::AviPng, F::AviPng, avi.clone())),
        Err(MediaEditError::Conversion(
            ConversionError::InputTooLarge { .. }
        ))
    ));

    // Malformed, truncated, and empty-frame containers must fail cleanly with zero panics.
    for (fmt, bad) in [
        (F::PngFrameSequence, build_pfs1(4, 4, 10, &[])),
        (F::PngFrameSequence, b"PFS1".to_vec()),
        (F::PngFrameSequence, pfs1[..pfs1.len() / 2].to_vec()),
        (F::AviPng, b"RIFF\x00\x00\x00\x00AVI ".to_vec()),
        (F::AviPng, avi[..avi.len() / 2].to_vec()),
        (F::AviPng, Vec::new()),
    ] {
        assert!(editor.edit(&edit_req(fmt.clone(), fmt, bad)).is_err());
    }
}

#[test]
fn editor_universal_export_determinism_taint_and_mobile_fail_closed() {
    let editor = PostCaptureMediaEditor::new();
    let rgba = make_rgba(6, 4);
    let png = encode_img(F::Png, 6, 4, rgba.clone());
    let ppm = encode_img(F::Ppm, 6, 4, rgba);
    let pfs1 = build_pfs1(6, 4, 15, &[&png, &png]);

    for target in [F::Png, F::Ppm, F::RawRgba, F::AviPng, F::PngFrameSequence] {
        let req = edit_req(F::Ppm, target.clone(), ppm.clone())
            .with_zoom(ZoomAdjustment::zoom(1.5, FocalAnchor::Center))
            .with_resize(ResizeSpec::new(8, 6, ResizeMode::Exact))
            .with_provenance("capture:tab-42");
        assert_eq!(req.trust, UNTRUSTED);

        let r1 = editor.edit(&req).expect("first export");
        let r2 = editor.edit(&req).expect("second export");
        assert_eq!(r1.output_bytes, r2.output_bytes, "deterministic {target:?}");
        assert_eq!(r1.route, ConversionRoute::PureRustInProcess);
        assert_eq!(r1.trust, UNTRUSTED);
        assert_eq!(r1.metadata_report.trust, UNTRUSTED);
        assert_eq!(r1.metadata_report.provenance, "capture:tab-42");
        assert_eq!(r1.metadata_report.byte_size, r1.output_bytes.len());
        assert_eq!(r1.metadata_report.sha256_hex, sha256_hex(&r1.output_bytes));

        let tainted = r1.into_tainted_bytes();
        assert_eq!(tainted.trust(), UNTRUSTED);
        assert_eq!(tainted.provenance(), "capture:tab-42");
    }

    for target in [F::Png, F::Ppm, F::RawRgba] {
        let req = edit_req(F::PngFrameSequence, target, pfs1.clone()).with_resize(ResizeSpec::new(
            4,
            4,
            ResizeMode::Exact,
        ));
        let r = editor.edit(&req).expect("video -> still");
        assert_eq!((r.final_frame_count, r.final_fps), (1, None));
        assert_eq!((r.final_width, r.final_height), (4, 4));
    }

    for device in [DeviceClass::Phone, DeviceClass::Tablet] {
        for (src, dst, data) in [
            (F::Png, "webp", png.clone()),
            (F::PngFrameSequence, "mp4", pfs1.clone()),
        ] {
            let req =
                edit_req(src, F::ExternalMedia(dst.to_owned()), data).with_device_class(device);
            assert!(matches!(
                editor.edit(&req),
                Err(MediaEditError::Conversion(
                    ConversionError::MobileFallbackDenied { .. }
                ))
            ));
        }
    }

    let desktop_res = editor
        .edit(
            &edit_req(F::PngFrameSequence, F::ExternalMedia("mp4".into()), pfs1)
                .with_device_class(DeviceClass::Desktop),
        )
        .expect("desktop fallback succeeds");
    assert!(matches!(
        desktop_res.route,
        ConversionRoute::RequiresDesktopConverterFallback { .. }
    ));

    for unsupported in [F::Wav, F::Html, F::Json, F::ExternalMedia("mp4".into())] {
        assert!(matches!(
            editor.edit(&edit_req(unsupported, F::Png, b"data".to_vec())),
            Err(MediaEditError::UnsupportedSourceFormat(_))
        ));
    }
}

#[test]
fn editor_deterministic_fuzzing_malformed_inputs_never_panics() {
    let editor = PostCaptureMediaEditor::new();
    let mut rng = SplitMix64(0xDEAD_BEEF_1850_0001);
    let formats = [F::Png, F::Ppm, F::RawRgba, F::AviPng, F::PngFrameSequence];
    let prefixes: &[&[u8]] = &[
        &PNG_SIG,
        PFS_MAGIC,
        b"RIFF\x20\x00\x00\x00AVI ",
        b"P6\n4 4\n255\n",
        b"",
    ];

    for i in 0..200 {
        let src = formats[i % formats.len()].clone();
        let dst = formats[(i * 3 + 1) % formats.len()].clone();
        let mut payload = prefixes[i % prefixes.len()].to_vec();
        payload.extend_from_slice(&rng.gen_bytes(192));

        let meta = if src == F::RawRgba {
            MediaMetadata {
                width: Some((rng.next_u64() % 16) as u32),
                height: Some((rng.next_u64() % 16) as u32),
                ..Default::default()
            }
        } else {
            MediaMetadata::default()
        };
        let req = edit_req(src, dst, payload)
            .with_metadata(meta)
            .with_zoom(ZoomAdjustment::zoom(
                (rng.next_u64() % 12) as f32 * 0.5,
                FocalAnchor::Center,
            ))
            .with_resize(ResizeSpec::new(
                (rng.next_u64() % 20) as u32,
                (rng.next_u64() % 20) as u32,
                ResizeMode::FitWithin,
            ))
            .with_fps(FpsAdjustment::new((rng.next_u64() % 80) as u8));
        let _ = editor.edit(&req);
    }
}

// ===========================================================================
// 2. FileMetadataInspector Adversarial Tests
// ===========================================================================

#[test]
fn inspector_detects_spoofed_extensions_polyglots_and_allows_legit_aliases() {
    let insp = FileMetadataInspector::new();
    let png = encode_img(F::Png, 4, 4, make_rgba(4, 4));
    let ppm = encode_img(F::Ppm, 2, 2, make_rgba(2, 2));
    let wav = encode_wav_pcm(8_000, 1, 16, &[0u8; 16], ConversionLimits::default()).expect("wav");
    let pfs1 = build_pfs1(4, 4, 12, &[&png]);
    let avi = build_avi(pfs1.clone());
    let zip = build_minimal_zip(&[("readme.txt", b"hello")]);
    let html = b"<!DOCTYPE html><html><head><title>Hi</title></head><body>x</body></html>";
    let json = br#"{"ok":true,"items":[1,2]}"#;

    let spoofed: &[(&[u8], &str, F, &str)] = &[
        (&png, "innocent.txt", F::Png, "image/png"),
        (&png, "fake.jpg", F::Png, "image/png"),
        (&ppm, "spoof.png", F::Ppm, "image/x-portable-pixmap"),
        (&wav, "track.mp3", F::Wav, "audio/wav"),
        (&avi, "notes.txt", F::AviPng, "video/x-msvideo"),
        (
            &pfs1,
            "shot.png",
            F::PngFrameSequence,
            "application/vnd.rust-browser.pfs1",
        ),
        (
            b"%PDF-1.7\n/Type /Page\n%%EOF",
            "pic.png",
            F::ExternalMedia("pdf".into()),
            "application/pdf",
        ),
        (
            &zip,
            "data.txt",
            F::ExternalMedia("zip".into()),
            "application/zip",
        ),
        (html, "avatar.png", F::Html, "text/html"),
        (json, "table.csv", F::Json, "application/json"),
    ];

    for (bytes, fake_name, expected_fmt, expected_mime) in spoofed {
        let rep = insp.inspect(bytes, Some(fake_name), UNTRUSTED, "spoof");
        assert_eq!(
            rep.detected_format.as_ref(),
            Some(expected_fmt),
            "{fake_name}"
        );
        assert_eq!(rep.mime_type, *expected_mime, "{fake_name}");
        assert!(
            rep.extension_mismatch && !rep.warnings.is_empty(),
            "{fake_name}"
        );
    }

    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];
    let bundle_json = BidirectionalFormatConverter::new()
        .convert(&ConversionRequest::new(
            F::PlainText,
            F::FourChannelBundle,
            b"hi".to_vec(),
        ))
        .expect("4cb")
        .output_bytes;
    for (bytes, name) in [
        (&jpeg[..], "photo.jpg"),
        (&zip[..], "book.epub"),
        (&bundle_json[..], "b.json"),
    ] {
        assert!(
            !insp
                .inspect(bytes, Some(name), UNTRUSTED, "t")
                .extension_mismatch
        );
    }

    let mut polyglot = PNG_SIG.to_vec();
    polyglot.extend_from_slice(b"<html><script>alert(1)</script></html>");
    let poly_rep = insp.inspect(&polyglot, Some("evil.html"), UNTRUSTED, "poly");
    assert_eq!(
        (poly_rep.detected_format, poly_rep.extension_mismatch),
        (Some(F::Png), true)
    );

    let riff_rep = insp.inspect(
        b"RIFF\x10\x00\x00\x00XXXX\x00\x00\x00\x00",
        None,
        UNTRUSTED,
        "t",
    );
    assert_eq!(
        (riff_rep.detected_format, riff_rep.mime_type.as_str()),
        (None, "application/octet-stream")
    );
}

#[test]
fn inspector_sha256_vectors_and_comprehensive_format_stats() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(
        sha256_hex(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
    );
    let raw = sha256_bytes(b"abc");
    assert_eq!((raw[0], raw[31]), (0xBA, 0xAD));

    let insp = FileMetadataInspector::new();

    let base_png = encode_img(F::Png, 5, 3, make_rgba(5, 3));
    let apng = inject_png_chunks(&base_png, &[(b"acTL", &[0, 0, 0, 7, 0, 0, 0, 0])]);
    let png_rep = insp.inspect(&apng, Some("a.png"), UNTRUSTED, "p");
    assert_eq!(
        (png_rep.byte_size, png_rep.sha256_hex),
        (apng.len(), sha256_hex(&apng))
    );
    assert!(matches!(
        png_rep.properties,
        MediaProperties::Image(ref i)
            if i.width == Some(5) && i.height == Some(3) && i.color_model.as_deref() == Some("RGBA")
                && i.bit_depth == Some(8) && i.has_alpha == Some(true) && i.frame_count == Some(7)
    ));

    let ppm = b"P6\n# header comment\n3 2\n255\n\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11";
    let ppm_rep = insp.inspect(ppm, Some("x.ppm"), UNTRUSTED, "p");
    assert!(
        matches!(ppm_rep.properties, MediaProperties::Image(ref i) if i.width == Some(3) && i.height == Some(2))
    );

    let wav = encode_wav_pcm(
        16_000,
        2,
        16,
        &vec![0u8; 64_000],
        ConversionLimits::default(),
    )
    .expect("wav");
    let wav_rep = insp.inspect(&wav, Some("a.wav"), UNTRUSTED, "p");
    assert!(matches!(
        wav_rep.properties,
        MediaProperties::Audio(ref a)
            if a.sample_rate == Some(16_000) && a.channels == Some(2)
                && a.bits_per_sample == Some(16) && a.estimated_duration_ms == Some(1_000)
    ));

    let pfs1 = build_pfs1(5, 3, 20, &[&base_png, &base_png, &base_png, &base_png]);
    let avi = build_avi(pfs1.clone());
    for (bytes, ext, container) in [
        (&pfs1[..], "r.pfs1", "pfs1"),
        (&avi[..], "r.avi", "avi_png"),
    ] {
        let rep = insp.inspect(bytes, Some(ext), UNTRUSTED, "p");
        assert!(matches!(
            rep.properties,
            MediaProperties::Video(ref v)
                if v.container == container && v.width == Some(5) && v.height == Some(3)
                    && v.fps == Some(20) && v.frame_count == Some(4) && v.estimated_duration_ms == Some(200)
        ));
    }

    let md_rep = insp.inspect(b"# Title\n\nHello world\n", Some("d.md"), UNTRUSTED, "p");
    assert!(
        matches!(md_rep.properties, MediaProperties::Document(ref d) if d.is_valid_utf8 && d.word_count == Some(4) && d.line_count == Some(3))
    );

    let json_rep = insp.inspect(
        br#"[{"a":1},{"a":2},{"a":3}]"#,
        Some("a.json"),
        UNTRUSTED,
        "p",
    );
    assert!(
        matches!(json_rep.properties, MediaProperties::Document(ref d) if d.estimated_records == Some(3))
    );

    let csv_rep = insp.inspect(b"k,v\n1,a\n2,b\n", Some("t.csv"), UNTRUSTED, "p");
    assert!(
        matches!(csv_rep.properties, MediaProperties::Document(ref d) if d.estimated_records == Some(2))
    );

    let zip = build_minimal_zip(&[("a.txt", b"12345"), ("b.txt", b"67890")]);
    let zip_rep = insp.inspect(&zip, Some("a.zip"), UNTRUSTED, "p");
    assert!(
        matches!(zip_rep.properties, MediaProperties::Archive(ref a) if a.entry_count == Some(2) && a.estimated_uncompressed_bytes == Some(10))
    );

    let bin_rep = insp.inspect(&[0xFF, 0x00, 0xFE, 0x80, 0x81, 0xC0], None, UNTRUSTED, "p");
    assert_eq!(bin_rep.detected_format, None);
    assert_eq!(bin_rep.canonical_extension, "bin");
    assert_eq!(bin_rep.mime_type, "application/octet-stream");
    assert_eq!(bin_rep.properties, MediaProperties::Unknown);
}

#[test]
fn inspector_redacts_secrets_sanitizes_bidi_and_enforces_truncation_caps() {
    let insp = FileMetadataInspector::new();
    let base_png = encode_img(F::Png, 2, 2, make_rgba(2, 2));

    let itxt_comp = zlib_chunk(
        b"Note\0\x01\x00en\0\0",
        b"Bearer ghp_supersecret999 \xE2\x80\xAEevil\x07 password=hunter2",
    );
    let itxt_bomb = zlib_chunk(b"Bomb\0\x01\x00\0\0", &vec![b'A'; 65_536]);
    let ztxt = zlib_chunk(b"SecretZ\0\x00", b"sk-ztxt-secret-000");

    let png = inject_png_chunks(
        &base_png,
        &[
            (b"tEXt", b"api_key\0sk-live-secret-12345"),
            (b"tEXt", b"password\0my_super_secret_pw"),
            (
                b"tEXt",
                b"Comment\0https://admin:toppass@example.com/cb?token=ghp_abc123&ok=1",
            ),
            (b"iTXt", &itxt_comp),
            (b"iTXt", &itxt_bomb),
            (b"zTXt", &ztxt),
        ],
    );

    let png_rep = insp.inspect(&png, Some("s.png"), UNTRUSTED, "t");
    let png_secrets = [
        "sk-live-secret-12345",
        "my_super_secret_pw",
        "toppass",
        "ghp_abc123",
        "ghp_supersecret999",
        "hunter2",
        "sk-ztxt-secret-000",
    ];
    assert_no_leaks(
        &png_rep.embedded_metadata,
        &png_secrets,
        &['\u{202E}', '\x07'],
    );
    assert!(!png_rep.embedded_metadata.iter().any(|e| e.key == "Bomb"));
    assert!(
        png_rep
            .embedded_metadata
            .iter()
            .any(|e| e.key == "api_key" && e.redacted)
    );
    assert!(
        png_rep
            .embedded_metadata
            .iter()
            .any(|e| e.key == "Note" && e.redacted)
    );

    let html = concat!(
        "<!DOCTYPE html><html><head>",
        "<title>Doc \u{2066}Title\u{200B}\x1B[31m</title>",
        "<meta name=\"api_key\" content=\"sk-html-secret-999\">",
        "<meta name=\"authorization\" content=\"Bearer ghp_html_tok_777\">",
        "<meta name=\"description\" content=\"api_key=sk-desc-888 password=pw123\">",
        "<!-- <meta name=\"secret_comment\" content=\"sk-comment-secret-555\"> -->",
        "</head><body>ok</body></html>"
    );
    let html_rep = insp.inspect(html.as_bytes(), Some("p.html"), UNTRUSTED, "t");
    let html_secrets = [
        "sk-html-secret-999",
        "ghp_html_tok_777",
        "sk-desc-888",
        "pw123",
        "sk-comment-secret-555",
    ];
    assert_no_leaks(
        &html_rep.embedded_metadata,
        &html_secrets,
        &['\u{2066}', '\u{200B}', '\x1B'],
    );

    let secret_json = br#"{"api_key":"sk-json-999","auth":"Bearer ghp_json_888","password":"p"}"#;
    let json_rep = insp.inspect(secret_json, Some("cfg.json"), UNTRUSTED, "t");
    assert!(json_rep.embedded_metadata.is_empty() && json_rep.detected_format == Some(F::Json));

    let absurd = MetadataInspectionConfig {
        max_input_bytes: usize::MAX,
        max_embedded_scan_bytes: usize::MAX,
        max_embedded_entries: usize::MAX,
        max_key_len: usize::MAX,
        max_value_len: usize::MAX,
        redact_secrets: true,
        sanitize_bidi_and_control: true,
    }
    .sanitized();
    assert_eq!(
        absurd.max_embedded_scan_bytes,
        MAX_METADATA_EMBEDDED_SCAN_BYTES
    );
    assert_eq!(absurd.max_embedded_entries, MAX_METADATA_EMBEDDED_ENTRIES);
    assert_eq!(absurd.max_key_len, MAX_METADATA_KEY_LEN);
    assert_eq!(absurd.max_value_len, MAX_METADATA_VALUE_LEN);

    let tight = FileMetadataInspector::with_config(MetadataInspectionConfig {
        max_embedded_entries: 3,
        max_key_len: 8,
        max_value_len: 12,
        max_embedded_scan_bytes: 512,
        ..MetadataInspectionConfig::default()
    });
    let mut many_meta = String::from("<!DOCTYPE html><html><head>");
    for i in 0..20 {
        many_meta.push_str(&format!(
            "<meta name=\"very_long_key_{i}\" content=\"very_long_value_{i}_pad\">"
        ));
    }
    many_meta.push_str("</head></html>");
    let capped = tight.inspect(many_meta.as_bytes(), Some("b.html"), UNTRUSTED, "t");
    assert!(capped.embedded_truncated && capped.embedded_metadata.len() <= 3);
    for entry in &capped.embedded_metadata {
        assert!(entry.key.chars().count() <= 8 && entry.value.chars().count() <= 12);
    }
}

#[test]
fn inspector_preserves_monotonic_taint_and_provenance() {
    let insp = FileMetadataInspector::new();
    for trust in [
        UNTRUSTED,
        TrustLevel::ExternalToolOutput,
        TrustLevel::UserDirect,
        TrustLevel::TrustedSystem,
    ] {
        let prov = format!("source:{trust:?}");
        let rep = insp.inspect(b"hello", Some("a.txt"), trust, prov.clone());
        assert_eq!((rep.trust, rep.provenance.as_str()), (trust, prov.as_str()));

        let hint = MediaMetadata {
            width: Some(2),
            height: Some(2),
            ..Default::default()
        };
        let rep2 = insp.inspect_with_format(
            &[0u8; 16],
            Some(&F::RawRgba),
            None,
            Some(&hint),
            trust,
            prov.clone(),
        );
        assert_eq!(
            (rep2.trust, rep2.provenance.as_str(), rep2.detected_format),
            (trust, prov.as_str(), Some(F::RawRgba))
        );
    }
}

#[test]
fn inspector_deterministic_prng_fuzzing_420_malformed_cases_zero_panics() {
    let insp = FileMetadataInspector::new();
    let mut rng = SplitMix64(0xC0FF_EE18_5000_0042);

    let magic_prefixes: &[&[u8]] = &[
        b"",
        &PNG_SIG,
        PFS_MAGIC,
        b"RIFF\x24\x00\x00\x00WAVEfmt ",
        b"RIFF\x24\x00\x00\x00AVI LIST",
        b"RIFF\x24\x00\x00\x00WEBPVP8X",
        b"RIFF\x24\x00\x00\x00WEBPVP8L",
        b"RIFF\x24\x00\x00\x00WEBPVP8 ",
        b"P6\n",
        &[0xFF, 0xD8, 0xFF, 0xC0],
        b"GIF89a",
        b"BM",
        b"\x00\x00\x00\x18ftypisom",
        &[0x1A, 0x45, 0xDF, 0xA3],
        b"%PDF-1.7\n/Title (",
        b"fLaC\x00\x00\x00\x22",
        b"OggS",
        b"ID3",
        b"PK\x03\x04",
        b"PK\x01\x02",
        b"<!DOCTYPE html><title>",
        b"<svg width=\"",
        b"{\"k\":",
    ];
    let hints: &[Option<&str>] = &[
        None,
        Some("x.png"),
        Some("x.txt"),
        Some("x.avi"),
        Some("x.pfs1"),
        Some("x.wav"),
        Some("x.pdf"),
        Some("x.zip"),
        Some("x.docx"),
        Some("x.html"),
        Some("x.json"),
        Some("x.csv"),
        Some("x.jpg"),
        Some("x.webp"),
        Some("x.gif"),
        Some("x.bmp"),
        Some("x.svg"),
        Some("x.flac"),
    ];

    for i in 0..420 {
        let mut payload = magic_prefixes[i % magic_prefixes.len()].to_vec();
        payload.extend_from_slice(&rng.gen_bytes(256));
        let hint = hints[(i * 5 + rng.gen_range(hints.len())) % hints.len()];

        let rep = insp.inspect(&payload, hint, UNTRUSTED, "fuzz:prng");
        assert_eq!(
            (rep.byte_size, rep.sha256_hex.len(), rep.trust),
            (payload.len(), 64, UNTRUSTED)
        );
        assert!(
            rep.sha256_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert!(rep.embedded_metadata.len() <= DEFAULT_METADATA_EMBEDDED_ENTRIES);
    }
}
