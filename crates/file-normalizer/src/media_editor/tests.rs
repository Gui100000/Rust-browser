use browser_core::TrustLevel;

use crate::converter::{
    ConversionError, ConversionLimits, ConversionRoute, DeviceClass, ExtractedMediaFrame,
    MediaFormat, MediaMetadata, decode_avi_png_for_internal, decode_pfs1_for_internal,
    decode_png_to_rgba_for_internal, encode_avi_png_for_internal, encode_pfs1_for_internal,
    encode_rgba_png_for_internal,
};
use crate::metadata::{MediaProperties, sha256_hex};

use super::{
    CropRect, FocalAnchor, FpsAdjustment, MediaEditError, MediaEditRequest, PostCaptureMediaEditor,
    ResampleFilter, ResizeMode, ResizeSpec, ZoomAdjustment,
};

/// Builds a 4-quadrant RGBA test image:
/// Top-left = Red, Top-right = Green, Bottom-left = Blue, Bottom-right = Yellow.
fn build_quadrant_rgba(w: u32, h: u32) -> Vec<u8> {
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let color = match (x < w / 2, y < h / 2) {
                (true, true) => [255, 0, 0, 255],
                (false, true) => [0, 255, 0, 255],
                (true, false) => [0, 0, 255, 255],
                (false, false) => [255, 255, 0, 255],
            };
            rgba.extend_from_slice(&color);
        }
    }
    rgba
}

fn build_solid_png(w: u32, h: u32, color: [u8; 4]) -> Vec<u8> {
    let rgba = color.repeat((w * h) as usize);
    encode_rgba_png_for_internal(w, h, &rgba, ConversionLimits::default()).expect("solid png")
}

#[test]
fn screenshot_zoom_in_magnifies_focal_quadrant_and_exports_png() {
    let editor = PostCaptureMediaEditor::new();
    let rgba = build_quadrant_rgba(16, 16);
    let png =
        encode_rgba_png_for_internal(16, 16, &rgba, ConversionLimits::default()).expect("png");

    // Zoom 2x onto TopLeft (red quadrant) -> entire output should be red!
    let req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png)
        .with_zoom(ZoomAdjustment::zoom(2.0, FocalAnchor::TopLeft))
        .with_resample_filter(ResampleFilter::NearestNeighbor)
        .with_trust(TrustLevel::UntrustedWebContent)
        .with_provenance("capture:tab-1");

    let res = editor.edit(&req).expect("zoom-in succeeds");
    assert_eq!((res.original_width, res.original_height), (16, 16));
    assert_eq!((res.final_width, res.final_height), (16, 16));
    assert_eq!(res.route, ConversionRoute::PureRustInProcess);
    assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(
        res.metadata_report.sha256_hex,
        sha256_hex(&res.output_bytes)
    );

    let (w, h, out_rgba) =
        decode_png_to_rgba_for_internal(&res.output_bytes, ConversionLimits::default())
            .expect("decode output png");
    assert_eq!((w, h), (16, 16));
    // Every pixel should be red [255, 0, 0, 255]
    assert!(
        out_rgba
            .as_chunks::<4>()
            .0
            .iter()
            .all(|px| px == &[255, 0, 0, 255])
    );
}

#[test]
fn screenshot_zoom_out_letterboxes_with_clean_background() {
    let editor = PostCaptureMediaEditor::new();
    let png = build_solid_png(16, 16, [0, 200, 100, 255]);
    let bg = [10, 20, 30, 255];

    let req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::RawRgba, png)
        .with_zoom(ZoomAdjustment::zoom_with_background(
            0.5,
            FocalAnchor::Center,
            bg,
        ))
        .with_resample_filter(ResampleFilter::NearestNeighbor);

    let res = editor.edit(&req).expect("zoom-out succeeds");
    assert_eq!((res.final_width, res.final_height), (16, 16));
    assert_eq!(res.output_bytes.len(), 16 * 16 * 4);
    // Corner pixel (0, 0) must be background color
    assert_eq!(&res.output_bytes[0..4], &bg);
    // Center pixel (8, 8) must be original foreground color
    let center_off = (8 * 16 + 8) * 4;
    assert_eq!(
        &res.output_bytes[center_off..center_off + 4],
        &[0, 200, 100, 255]
    );
}

#[test]
fn screenshot_crop_clamps_bounds_and_rejects_invalid_rect() {
    let editor = PostCaptureMediaEditor::new();
    let png = build_solid_png(10, 10, [42, 42, 42, 255]);

    // Crop starting at (6, 6) requesting 10x10 clamps to 4x4
    let req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Ppm, png.clone())
        .with_zoom(ZoomAdjustment::Crop(CropRect::new(6, 6, 10, 10)));
    let res = editor.edit(&req).expect("clamped crop succeeds");
    assert_eq!((res.final_width, res.final_height), (4, 4));
    assert_eq!(res.metadata_report.detected_format, Some(MediaFormat::Ppm));

    // Completely out of bounds crop fails cleanly
    let bad = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png)
        .with_zoom(ZoomAdjustment::crop(10, 0, 4, 4));
    assert!(matches!(
        editor.edit(&bad),
        Err(MediaEditError::InvalidCropRect { .. })
    ));
}

#[test]
fn screenshot_resize_modes_exact_fit_within_and_cover() {
    let editor = PostCaptureMediaEditor::new();
    let rgba = build_quadrant_rgba(20, 10); // 2:1 aspect ratio
    let meta = MediaMetadata {
        width: Some(20),
        height: Some(10),
        ..MediaMetadata::default()
    };

    // Exact: 12x12
    let exact_req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba.clone())
        .with_metadata(meta.clone())
        .with_resize(
            ResizeSpec::new(12, 12, ResizeMode::Exact).with_filter(ResampleFilter::Bilinear),
        );
    let exact_res = editor.edit(&exact_req).expect("exact resize");
    assert_eq!((exact_res.final_width, exact_res.final_height), (12, 12));

    // FitWithin 10x10 for 20x10 (2:1) -> 10x5
    let fit_req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba.clone())
        .with_metadata(meta.clone())
        .with_resize(ResizeSpec::new(10, 10, ResizeMode::FitWithin));
    let fit_res = editor.edit(&fit_req).expect("fit_within resize");
    assert_eq!((fit_res.final_width, fit_res.final_height), (10, 5));

    // Cover 10x10 for 20x10 -> 10x10
    let cover_req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::Png, rgba)
        .with_metadata(meta)
        .with_resize(ResizeSpec::new(10, 10, ResizeMode::Cover));
    let cover_res = editor.edit(&cover_req).expect("cover resize");
    assert_eq!((cover_res.final_width, cover_res.final_height), (10, 10));
}

#[test]
fn video_fps_retiming_upsample_downsample_zoom_resize_and_cross_export() {
    let editor = PostCaptureMediaEditor::new();
    // Build a 10 FPS, 10-frame (1000ms) PFS1 video with distinct colors
    let mut frames = Vec::new();
    for i in 0..10u8 {
        let png = build_solid_png(8, 8, [i * 25, 100, 200, 255]);
        frames.push(ExtractedMediaFrame {
            timestamp_ms: u64::from(i) * 100,
            duration_ms: 100,
            semantic_root_hash: u64::from(i),
            pixel_hash: u64::from(i),
            width: 8,
            height: 8,
            som_marker_count: 0,
            png_bytes: png,
        });
    }
    let pfs1 =
        encode_pfs1_for_internal(8, 8, 10, 0, &frames, ConversionLimits::default()).expect("pfs1");

    // Upsample 10 FPS -> 30 FPS (preserving 1000ms => 30 frames), resize 8x8 -> 16x12, export AviPng
    let up_req = MediaEditRequest::new(MediaFormat::PngFrameSequence, MediaFormat::AviPng, pfs1)
        .with_fps(FpsAdjustment::new(30))
        .with_resize(ResizeSpec::new(16, 12, ResizeMode::Exact))
        .with_zoom(ZoomAdjustment::zoom(2.0, FocalAnchor::Center));

    let up_res = editor
        .edit(&up_req)
        .expect("video upsample + resize + avi export");
    assert_eq!(up_res.original_fps, Some(10));
    assert_eq!(up_res.final_fps, Some(30));
    assert_eq!(up_res.original_frame_count, 10);
    assert_eq!(up_res.final_frame_count, 30);
    assert_eq!((up_res.final_width, up_res.final_height), (16, 12));
    assert_eq!(
        up_res.metadata_report.detected_format,
        Some(MediaFormat::AviPng)
    );

    let decoded_avi =
        decode_avi_png_for_internal(&up_res.output_bytes, ConversionLimits::default())
            .expect("valid avi output");
    assert_eq!(decoded_avi.fps, 30);
    assert_eq!(decoded_avi.frames.len(), 30);
    assert_eq!((decoded_avi.width, decoded_avi.height), (16, 12));

    // Downsample that 30 FPS AviPng -> 5 FPS PFS1 (preserving 1000ms => 5 frames)
    let down_req = MediaEditRequest::new(
        MediaFormat::AviPng,
        MediaFormat::PngFrameSequence,
        up_res.output_bytes,
    )
    .with_fps(FpsAdjustment::new(5));
    let down_res = editor.edit(&down_req).expect("video downsample to pfs1");
    assert_eq!(down_res.final_fps, Some(5));
    assert_eq!(down_res.final_frame_count, 5);
    assert!(matches!(
        down_res.metadata_report.properties,
        MediaProperties::Video(ref v) if v.fps == Some(5) && v.frame_count == Some(5)
    ));

    let decoded_pfs = decode_pfs1_for_internal(&down_res.output_bytes, ConversionLimits::default())
        .expect("valid pfs1 output");
    assert_eq!(decoded_pfs.frames.len(), 5);
}

#[test]
fn universal_export_external_codec_respects_desktop_fallback_and_mobile_fail_closed() {
    let editor = PostCaptureMediaEditor::new();
    let png = build_solid_png(8, 8, [128, 64, 32, 255]);
    let frame = ExtractedMediaFrame {
        timestamp_ms: 0,
        duration_ms: 100,
        semantic_root_hash: 0,
        pixel_hash: 0,
        width: 8,
        height: 8,
        som_marker_count: 0,
        png_bytes: png.clone(),
    };
    let avi =
        encode_avi_png_for_internal(8, 8, 10, &[frame], ConversionLimits::default()).expect("avi");

    // Desktop -> RequiresDesktopConverterFallback
    let desktop_req = MediaEditRequest::new(
        MediaFormat::AviPng,
        MediaFormat::ExternalMedia("mp4".to_owned()),
        avi.clone(),
    )
    .with_device_class(DeviceClass::Desktop);
    let desktop_res = editor
        .edit(&desktop_req)
        .expect("desktop fallback succeeds");
    assert!(matches!(
        desktop_res.route,
        ConversionRoute::RequiresDesktopConverterFallback { ref suggested_argv, .. }
            if suggested_argv.first().map(String::as_str) == Some("ffmpeg")
    ));

    // Phone -> fail-closed MobileFallbackDenied
    let phone_req = MediaEditRequest::new(
        MediaFormat::Png,
        MediaFormat::ExternalMedia("webp".to_owned()),
        png,
    )
    .with_device_class(DeviceClass::Phone);
    assert!(matches!(
        editor.edit(&phone_req),
        Err(MediaEditError::Conversion(
            ConversionError::MobileFallbackDenied { .. }
        ))
    ));

    // Tablet video -> fail-closed MobileFallbackDenied
    let tablet_req = MediaEditRequest::new(
        MediaFormat::AviPng,
        MediaFormat::ExternalMedia("mp4".to_owned()),
        avi,
    )
    .with_device_class(DeviceClass::Tablet);
    assert!(matches!(
        editor.edit(&tablet_req),
        Err(MediaEditError::Conversion(
            ConversionError::MobileFallbackDenied { .. }
        ))
    ));
}

#[test]
fn enforces_anti_oom_and_parameter_validation_bounds() {
    let editor = PostCaptureMediaEditor::new();
    let png = build_solid_png(4, 4, [1, 2, 3, 255]);

    // NaN zoom rejected
    let nan_req = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png.clone())
        .with_zoom(ZoomAdjustment::zoom(f32::NAN, FocalAnchor::Center));
    assert!(matches!(
        editor.edit(&nan_req),
        Err(MediaEditError::InvalidZoomFactor { .. })
    ));

    // >8.0 zoom rejected
    let high_zoom = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png.clone())
        .with_zoom(ZoomAdjustment::zoom(9.0, FocalAnchor::Center));
    assert!(matches!(
        editor.edit(&high_zoom),
        Err(MediaEditError::InvalidZoomFactor { .. })
    ));

    // >4096 dimension rejected
    let huge_resize = MediaEditRequest::new(MediaFormat::Png, MediaFormat::Png, png.clone())
        .with_resize(ResizeSpec::new(4097, 4097, ResizeMode::Exact));
    assert!(matches!(
        editor.edit(&huge_resize),
        Err(MediaEditError::InvalidResizeSpec { .. })
    ));

    // Invalid FPS 0 or 61 rejected
    let bad_fps = MediaEditRequest::new(MediaFormat::Png, MediaFormat::AviPng, png)
        .with_fps(FpsAdjustment::new(61));
    assert!(matches!(
        editor.edit(&bad_fps),
        Err(MediaEditError::InvalidFps { requested: 61, .. })
    ));
}

#[test]
fn unsupported_source_format_error_omits_debug_syntax() {
    let cases = [
        (MediaFormat::PlainText, "plain text"),
        (MediaFormat::ExternalMedia("  MP4  ".to_owned()), "mp4"),
        (MediaFormat::ExternalMedia(String::new()), "external media"),
    ];
    for (format, expected) in cases {
        let formatted = MediaEditError::UnsupportedSourceFormat(format).to_string();
        assert_eq!(
            formatted,
            format!("unsupported post-capture edit source format: {expected}")
        );
        assert!(!formatted.contains("PlainText"));
        assert!(!formatted.contains("ExternalMedia("));
    }
}

#[test]
fn still_image_editor_accepts_and_exports_jpeg_webp_and_gif_in_process() {
    use crate::converter::{BidirectionalFormatConverter, ConversionRequest};

    let converter = BidirectionalFormatConverter::new();
    let editor = PostCaptureMediaEditor::new();
    let rgba = build_quadrant_rgba(16, 16);
    let meta = MediaMetadata {
        width: Some(16),
        height: Some(16),
        ..MediaMetadata::default()
    };

    for source_fmt in [MediaFormat::Jpeg, MediaFormat::Webp, MediaFormat::Gif] {
        let mut encode_req =
            ConversionRequest::new(MediaFormat::RawRgba, source_fmt.clone(), rgba.clone());
        encode_req.metadata = meta.clone();
        let encoded = converter
            .convert(&encode_req)
            .expect("encode still source fixture");

        for target_fmt in [
            MediaFormat::Png,
            MediaFormat::Jpeg,
            MediaFormat::Webp,
            MediaFormat::Gif,
        ] {
            let req = MediaEditRequest::new(
                source_fmt.clone(),
                target_fmt.clone(),
                encoded.output_bytes.clone(),
            )
            .with_zoom(ZoomAdjustment::zoom(2.0, FocalAnchor::Center))
            .with_resize(ResizeSpec::new(12, 8, ResizeMode::Exact))
            .with_device_class(DeviceClass::Phone);

            let res = editor
                .edit(&req)
                .unwrap_or_else(|e| panic!("{source_fmt:?} -> {target_fmt:?} edit failed: {e}"));
            assert_eq!(res.route, ConversionRoute::PureRustInProcess);
            assert_eq!((res.original_width, res.original_height), (16, 16));
            assert_eq!((res.final_width, res.final_height), (12, 8));
            assert_eq!(res.final_frame_count, 1);
            assert_eq!(res.metadata_report.detected_format, Some(target_fmt));
        }
    }
}

#[test]
fn video_editor_exports_avi_png_and_pfs1_to_jpeg_webp_and_gif_first_frame() {
    let editor = PostCaptureMediaEditor::new();
    let frames = vec![
        ExtractedMediaFrame {
            timestamp_ms: 0,
            duration_ms: 100,
            semantic_root_hash: 1,
            pixel_hash: 1,
            width: 8,
            height: 8,
            som_marker_count: 0,
            png_bytes: build_solid_png(8, 8, [220, 40, 40, 255]),
        },
        ExtractedMediaFrame {
            timestamp_ms: 100,
            duration_ms: 100,
            semantic_root_hash: 2,
            pixel_hash: 2,
            width: 8,
            height: 8,
            som_marker_count: 0,
            png_bytes: build_solid_png(8, 8, [40, 220, 40, 255]),
        },
    ];
    let avi =
        encode_avi_png_for_internal(8, 8, 10, &frames, ConversionLimits::default()).expect("avi");
    let pfs1 =
        encode_pfs1_for_internal(8, 8, 10, 0, &frames, ConversionLimits::default()).expect("pfs1");

    for (source_fmt, payload) in [
        (MediaFormat::AviPng, avi),
        (MediaFormat::PngFrameSequence, pfs1),
    ] {
        for target_fmt in [MediaFormat::Jpeg, MediaFormat::Webp, MediaFormat::Gif] {
            let req =
                MediaEditRequest::new(source_fmt.clone(), target_fmt.clone(), payload.clone())
                    .with_resize(ResizeSpec::new(12, 10, ResizeMode::Exact))
                    .with_device_class(DeviceClass::Phone);
            let res = editor.edit(&req).unwrap_or_else(|e| {
                panic!("{source_fmt:?} -> {target_fmt:?} video export failed: {e}")
            });
            assert_eq!(res.route, ConversionRoute::PureRustInProcess);
            assert_eq!(res.final_frame_count, 1);
            assert_eq!(res.final_fps, None);
            assert_eq!((res.final_width, res.final_height), (12, 10));
            assert_eq!(res.metadata_report.detected_format, Some(target_fmt));
        }
    }
}

#[test]
fn resample_filters_support_all_four_variants_serde_and_1x1_edge_cases() {
    assert_eq!(ResampleFilter::default(), ResampleFilter::Bilinear);

    let serde_cases = [
        (ResampleFilter::NearestNeighbor, "\"nearest_neighbor\""),
        (ResampleFilter::Bilinear, "\"bilinear\""),
        (ResampleFilter::CatmullRom, "\"catmull_rom\""),
        (ResampleFilter::Lanczos3, "\"lanczos3\""),
    ];
    for (variant, expected_json) in serde_cases {
        let serialized = serde_json::to_string(&variant).expect("serialize ResampleFilter");
        assert_eq!(serialized, expected_json);
        let deserialized: ResampleFilter =
            serde_json::from_str(expected_json).expect("deserialize ResampleFilter");
        assert_eq!(deserialized, variant);
    }

    let editor = PostCaptureMediaEditor::new();
    let solid_color = [120, 80, 200, 255];
    let solid_16x16 = build_solid_png(16, 16, solid_color);
    let solid_1x1 = build_solid_png(1, 1, solid_color);

    for filter in [
        ResampleFilter::NearestNeighbor,
        ResampleFilter::Bilinear,
        ResampleFilter::CatmullRom,
        ResampleFilter::Lanczos3,
    ] {
        // Downscale 16x16 -> 6x6
        let down = editor
            .edit(
                &MediaEditRequest::new(MediaFormat::Png, MediaFormat::RawRgba, solid_16x16.clone())
                    .with_resize(ResizeSpec::new(6, 6, ResizeMode::Exact).with_filter(filter)),
            )
            .expect("downscale solid image");
        assert_eq!((down.final_width, down.final_height), (6, 6));
        assert_eq!(down.output_bytes.len(), 6 * 6 * 4);
        assert!(
            down.output_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| px == &solid_color),
            "solid color drifted on downscale for {filter:?}"
        );

        // Upscale 1x1 -> 4x4
        let up_1x1 = editor
            .edit(
                &MediaEditRequest::new(MediaFormat::Png, MediaFormat::RawRgba, solid_1x1.clone())
                    .with_resize(ResizeSpec::new(4, 4, ResizeMode::Exact).with_filter(filter)),
            )
            .expect("upscale 1x1 image");
        assert_eq!((up_1x1.final_width, up_1x1.final_height), (4, 4));
        assert!(
            up_1x1
                .output_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .all(|px| px == &solid_color),
            "1x1 upscale drifted for {filter:?}"
        );

        // Downscale 16x16 -> 1x1
        let down_1x1 = editor
            .edit(
                &MediaEditRequest::new(MediaFormat::Png, MediaFormat::RawRgba, solid_16x16.clone())
                    .with_resize(ResizeSpec::new(1, 1, ResizeMode::Exact).with_filter(filter)),
            )
            .expect("downscale to 1x1");
        assert_eq!((down_1x1.final_width, down_1x1.final_height), (1, 1));
        assert_eq!(down_1x1.output_bytes, solid_color);
    }
}

#[test]
fn transparent_edge_downscaling_avoids_dark_alpha_fringing() {
    let editor = PostCaptureMediaEditor::new();
    // 16x16 image: left half opaque white [255, 255, 255, 255],
    // right half fully transparent black [0, 0, 0, 0].
    // Without premultiplied alpha, downscaling across the edge blends RGB toward ~128 (dark halo).
    let mut rgba = Vec::with_capacity(16 * 16 * 4);
    for _y in 0..16 {
        for x in 0..16 {
            if x < 8 {
                rgba.extend_from_slice(&[255, 255, 255, 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    let meta = MediaMetadata {
        width: Some(16),
        height: Some(16),
        ..MediaMetadata::default()
    };

    for filter in [
        ResampleFilter::Bilinear,
        ResampleFilter::CatmullRom,
        ResampleFilter::Lanczos3,
    ] {
        // Odd target width (7x7) ensures the middle column straddles the opaque/transparent edge.
        let req = MediaEditRequest::new(MediaFormat::RawRgba, MediaFormat::RawRgba, rgba.clone())
            .with_metadata(meta.clone())
            .with_resize(ResizeSpec::new(7, 7, ResizeMode::Exact).with_filter(filter));
        let res = editor
            .edit(&req)
            .expect("transparent-edge downscale succeeds");
        assert_eq!((res.final_width, res.final_height), (7, 7));

        let mut saw_partial_alpha = false;
        for px in res.output_bytes.as_chunks::<4>().0 {
            let [r, g, b, a] = *px;
            if a > 0 && a < 255 {
                saw_partial_alpha = true;
            }
            if a > 0 {
                assert!(
                    r >= 250 && g >= 250 && b >= 250,
                    "dark alpha-fringing detected for {filter:?}: pixel={px:?}"
                );
            }
        }
        assert!(
            saw_partial_alpha,
            "expected partially transparent edge pixels for {filter:?}"
        );
    }
}
