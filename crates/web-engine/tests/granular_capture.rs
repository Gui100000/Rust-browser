//! Integration tests for Granular Screenshot & Video Capture (device profiles, landscape/portrait
//! orientation, aspect ratio presets, dimensions/quality, video FPS up to 60, AI pixel crops,
//! Human spatial zoom presets, and OOM/invalid-input guards).

use web_engine::{
    AspectRatioPreset, CaptureCropSpec, CaptureDeviceProfile, CaptureError, CaptureOutcome,
    CaptureQuality, GranularScreenshotRequest, GranularVideoRequest, HumanZoomRegion,
    MAX_CAPTURE_DIMENSION, MAX_CAPTURE_ZOOM_SCALE, MAX_RECORDING_FPS, MIN_CAPTURE_ZOOM_SCALE,
    MIN_RECORDING_FPS, PFS_MAGIC, PixelCropRect, PureRustWebEngine, RenderMode,
    VideoContainerFormat, ViewportOrientation,
};

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn crc32_ieee(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Validates PNG signature, IHDR/IDAT/IEND chunk structure, CRC-32 checksums, zlib header,
/// stored deflate blocks, Adler-32 checksum, and scanline byte count, returning `(width, height)`.
fn verify_png_and_dimensions(bytes: &[u8]) -> (u32, u32) {
    assert!(bytes.len() >= 8, "PNG too short for signature");
    assert_eq!(&bytes[..8], PNG_SIGNATURE, "invalid PNG signature");

    let mut offset = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut idat_payload = Vec::new();
    let mut saw_ihdr = false;
    let mut saw_iend = false;

    while offset < bytes.len() {
        assert!(offset + 12 <= bytes.len(), "truncated PNG chunk header");
        let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        let chunk_type: &[u8; 4] = bytes[offset + 4..offset + 8].try_into().unwrap();
        let data_start = offset + 8;
        let data_end = data_start + length;
        assert!(data_end + 4 <= bytes.len(), "truncated PNG chunk payload");

        let data = &bytes[data_start..data_end];
        let expected_crc = u32::from_be_bytes(bytes[data_end..data_end + 4].try_into().unwrap());
        assert_eq!(
            crc32_ieee(chunk_type, data),
            expected_crc,
            "CRC-32 mismatch"
        );

        match chunk_type {
            b"IHDR" => {
                assert_eq!(length, 13);
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                assert_eq!(data[8], 8, "expected 8-bit depth");
                assert_eq!(data[9], 6, "expected RGBA8 color type");
                saw_ihdr = true;
            }
            b"IDAT" => idat_payload.extend_from_slice(data),
            b"IEND" => {
                assert_eq!(length, 0);
                saw_iend = true;
            }
            _ => {}
        }
        offset = data_end + 4;
    }

    assert!(saw_ihdr, "missing IHDR");
    assert!(!idat_payload.is_empty(), "missing IDAT");
    assert!(saw_iend, "missing IEND");
    assert_eq!(offset, bytes.len(), "trailing bytes after IEND");

    // Verify RFC 1950 zlib header + inflate via miniz_oxide (verifies Adler-32 and scanline count).
    assert!(idat_payload.len() >= 6);
    let cmf = idat_payload[0];
    let flg = idat_payload[1];
    assert_eq!(cmf & 0x0F, 8);
    assert_eq!((u16::from(cmf) * 256 + u16::from(flg)) % 31, 0);

    let row_bytes = (width as usize) * 4;
    let expected_scanline_bytes = (height as usize) * (1 + row_bytes);
    let inflated = miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(
        &idat_payload,
        expected_scanline_bytes,
    )
    .expect("IDAT zlib stream must inflate cleanly with valid Adler-32");
    assert_eq!(inflated.len(), expected_scanline_bytes);
    for y in 0..(height as usize) {
        assert!(inflated[y * (1 + row_bytes)] <= 4);
    }

    (width, height)
}

fn sample_engine() -> PureRustWebEngine {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/dashboard",
        r#"<html>
            <head><title>Granular Capture Demo</title></head>
            <body>
                <header style="width: 100%; height: 60px;">
                    <nav><a href="/home">Home</a> <a href="/settings">Settings</a></nav>
                </header>
                <main>
                    <h1>Dashboard</h1>
                    <button style="width: 160px; height: 40px;">Primary Action</button>
                    <input type="text" placeholder="Search" style="width: 240px; height: 32px;" />
                </main>
            </body>
        </html>"#,
    );
    engine
}

#[test]
fn device_profiles_resolve_expected_dimensions_dpr_and_orientation() {
    let engine = sample_engine();
    let initial_viewport = engine.viewport_metrics();

    // Desktop (Landscape 1280x720, DPR 1.0)
    let desktop_req = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Desktop);
    let desktop_geom = desktop_req.resolve_geometry().expect("desktop geometry");
    assert_eq!(desktop_geom.viewport.width, 1280);
    assert_eq!(desktop_geom.viewport.height, 720);
    assert_eq!(desktop_geom.viewport.scale_factor, 1.0);
    assert_eq!(desktop_geom.orientation, ViewportOrientation::Landscape);

    // Tablet (Landscape 1024x768, DPR 2.0)
    let tablet_req = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Tablet);
    let tablet_shot = engine
        .capture_granular_screenshot(&tablet_req)
        .expect("tablet capture");
    assert_eq!((tablet_shot.width, tablet_shot.height), (1024, 768));
    assert_eq!(tablet_shot.device_profile, CaptureDeviceProfile::Tablet);
    assert_eq!(tablet_shot.orientation, ViewportOrientation::Landscape);
    assert_eq!(
        verify_png_and_dimensions(&tablet_shot.png_bytes),
        (1024, 768)
    );

    // Phone (Portrait 390x844, DPR 3.0)
    let phone_req =
        GranularScreenshotRequest::for_device(CaptureDeviceProfile::Phone).with_set_of_mark(true);
    let phone_shot = engine
        .capture_granular_screenshot(&phone_req)
        .expect("phone capture");
    assert_eq!((phone_shot.width, phone_shot.height), (390, 844));
    assert_eq!(phone_shot.device_profile, CaptureDeviceProfile::Phone);
    assert_eq!(phone_shot.orientation, ViewportOrientation::Portrait);
    assert_eq!(phone_shot.mode_used, RenderMode::CpuSoftware);
    assert!(phone_shot.som_marker_count > 0);
    assert_eq!(verify_png_and_dimensions(&phone_shot.png_bytes), (390, 844));

    // Engine's own active viewport must remain untouched by granular captures.
    assert_eq!(engine.viewport_metrics(), initial_viewport);
}

#[test]
fn landscape_and_portrait_orientation_modes_normalize_dimensions() {
    let engine = sample_engine();

    // Phone rotated to Landscape -> width >= height (844x390)
    let phone_landscape = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Phone)
        .with_orientation(ViewportOrientation::Landscape);
    let shot_land = engine
        .capture_granular_screenshot(&phone_landscape)
        .expect("phone landscape");
    assert!(shot_land.width >= shot_land.height);
    assert_eq!((shot_land.width, shot_land.height), (844, 390));
    assert_eq!(verify_png_and_dimensions(&shot_land.png_bytes), (844, 390));

    // Desktop rotated to Portrait -> height >= width (720x1280)
    let desktop_portrait = GranularScreenshotRequest::for_device(CaptureDeviceProfile::Desktop)
        .with_orientation(ViewportOrientation::Portrait);
    let shot_port = engine
        .capture_granular_screenshot(&desktop_portrait)
        .expect("desktop portrait");
    assert!(shot_port.height >= shot_port.width);
    assert_eq!((shot_port.width, shot_port.height), (720, 1280));
    assert_eq!(verify_png_and_dimensions(&shot_port.png_bytes), (720, 1280));
}

#[test]
fn aspect_ratio_presets_resolve_4x3_16x9_and_custom_cleanly() {
    let engine = sample_engine();

    // 4:3 Landscape on 640x360 base -> 640x480
    let req_4_3 = GranularScreenshotRequest::new()
        .with_dimensions(640, 360)
        .with_orientation(ViewportOrientation::Landscape)
        .with_aspect_ratio(AspectRatioPreset::Ratio4x3);
    let shot_4_3 = engine
        .capture_granular_screenshot(&req_4_3)
        .expect("4:3 capture");
    assert_eq!((shot_4_3.width, shot_4_3.height), (640, 480));
    assert_eq!(verify_png_and_dimensions(&shot_4_3.png_bytes), (640, 480));

    // 16:9 Landscape on 640x480 base -> 640x360
    let req_16_9 = GranularScreenshotRequest::new()
        .with_dimensions(640, 480)
        .with_orientation(ViewportOrientation::Landscape)
        .with_aspect_ratio(AspectRatioPreset::Ratio16x9);
    let shot_16_9 = engine
        .capture_granular_screenshot(&req_16_9)
        .expect("16:9 capture");
    assert_eq!((shot_16_9.width, shot_16_9.height), (640, 360));
    assert_eq!(verify_png_and_dimensions(&shot_16_9.png_bytes), (640, 360));

    // 9:16 Portrait on 640x360 base -> 360x640
    let req_9_16 = GranularScreenshotRequest::new()
        .with_dimensions(640, 360)
        .with_orientation(ViewportOrientation::Portrait)
        .with_aspect_ratio(AspectRatioPreset::Ratio9x16);
    let shot_9_16 = engine
        .capture_granular_screenshot(&req_9_16)
        .expect("9:16 portrait capture");
    assert_eq!((shot_9_16.width, shot_9_16.height), (360, 640));
    assert_eq!(verify_png_and_dimensions(&shot_9_16.png_bytes), (360, 640));

    // Custom 21:9 Landscape on 420x200 -> 420x180
    let req_custom = GranularScreenshotRequest::new()
        .with_dimensions(420, 200)
        .with_orientation(ViewportOrientation::Landscape)
        .with_aspect_ratio(AspectRatioPreset::Custom {
            width: 21,
            height: 9,
        });
    let shot_custom = engine
        .capture_granular_screenshot(&req_custom)
        .expect("21:9 custom capture");
    assert_eq!((shot_custom.width, shot_custom.height), (420, 180));
    assert_eq!(
        verify_png_and_dimensions(&shot_custom.png_bytes),
        (420, 180)
    );

    // Remaining presets sanity check
    for preset in [
        AspectRatioPreset::Ratio16x10,
        AspectRatioPreset::Ratio3x2,
        AspectRatioPreset::Ratio3x4,
        AspectRatioPreset::Ratio1x1,
    ] {
        let geom = GranularScreenshotRequest::new()
            .with_dimensions(320, 240)
            .with_aspect_ratio(preset)
            .resolve_geometry()
            .expect("preset resolves");
        assert!(geom.viewport.width >= geom.viewport.height);
        assert!(geom.output_width > 0 && geom.output_height > 0);
    }
}

#[test]
fn ai_exact_pixel_crop_and_zoom_matches_png_ihdr_and_rejects_invalid_bounds() {
    let engine = sample_engine();
    let crop = PixelCropRect::new(40, 20, 120, 80);

    let req = GranularScreenshotRequest::new()
        .with_dimensions(400, 300)
        .with_crop(CaptureCropSpec::ExactPixels(crop))
        .with_zoom_scale(3)
        .with_set_of_mark(true);
    let shot = engine
        .capture_granular_screenshot(&req)
        .expect("exact crop + 3x zoom");

    assert_eq!(shot.viewport_width, 400);
    assert_eq!(shot.viewport_height, 300);
    assert_eq!(shot.applied_crop, crop);
    assert_eq!(shot.zoom_scale, 3);
    assert_eq!((shot.width, shot.height), (360, 240));
    assert_eq!(verify_png_and_dimensions(&shot.png_bytes), (360, 240));

    // Out-of-bounds crop rejected cleanly
    let oob_req = GranularScreenshotRequest::new()
        .with_dimensions(400, 300)
        .with_crop(CaptureCropSpec::ExactPixels(PixelCropRect::new(
            350, 250, 100, 100,
        )));
    assert!(matches!(
        engine.capture_granular_screenshot(&oob_req),
        Err(CaptureError::CropOutOfBounds { .. })
    ));

    // Zero-size crop rejected cleanly
    let zero_crop_req = GranularScreenshotRequest::new()
        .with_dimensions(400, 300)
        .with_crop(CaptureCropSpec::ExactPixels(PixelCropRect::new(
            10, 10, 0, 50,
        )));
    assert!(matches!(
        engine.capture_granular_screenshot(&zero_crop_req),
        Err(CaptureError::InvalidCropRect { .. })
    ));

    // u32::MAX overflow crop rejected cleanly
    let overflow_crop_req = GranularScreenshotRequest::new()
        .with_dimensions(400, 300)
        .with_crop(CaptureCropSpec::ExactPixels(PixelCropRect::new(
            u32::MAX,
            0,
            2,
            10,
        )));
    assert!(matches!(
        engine.capture_granular_screenshot(&overflow_crop_req),
        Err(CaptureError::CropOutOfBounds { .. })
    ));
}

#[test]
fn all_nine_human_spatial_zoom_presets_and_full_viewport_work_in_both_orientations() {
    let engine = sample_engine();

    for orientation in [
        ViewportOrientation::Landscape,
        ViewportOrientation::Portrait,
    ] {
        let (expected_vw, expected_vh) = orientation.apply(320, 200);

        // FullViewport
        let full_req = GranularScreenshotRequest::new()
            .with_dimensions(320, 200)
            .with_orientation(orientation)
            .with_crop(CaptureCropSpec::HumanPreset(HumanZoomRegion::FullViewport));
        let full_shot = engine
            .capture_granular_screenshot(&full_req)
            .expect("full viewport preset");
        assert_eq!(
            full_shot.applied_crop,
            PixelCropRect::new(0, 0, expected_vw, expected_vh)
        );
        assert_eq!(
            verify_png_and_dimensions(&full_shot.png_bytes),
            (expected_vw, expected_vh)
        );

        // All 9 directional/quadrant spatial presets with 2x zoom
        for region in HumanZoomRegion::SPATIAL_PRESETS {
            let req = GranularScreenshotRequest::new()
                .with_dimensions(320, 200)
                .with_orientation(orientation)
                .with_crop(CaptureCropSpec::HumanPreset(region))
                .with_zoom_scale(2);
            let shot = engine
                .capture_granular_screenshot(&req)
                .expect("human spatial preset");

            assert_eq!(shot.viewport_width, expected_vw);
            assert_eq!(shot.viewport_height, expected_vh);
            assert_eq!(shot.width, shot.applied_crop.width * 2);
            assert_eq!(shot.height, shot.applied_crop.height * 2);
            assert!(shot.applied_crop.x + shot.applied_crop.width <= expected_vw);
            assert!(shot.applied_crop.y + shot.applied_crop.height <= expected_vh);
            assert_eq!(
                verify_png_and_dimensions(&shot.png_bytes),
                (shot.width, shot.height)
            );
        }
    }
}

#[test]
fn quality_levels_apply_deterministic_scaling_and_reduce_payload_size() {
    let engine = sample_engine();

    let lossless = engine
        .capture_granular_screenshot(
            &GranularScreenshotRequest::new()
                .with_dimensions(200, 120)
                .with_quality(CaptureQuality::Lossless),
        )
        .expect("lossless");
    let high = engine
        .capture_granular_screenshot(
            &GranularScreenshotRequest::new()
                .with_dimensions(200, 120)
                .with_quality(CaptureQuality::High),
        )
        .expect("high");
    let medium = engine
        .capture_granular_screenshot(
            &GranularScreenshotRequest::new()
                .with_dimensions(200, 120)
                .with_quality(CaptureQuality::Medium),
        )
        .expect("medium");
    let low = engine
        .capture_granular_screenshot(
            &GranularScreenshotRequest::new()
                .with_dimensions(200, 120)
                .with_quality(CaptureQuality::Low),
        )
        .expect("low");

    assert_eq!(verify_png_and_dimensions(&lossless.png_bytes), (200, 120));
    assert_eq!(verify_png_and_dimensions(&high.png_bytes), (200, 120));
    assert_eq!(verify_png_and_dimensions(&medium.png_bytes), (150, 90));
    assert_eq!(verify_png_and_dimensions(&low.png_bytes), (100, 60));

    assert!(low.png_bytes.len() < medium.png_bytes.len());
    assert!(medium.png_bytes.len() < lossless.png_bytes.len());
}

#[test]
fn granular_video_recording_supports_custom_fps_orientation_crop_zoom_and_both_containers() {
    let mut engine = sample_engine();

    // 1. Portrait 60 FPS AviPng recording of Center crop at 2x zoom with Set-of-Mark
    let avi_req = GranularVideoRequest::for_device(CaptureDeviceProfile::Phone)
        .with_dimensions(240, 320)
        .with_orientation(ViewportOrientation::Portrait)
        .with_aspect_ratio(AspectRatioPreset::Ratio3x4)
        .with_crop(CaptureCropSpec::HumanPreset(HumanZoomRegion::Center))
        .with_zoom_scale(2)
        .with_fps(60)
        .with_set_of_mark(true)
        .with_format(VideoContainerFormat::AviPng);

    let geom = engine
        .start_granular_video_recording(avi_req)
        .expect("start granular avi recording");
    assert_eq!((geom.viewport.width, geom.viewport.height), (240, 320));
    assert_eq!(geom.crop_rect, PixelCropRect::new(60, 80, 120, 160));
    assert_eq!((geom.output_width, geom.output_height), (240, 320));
    assert!(engine.is_recording_viewport());
    assert_eq!(engine.active_granular_video_request(), Some(&avi_req));

    // Frame 0 captured
    assert!(matches!(
        engine.record_granular_video_frame(0).expect("frame 0"),
        CaptureOutcome::Captured { frame_index: 0, .. }
    ));
    // Static frame 1 deduplicated
    assert!(matches!(
        engine.record_granular_video_frame(16).expect("frame 1"),
        CaptureOutcome::Deduplicated { frame_index: 0, .. }
    ));

    // Mutate page and capture frame 2
    engine.load_html(
        "https://example.org/dashboard",
        r#"<html><body><button style="width: 200px; height: 80px;">Updated</button></body></html>"#,
    );
    assert!(matches!(
        engine.record_granular_video_frame(33).expect("frame 2"),
        CaptureOutcome::Captured { frame_index: 1, .. }
    ));

    let avi_recording = engine
        .stop_granular_video_recording()
        .expect("stop granular avi recording");
    assert!(!engine.is_recording_viewport());
    assert!(engine.active_granular_video_request().is_none());
    assert_eq!(avi_recording.fps, 60);
    assert_eq!((avi_recording.width, avi_recording.height), (240, 320));
    assert_eq!(avi_recording.frame_count, 2);
    assert_eq!(avi_recording.deduplicated_frame_count, 1);
    assert_eq!(avi_recording.mime_type, "video/x-msvideo");
    assert!(avi_recording.container_bytes.starts_with(b"RIFF"));
    for frame in &avi_recording.frames {
        assert_eq!(verify_png_and_dimensions(&frame.payload), (240, 320));
    }

    // 2. Landscape 24 FPS PngFrameSequence recording with exact AI pixel crop
    let pfs_req = GranularVideoRequest::for_device(CaptureDeviceProfile::Desktop)
        .with_dimensions(320, 180)
        .with_orientation(ViewportOrientation::Landscape)
        .with_crop(CaptureCropSpec::ExactPixels(PixelCropRect::new(
            10, 10, 100, 60,
        )))
        .with_zoom_scale(1)
        .with_fps(24)
        .with_format(VideoContainerFormat::PngFrameSequence);

    engine
        .start_granular_video_recording(pfs_req)
        .expect("start pfs recording");
    engine.record_granular_video_frame(0).expect("pfs frame 0");
    let pfs_recording = engine
        .stop_granular_video_recording()
        .expect("stop pfs recording");
    assert_eq!(pfs_recording.fps, 24);
    assert_eq!((pfs_recording.width, pfs_recording.height), (100, 60));
    assert_eq!(pfs_recording.frame_count, 1);
    assert!(pfs_recording.container_bytes.starts_with(PFS_MAGIC));
    assert_eq!(
        verify_png_and_dimensions(&pfs_recording.frames[0].payload),
        (100, 60)
    );
}

#[test]
fn oom_and_invalid_input_guards_reject_unsafe_requests() {
    let mut engine = sample_engine();

    // Zero explicit dimensions
    assert!(matches!(
        engine
            .capture_granular_screenshot(&GranularScreenshotRequest::new().with_dimensions(0, 720)),
        Err(CaptureError::InvalidDimensions {
            width: 0,
            height: 720
        })
    ));

    // Oversized explicit dimensions (> MAX_CAPTURE_DIMENSION = 4096)
    assert!(matches!(
        engine.capture_granular_screenshot(
            &GranularScreenshotRequest::new().with_dimensions(MAX_CAPTURE_DIMENSION + 1, 720)
        ),
        Err(CaptureError::DimensionsExceedLimit { .. })
    ));

    // Zoomed dimensions exceeding MAX_CAPTURE_DIMENSION (2048 * 3 = 6144 > 4096)
    assert!(matches!(
        engine.capture_granular_screenshot(
            &GranularScreenshotRequest::new()
                .with_dimensions(2048, 2048)
                .with_zoom_scale(3)
        ),
        Err(CaptureError::DimensionsExceedLimit { .. })
    ));

    // Zero custom aspect ratio
    assert!(matches!(
        engine.capture_granular_screenshot(&GranularScreenshotRequest::new().with_aspect_ratio(
            AspectRatioPreset::Custom {
                width: 0,
                height: 9
            }
        )),
        Err(CaptureError::InvalidAspectRatio {
            width: 0,
            height: 9
        })
    ));

    // Invalid raw zoom_scale (0 or > MAX_CAPTURE_ZOOM_SCALE)
    let mut bad_zoom = GranularScreenshotRequest::new();
    bad_zoom.zoom_scale = 0;
    assert_eq!(
        bad_zoom.resolve_geometry(),
        Err(CaptureError::InvalidZoomScale {
            requested: 0,
            min: MIN_CAPTURE_ZOOM_SCALE,
            max: MAX_CAPTURE_ZOOM_SCALE
        })
    );

    // Invalid raw FPS (0 or > MAX_RECORDING_FPS)
    let mut bad_fps = GranularVideoRequest::new();
    bad_fps.fps = 0;
    assert_eq!(
        engine.start_granular_video_recording(bad_fps),
        Err(CaptureError::InvalidFps {
            requested: 0,
            min: MIN_RECORDING_FPS,
            max: MAX_RECORDING_FPS
        })
    );

    let mut huge_fps = GranularVideoRequest::new();
    huge_fps.fps = MAX_RECORDING_FPS + 1;
    assert_eq!(
        engine.start_granular_video_recording(huge_fps),
        Err(CaptureError::InvalidFps {
            requested: MAX_RECORDING_FPS + 1,
            min: MIN_RECORDING_FPS,
            max: MAX_RECORDING_FPS
        })
    );

    // Builder clamping still safely clamps out-of-range values
    let clamped_video = GranularVideoRequest::new()
        .with_fps(200)
        .with_zoom_scale(99);
    assert_eq!(clamped_video.fps, MAX_RECORDING_FPS);
    assert_eq!(clamped_video.zoom_scale, MAX_CAPTURE_ZOOM_SCALE);
}

#[test]
fn granular_screenshot_threads_scroll_zoom_som_and_reclamps_different_viewport() {
    use web_engine::{
        CpuSoftwareRenderer, WebEngineBackend, render_granular_screenshot,
        render_granular_screenshot_with_scroll,
    };

    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(640, 360);
    engine.load_html(
        "https://example.org/scroll-granular-shot",
        concat!(
            r#"<html><body><main style="width: 600px; height: 1100px;">"#,
            r#"<button style="width: 150px; height: 40px;">Top Button</button>"#,
            r#"<div style="width: 600px; height: 620px;">Tall spacer</div>"#,
            r#"<button style="width: 190px; height: 44px;">Bottom Button</button>"#,
            r#"</main></body></html>"#,
        ),
    );

    let same_vp_req = GranularScreenshotRequest::new()
        .with_dimensions(640, 360)
        .with_set_of_mark(true);
    let unscrolled = engine
        .capture_granular_screenshot(&same_vp_req)
        .expect("unscrolled granular capture");
    assert_eq!(
        unscrolled.som_marker_count, 1,
        "only the top button should be visible at scroll_y = 0"
    );

    // Backward-compatible render_granular_screenshot matches zero-scroll 1.0 zoom helper.
    let geometry = same_vp_req.resolve_geometry().expect("resolve geometry");
    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(640, 360);
    let renderer = CpuSoftwareRenderer::new();
    let compat = render_granular_screenshot(&renderer, &graph, Some(&som), &geometry)
        .expect("compat render");
    let explicit_zero = render_granular_screenshot_with_scroll(
        &renderer,
        &graph,
        Some(&som),
        &geometry,
        0.0,
        0.0,
        1.0,
    )
    .expect("explicit zero-scroll render");
    assert_eq!(compat.png_bytes, explicit_zero.png_bytes);
    assert_eq!(compat.png_bytes, unscrolled.png_bytes);

    // Scroll down so the top button leaves the viewport and the bottom button enters.
    let (_, sy) = engine.scroll_by(0.0, 500.0);
    assert!(sy >= 400.0, "expected vertical scroll >= 400px, got {sy}");
    let scrolled = engine
        .capture_granular_screenshot(&same_vp_req)
        .expect("scrolled granular capture");
    assert_ne!(
        scrolled.png_bytes, unscrolled.png_bytes,
        "scrolled granular screenshot must differ from unscrolled"
    );
    assert_eq!(
        scrolled.som_marker_count, 1,
        "only the bottom button should be visible after scrolling down"
    );

    // Zooming changes rendered pixels for the scrolled granular screenshot.
    let _ = engine.set_viewport_zoom(1.5);
    let zoomed = engine
        .capture_granular_screenshot(&same_vp_req)
        .expect("zoomed granular capture");
    assert_ne!(
        zoomed.png_bytes, scrolled.png_bytes,
        "zoomed granular screenshot must differ from 1.0x capture"
    );

    // Capturing at a tall custom viewport where max_scroll_y == 0 re-clamps scroll_y to 0 so
    // both buttons are visible rather than pushed off the top edge.
    let _ = engine.set_viewport_zoom(1.0);
    let tall_vp_req = GranularScreenshotRequest::new()
        .with_orientation(ViewportOrientation::Portrait)
        .with_dimensions(640, 1400)
        .with_set_of_mark(true);
    let tall_capture = engine
        .capture_granular_screenshot(&tall_vp_req)
        .expect("tall viewport capture");
    assert_eq!(
        tall_capture.som_marker_count, 2,
        "re-clamped scroll_y for tall viewport must expose both top and bottom buttons"
    );
}
