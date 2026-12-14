use crate::render::RenderMode;

use super::*;

#[test]
fn orientation_apply_normalizes_landscape_and_portrait() {
    assert_eq!(ViewportOrientation::Landscape.apply(720, 1280), (1280, 720));
    assert_eq!(ViewportOrientation::Landscape.apply(1280, 720), (1280, 720));
    assert_eq!(ViewportOrientation::Portrait.apply(1280, 720), (720, 1280));
    assert_eq!(ViewportOrientation::Portrait.apply(390, 844), (390, 844));
    assert_eq!(
        ViewportOrientation::from_dimensions(800, 600),
        ViewportOrientation::Landscape
    );
    assert_eq!(
        ViewportOrientation::from_dimensions(600, 800),
        ViewportOrientation::Portrait
    );
    assert_eq!(
        ViewportOrientation::Landscape.rotated(),
        ViewportOrientation::Portrait
    );
}

#[test]
fn aspect_ratio_resolution_respects_orientation_and_rejects_zero() {
    assert_eq!(
        AspectRatioPreset::Ratio4x3
            .resolve_dimensions(1280, 720, ViewportOrientation::Landscape)
            .expect("4:3 landscape"),
        (1280, 960)
    );
    assert_eq!(
        AspectRatioPreset::Ratio16x9
            .resolve_dimensions(1280, 720, ViewportOrientation::Portrait)
            .expect("16:9 portrait"),
        (720, 1280)
    );
    assert_eq!(
        AspectRatioPreset::Ratio1x1
            .resolve_dimensions(800, 600, ViewportOrientation::Landscape)
            .expect("1:1 square"),
        (800, 800)
    );
    assert_eq!(
        AspectRatioPreset::Custom {
            width: 0,
            height: 9
        }
        .ratio_components(),
        Err(CaptureError::InvalidAspectRatio {
            width: 0,
            height: 9
        })
    );
    assert_eq!(
        AspectRatioPreset::Custom {
            width: 16,
            height: 0
        }
        .ratio_components(),
        Err(CaptureError::InvalidAspectRatio {
            width: 16,
            height: 0
        })
    );
}

#[test]
fn pixel_crop_validation_rejects_zero_out_of_bounds_and_overflow() {
    assert!(matches!(
        PixelCropRect::new(0, 0, 0, 10).validate_within(100, 100),
        Err(CaptureError::InvalidCropRect { .. })
    ));
    assert!(matches!(
        PixelCropRect::new(50, 50, 51, 10).validate_within(100, 100),
        Err(CaptureError::CropOutOfBounds { .. })
    ));
    assert!(matches!(
        PixelCropRect::new(u32::MAX, 0, 1, 10).validate_within(100, 100),
        Err(CaptureError::CropOutOfBounds { .. })
    ));
    assert_eq!(
        PixelCropRect::new(10, 20, 90, 80).validate_within(100, 100),
        Ok(PixelCropRect::new(10, 20, 90, 80))
    );
}

#[test]
fn human_zoom_presets_are_valid_even_on_1x1_viewport() {
    for region in HumanZoomRegion::SPATIAL_PRESETS {
        let rect = region.resolve_rect(1, 1).expect("valid on 1x1");
        assert_eq!(rect, PixelCropRect::new(0, 0, 1, 1));
    }
    assert_eq!(
        HumanZoomRegion::FullViewport
            .resolve_rect(1, 1)
            .expect("full on 1x1"),
        PixelCropRect::new(0, 0, 1, 1)
    );
}

#[test]
fn crop_and_zoom_rgba_replicates_pixels_accurately() {
    // 2x2 image: TL=red, TR=green, BL=blue, BR=white
    let src: Vec<u8> = vec![
        255, 0, 0, 255, 0, 255, 0, 255, // row 0
        0, 0, 255, 255, 255, 255, 255, 255, // row 1
    ];
    // Crop bottom-right 1x1 pixel (white) and zoom 2x -> 2x2 all white
    let (w, h, out) = crop_and_zoom_rgba(
        &src,
        2,
        2,
        PixelCropRect::new(1, 1, 1, 1),
        2,
        CaptureQuality::Lossless,
    )
    .expect("crop and zoom");
    assert_eq!((w, h), (2, 2));
    assert_eq!(out, vec![255u8; 16]);
}

#[test]
fn granular_screenshot_result_debug_omits_raw_png_bytes() {
    let res = GranularScreenshotResult {
        width: 64,
        height: 64,
        viewport_width: 128,
        viewport_height: 128,
        device_profile: CaptureDeviceProfile::Desktop,
        orientation: ViewportOrientation::Landscape,
        aspect_ratio: Some(AspectRatioPreset::Ratio1x1),
        applied_crop: PixelCropRect::new(0, 0, 64, 64),
        zoom_scale: 1,
        quality: CaptureQuality::Lossless,
        mode_used: RenderMode::CpuSoftware,
        som_marker_count: 2,
        png_bytes: vec![0xAA; 4096],
    };
    let dbg = format!("{res:?}");
    assert!(dbg.contains("png_bytes_len: 4096"));
    assert!(dbg.len() < 600);
}
