use std::io::Cursor;

use image::{ColorType, ExtendedColorType, ImageDecoder, ImageFormat, ImageReader};

use crate::converter::MediaMetadata;

use super::super::embedded::find_subslice;
use super::super::{ImageMetadata, MetadataInspectionConfig};
use super::read_u32_be;

fn color_type_metadata(color: ColorType) -> (&'static str, u8, bool) {
    match color {
        ColorType::L8 => ("Grayscale", 8, false),
        ColorType::La8 => ("GrayscaleAlpha", 8, true),
        ColorType::Rgb8 => ("RGB", 8, false),
        ColorType::Rgba8 => ("RGBA", 8, true),
        ColorType::L16 => ("Grayscale", 16, false),
        ColorType::La16 => ("GrayscaleAlpha", 16, true),
        ColorType::Rgb16 => ("RGB", 16, false),
        ColorType::Rgba16 => ("RGBA", 16, true),
        ColorType::Rgb32F => ("RGB", 32, false),
        ColorType::Rgba32F => ("RGBA", 32, true),
        _ => ("Unknown", 8, false),
    }
}

fn read_image_header(
    bytes: &[u8],
    format: ImageFormat,
) -> Option<(u32, u32, ColorType, ExtendedColorType)> {
    let decoder = ImageReader::with_format(Cursor::new(bytes), format)
        .into_decoder()
        .ok()?;
    let (width, height) = decoder.dimensions();
    let color = decoder.color_type();
    let original = decoder.original_color_type();
    Some((width, height, color, original))
}

pub(super) fn inspect_png(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: None,
        bit_depth: None,
        has_alpha: None,
        frame_count: Some(1),
        format_detail: "png".to_owned(),
    };
    if let Some((width, height, color, _)) = read_image_header(bytes, ImageFormat::Png) {
        let (model, depth, alpha) = color_type_metadata(color);
        meta.width = Some(width);
        meta.height = Some(height);
        meta.color_model = Some(model.to_owned());
        meta.bit_depth = Some(depth);
        meta.has_alpha = Some(alpha);

        // Bounded scan for APNG `acTL` chunk in the first 4 KiB.
        let head = &bytes[..bytes.len().min(4096)];
        if let Some(pos) = find_subslice(head, b"acTL")
            && let Some(frames) = read_u32_be(head, pos + 4)
            && frames > 0
        {
            meta.frame_count = Some(frames);
        }
    }
    meta
}

pub(super) fn inspect_ppm(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "ppm".to_owned(),
    };
    if let Some((width, height, color, _)) = read_image_header(bytes, ImageFormat::Pnm) {
        let (model, depth, alpha) = color_type_metadata(color);
        meta.width = Some(width);
        meta.height = Some(height);
        meta.color_model = Some(model.to_owned());
        meta.bit_depth = Some(depth);
        meta.has_alpha = Some(alpha);
    }
    meta
}

pub(super) fn inspect_raw_rgba(bytes: &[u8], media_hint: Option<&MediaMetadata>) -> ImageMetadata {
    let (width, height) = media_hint
        .map(|m| (m.width, m.height))
        .unwrap_or((None, None));
    let _ = bytes;
    ImageMetadata {
        width,
        height,
        color_model: Some("RGBA".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(true),
        frame_count: Some(1),
        format_detail: "raw_rgba".to_owned(),
    }
}

pub(super) fn inspect_jpeg(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: None,
        bit_depth: None,
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "jpeg".to_owned(),
    };
    if let Some((width, height, color, original)) = read_image_header(bytes, ImageFormat::Jpeg) {
        let (model, depth) = match original {
            ExtendedColorType::Cmyk8 => ("CMYK", 8),
            _ => match color {
                ColorType::L8 => ("Grayscale", 8),
                ColorType::L16 => ("Grayscale", 16),
                ColorType::Rgb8 => ("YCbCr", 8),
                ColorType::Rgb16 => ("YCbCr", 16),
                other => {
                    let (m, d, _) = color_type_metadata(other);
                    (m, d)
                }
            },
        };
        meta.width = Some(width);
        meta.height = Some(height);
        meta.color_model = Some(model.to_owned());
        meta.bit_depth = Some(depth);
    }
    meta
}

pub(super) fn inspect_webp(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "webp".to_owned(),
    };
    if let Some((width, height, color, _)) = read_image_header(bytes, ImageFormat::WebP) {
        let (model, depth, alpha) = color_type_metadata(color);
        meta.width = Some(width);
        meta.height = Some(height);
        meta.color_model = Some(model.to_owned());
        meta.bit_depth = Some(depth);
        meta.has_alpha = Some(alpha);
    }
    meta
}

pub(super) fn inspect_gif(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("Indexed".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(true),
        frame_count: Some(1),
        format_detail: "gif".to_owned(),
    };
    if let Ok((width, height)) =
        ImageReader::with_format(Cursor::new(bytes), ImageFormat::Gif).into_dimensions()
    {
        meta.width = Some(width);
        meta.height = Some(height);
    }
    meta
}

pub(super) fn inspect_bmp(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: None,
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "bmp".to_owned(),
    };
    if let Some((width, height, color, _)) = read_image_header(bytes, ImageFormat::Bmp) {
        let (model, depth, alpha) = color_type_metadata(color);
        meta.width = Some(width);
        meta.height = Some(height);
        meta.color_model = Some(model.to_owned());
        meta.bit_depth = Some(depth);
        meta.has_alpha = Some(alpha);
    }
    meta
}

pub(super) fn inspect_svg(bytes: &[u8], config: MetadataInspectionConfig) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("Vector".to_owned()),
        bit_depth: None,
        has_alpha: Some(true),
        frame_count: Some(1),
        format_detail: "svg".to_owned(),
    };
    let head_len = bytes.len().min(config.max_embedded_scan_bytes.min(8192));
    if let Ok(text) = std::str::from_utf8(&bytes[..head_len]) {
        meta.width = extract_svg_numeric_attr(text, "width");
        meta.height = extract_svg_numeric_attr(text, "height");
    }
    meta
}

fn extract_svg_numeric_attr(text: &str, name: &str) -> Option<u32> {
    let needle = format!("{name}=\"");
    let pos = text.find(&needle)?;
    let rest = text.get(pos + needle.len()..)?;
    let end = rest.find('"')?;
    let raw = rest[..end].trim().trim_end_matches("px");
    raw.parse::<f32>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v.round() as u32)
}
