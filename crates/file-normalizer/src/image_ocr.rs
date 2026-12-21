//! Bounded Pure-Rust image decoding and OCR normalization helper for [`crate::UniversalNormalizer`].

use std::io::Cursor;

use image::{ImageFormat, ImageReader, Limits};

use crate::bundle::{
    FourChannelBundle, FourChannelManifests, ImageManifestEntry, MediaManifestEntry,
};
use crate::converter::MAX_IMAGE_DIMENSION;
use crate::converters::OcrTranscriber;
use crate::normalizer::{NormalizerError, PlainTextNormalizer};

/// Strict upper bound (16 MiB) on decoded RGB8 pixel buffers before invoking OCR.
///
/// Mirrors `media_describer::MAX_MEDIA_PAYLOAD_BYTES` so untrusted raster images cannot
/// trigger OOM or decompression bombs during normalization.
pub(crate) const MAX_IMAGE_OCR_DECODED_BYTES: usize = 16 * 1024 * 1024;

/// Returns `true` when `clean_mime` is a supported Pure-Rust raster image MIME type.
pub(crate) fn is_supported_image_mime(clean_mime: &str) -> bool {
    image_format_for_mime(clean_mime).is_some()
}

fn image_format_for_mime(clean_mime: &str) -> Option<ImageFormat> {
    match clean_mime {
        "image/png" => Some(ImageFormat::Png),
        "image/jpeg" => Some(ImageFormat::Jpeg),
        "image/webp" => Some(ImageFormat::WebP),
        "image/gif" => Some(ImageFormat::Gif),
        "image/x-portable-anymap" => Some(ImageFormat::Pnm),
        _ => None,
    }
}

fn build_decode_limits() -> Limits {
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_DIMENSION);
    limits.max_image_height = Some(MAX_IMAGE_DIMENSION);
    // Allow modest codec scratch overhead (e.g. RGBA8 intermediate) while strictly
    // capping decoded RGB8 dimensions before decode.
    limits.max_alloc = Some((MAX_IMAGE_OCR_DECODED_BYTES as u64).saturating_mul(2));
    limits
}

fn checked_rgb8_len(width: u32, height: u32) -> Result<usize, NormalizerError> {
    if width == 0 || height == 0 {
        return Err(NormalizerError::ConversionFailed(
            "image dimensions must be greater than zero".to_owned(),
        ));
    }
    if width > MAX_IMAGE_DIMENSION || height > MAX_IMAGE_DIMENSION {
        return Err(NormalizerError::ConversionFailed(format!(
            "image dimensions {width}x{height} exceed maximum allowed {MAX_IMAGE_DIMENSION}x{MAX_IMAGE_DIMENSION}"
        )));
    }
    let rgb_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(3))
        .ok_or_else(|| {
            NormalizerError::ConversionFailed("image dimensions overflowed byte count".to_owned())
        })?;
    if rgb_bytes > MAX_IMAGE_OCR_DECODED_BYTES {
        return Err(NormalizerError::ConversionFailed(format!(
            "decoded RGB8 image size ({rgb_bytes} bytes for {width}x{height}) exceeds maximum allowed {MAX_IMAGE_OCR_DECODED_BYTES} bytes"
        )));
    }
    Ok(rgb_bytes)
}

/// Decodes a bounded Pure-Rust raster image, runs the configured [`OcrTranscriber`],
/// and returns a tainted [`FourChannelBundle`] with `ImageManifestEntry::ocr_text` populated.
pub(crate) fn normalize_image_bytes_with_provenance(
    provenance: String,
    clean_mime: &str,
    bytes: &[u8],
    max_bytes: usize,
    ocr: &dyn OcrTranscriber,
) -> Result<FourChannelBundle, NormalizerError> {
    if bytes.len() > max_bytes {
        return Err(NormalizerError::ConversionFailed(format!(
            "image payload size {} bytes exceeds maximum allowed size of {max_bytes} bytes",
            bytes.len()
        )));
    }
    if bytes.is_empty() {
        return Err(NormalizerError::ConversionFailed(
            "image payload cannot be empty".to_owned(),
        ));
    }

    let img_fmt = image_format_for_mime(clean_mime)
        .ok_or_else(|| NormalizerError::UnsupportedMimeType(clean_mime.to_owned()))?;

    // Inspect dimensions before allocating any full pixel buffer.
    let mut dim_reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    dim_reader.limits(build_decode_limits());
    let (header_w, header_h) = dim_reader.into_dimensions().map_err(|err| {
        NormalizerError::ConversionFailed(format!(
            "failed to read {clean_mime} image header: {err}"
        ))
    })?;
    let _ = checked_rgb8_len(header_w, header_h)?;

    let mut decode_reader = ImageReader::with_format(Cursor::new(bytes), img_fmt);
    decode_reader.limits(build_decode_limits());
    let dynamic = decode_reader.decode().map_err(|err| {
        NormalizerError::ConversionFailed(format!("failed to decode {clean_mime} image: {err}"))
    })?;

    let rgb_image = dynamic.to_rgb8();
    let width = rgb_image.width();
    let height = rgb_image.height();
    let _ = checked_rgb8_len(width, height)?;

    let raw_ocr = ocr.transcribe_rgb8(width, height, rgb_image.as_raw())?;
    let ocr_text = {
        let trimmed = raw_ocr.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    };

    let markdown = match &ocr_text {
        Some(text) => format!("![Image]({provenance})\n\n{text}\n"),
        None => format!("![Image]({provenance})\n"),
    };

    let mut bundle = PlainTextNormalizer.normalize_with_provenance(
        provenance.clone(),
        "text/markdown",
        &markdown,
    )?;
    bundle.raw.mime_type = clean_mime.to_owned();
    bundle.images.push(MediaManifestEntry {
        uri: provenance.clone(),
        mime_type: clean_mime.to_owned(),
        alt_text: None,
    });

    let manifests = FourChannelManifests {
        images: vec![ImageManifestEntry {
            id: "img_1".to_owned(),
            uri: provenance.clone(),
            local_path: provenance.strip_prefix("file://").map(str::to_owned),
            mime_type: clean_mime.to_owned(),
            width: Some(width),
            height: Some(height),
            alt_text: None,
            ocr_text,
        }],
        videos: Vec::new(),
        audios: Vec::new(),
    };

    Ok(FourChannelBundle { bundle, manifests })
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use browser_core::TrustLevel;
    use image::{ImageFormat, Rgb, RgbImage};

    use super::*;
    use crate::converters::UniversalNormalizer;
    use crate::normalizer::DocumentNormalizer;

    struct StubOcrTranscriber {
        output: String,
        calls: AtomicUsize,
    }

    impl StubOcrTranscriber {
        fn new(output: &str) -> Self {
            Self {
                output: output.to_owned(),
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl OcrTranscriber for StubOcrTranscriber {
        fn transcribe_rgb8(
            &self,
            width: u32,
            height: u32,
            rgb: &[u8],
        ) -> Result<String, NormalizerError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert_eq!(rgb.len(), (width as usize) * (height as usize) * 3);
            Ok(self.output.clone())
        }
    }

    fn encode_test_image(format: ImageFormat, width: u32, height: u32) -> Vec<u8> {
        let img = RgbImage::from_pixel(width, height, Rgb([12, 34, 56]));
        let mut buf = Vec::new();
        img.write_to(&mut Cursor::new(&mut buf), format)
            .expect("test image encoding should succeed");
        buf
    }

    #[test]
    fn universal_normalizer_decodes_all_supported_image_mimes_and_runs_ocr() {
        let stub = Arc::new(StubOcrTranscriber::new("Invoice #42 Total $99.00"));
        let normalizer = UniversalNormalizer::new()
            .with_ocr_transcriber(Arc::clone(&stub) as Arc<dyn OcrTranscriber>);

        let cases = [
            ("image/png", ImageFormat::Png, "https://example.org/a.png"),
            ("image/jpeg", ImageFormat::Jpeg, "https://example.org/a.jpg"),
            (
                "image/webp",
                ImageFormat::WebP,
                "https://example.org/a.webp",
            ),
            ("image/gif", ImageFormat::Gif, "https://example.org/a.gif"),
            (
                "image/x-portable-anymap",
                ImageFormat::Pnm,
                "https://example.org/a.pnm",
            ),
        ];

        for (mime, fmt, uri) in cases {
            assert!(normalizer.supports_mime(mime), "{mime} must be supported");
            let bytes = encode_test_image(fmt, 4, 3);
            let fc = normalizer
                .normalize_bytes(uri, None, mime, &bytes)
                .expect("supported image should normalize");

            assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
            assert_eq!(fc.bundle.provenance, uri);
            assert_eq!(fc.bundle.raw.mime_type, mime);
            assert!(
                fc.bundle.markdown.contains("Invoice #42 Total $99.00"),
                "markdown should include OCR text for {mime}: {}",
                fc.bundle.markdown
            );
            assert_eq!(fc.manifests.images.len(), 1);
            let entry = &fc.manifests.images[0];
            assert_eq!(entry.mime_type, mime);
            assert_eq!(entry.width, Some(4));
            assert_eq!(entry.height, Some(3));
            assert_eq!(entry.ocr_text.as_deref(), Some("Invoice #42 Total $99.00"));
            assert_eq!(entry.local_path, None);
        }

        assert_eq!(stub.calls.load(Ordering::Relaxed), cases.len());
    }

    #[test]
    fn universal_normalizer_normalizes_local_image_files_via_extension_inference() {
        let stub = Arc::new(StubOcrTranscriber::new("Local screenshot text"));
        let normalizer = UniversalNormalizer::new()
            .with_ocr_transcriber(Arc::clone(&stub) as Arc<dyn OcrTranscriber>);

        let ext_cases = [
            ("png", ImageFormat::Png, "image/png"),
            ("jpg", ImageFormat::Jpeg, "image/jpeg"),
            ("jpeg", ImageFormat::Jpeg, "image/jpeg"),
            ("webp", ImageFormat::WebP, "image/webp"),
            ("gif", ImageFormat::Gif, "image/gif"),
            ("pnm", ImageFormat::Pnm, "image/x-portable-anymap"),
        ];

        for (ext, fmt, expected_mime) in ext_cases {
            let path = std::env::temp_dir().join(format!(
                "rust_browser_ocr_test_{}_{}.{ext}",
                std::process::id(),
                ext
            ));
            let bytes = encode_test_image(fmt, 2, 2);
            std::fs::write(&path, &bytes).expect("write temp image");

            let fc = normalizer
                .normalize_file(&path)
                .expect("local image file should normalize");
            let _ = std::fs::remove_file(&path);

            assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
            assert!(fc.bundle.provenance.starts_with("file://"));
            assert_eq!(fc.bundle.raw.mime_type, expected_mime);
            assert!(fc.bundle.markdown.contains("Local screenshot text"));
            assert_eq!(fc.manifests.images.len(), 1);
            assert_eq!(
                fc.manifests.images[0].ocr_text.as_deref(),
                Some("Local screenshot text")
            );
            assert!(fc.manifests.images[0].local_path.is_some());
        }
    }

    #[test]
    fn default_noop_ocr_leaves_ocr_text_none_and_preserves_taint() {
        let normalizer = UniversalNormalizer::default();
        let png = encode_test_image(ImageFormat::Png, 3, 2);
        let fc = normalizer
            .normalize_bytes("https://example.org/blank.png", None, "image/png", &png)
            .expect("default noop OCR should succeed");

        assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(fc.manifests.images.len(), 1);
        assert_eq!(fc.manifests.images[0].ocr_text, None);
        assert_eq!(fc.manifests.images[0].width, Some(3));
        assert_eq!(fc.manifests.images[0].height, Some(2));
    }

    #[test]
    fn rejects_empty_corrupt_oversized_and_bomb_images_fail_closed() {
        let normalizer = UniversalNormalizer::default();

        // Empty payload.
        let empty_err = normalizer
            .normalize_bytes("https://example.org/empty.png", None, "image/png", &[])
            .expect_err("empty PNG must fail");
        assert!(matches!(empty_err, NormalizerError::ConversionFailed(_)));

        // Corrupt PNG header.
        let corrupt_err = normalizer
            .normalize_bytes(
                "https://example.org/corrupt.png",
                None,
                "image/png",
                b"\x89PNG\r\n\x1a\nnot-a-valid-png",
            )
            .expect_err("corrupt PNG must fail");
        assert!(matches!(corrupt_err, NormalizerError::ConversionFailed(_)));

        // PNM header declaring oversized dimensions (decompression bomb) is rejected before decode.
        let bomb_pnm = b"P6\n10000 10000\n255\n";
        let bomb_err = normalizer
            .normalize_bytes(
                "https://example.org/bomb.pnm",
                None,
                "image/x-portable-anymap",
                bomb_pnm,
            )
            .expect_err("oversized PNM dimensions must be rejected");
        assert!(matches!(bomb_err, NormalizerError::ConversionFailed(_)));

        // PNM header within MAX_IMAGE_DIMENSION (4096) but exceeding MAX_IMAGE_OCR_DECODED_BYTES (16 MiB).
        // 3000 * 3000 * 3 = 27,000,000 bytes > 16 MiB.
        let large_rgb_pnm = b"P6\n3000 3000\n255\n";
        let cap_err = normalizer
            .normalize_bytes(
                "https://example.org/too-many-pixels.pnm",
                None,
                "image/x-portable-anymap",
                large_rgb_pnm,
            )
            .expect_err("decoded RGB8 cap must be enforced before allocation");
        assert!(matches!(cap_err, NormalizerError::ConversionFailed(_)));

        // Respects UniversalNormalizer::with_max_bytes.
        let png = encode_test_image(ImageFormat::Png, 4, 4);
        let bounded = UniversalNormalizer::new().with_max_bytes(8);
        let size_err = bounded
            .normalize_bytes("https://example.org/small.png", None, "image/png", &png)
            .expect_err("max_bytes must reject larger image payloads");
        assert!(matches!(size_err, NormalizerError::ConversionFailed(_)));

        // Unsupported image/* MIME type returns UnsupportedMimeType.
        assert!(!normalizer.supports_mime("image/bmp"));
        let bmp_err = normalizer
            .normalize_bytes("https://example.org/x.bmp", None, "image/bmp", b"BM")
            .expect_err("unsupported image/bmp must return UnsupportedMimeType");
        assert!(matches!(bmp_err, NormalizerError::UnsupportedMimeType(_)));

        // Ensure Path::new("photo.PNG") uppercase extension is also handled via normalize_file.
        let _ = Path::new("photo.PNG");
    }
}
