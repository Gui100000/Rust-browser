#![forbid(unsafe_code)]
//! Cross-crate PNG codec round-trip, DEFLATE block type (`BTYPE=00`/`01`/`10`), and
//! decompression-bomb rejection tests between `web-engine` and `file-normalizer`.

use file_normalizer::{
    BidirectionalFormatConverter, ConversionError, ConversionLimits, ConversionRequest, MediaFormat,
};
use web_engine::{
    CaptureDeviceProfile, CpuSoftwareRenderer, GranularScreenshotRequest, LayoutViewport,
    PureRustWebEngine, ScreenshotRenderer, WebEngineBackend,
};

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

fn png_crc32(chunk_type: &[u8; 4], data: &[u8]) -> u32 {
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

fn build_png(width: u32, height: u32, idat: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;

    for (chunk_type, payload) in [(b"IHDR", ihdr.as_slice()), (b"IDAT", idat), (b"IEND", &[])] {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(payload);
        out.extend_from_slice(&png_crc32(chunk_type, payload).to_be_bytes());
    }
    out
}

#[test]
fn file_normalizer_decodes_compressed_web_engine_and_granular_pngs_losslessly() {
    let mut engine = PureRustWebEngine::new();
    engine.set_viewport(320, 180);
    engine.load_html(
        "https://example.org/roundtrip",
        r#"<html><body>
            <header style="width: 320px; height: 32px;"><a href="/nav">Nav</a></header>
            <main style="width: 300px; height: 140px;">
                <h1>Cross-Crate Codec</h1>
                <button style="width: 110px; height: 34px;">Submit</button>
            </main>
        </body></html>"#,
    );

    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(320, 180);
    let rendered = CpuSoftwareRenderer::new()
        .render_png(
            &graph,
            Some(&som),
            LayoutViewport::from_dimensions(320, 180),
        )
        .expect("web-engine render_png");

    let converter = BidirectionalFormatConverter::new();

    // 1. Decode CpuSoftwareRenderer::render_png output -> RawRgba -> Png -> RawRgba and verify exact RGBA8 pixels.
    let decoded = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            rendered.png_bytes.clone(),
        ))
        .expect("file-normalizer must decode compressed web-engine PNG");
    assert_eq!(decoded.metadata.width, Some(320));
    assert_eq!(decoded.metadata.height, Some(180));
    assert_eq!(decoded.output_bytes.len(), 320 * 180 * 4);

    let mut reencode_req = ConversionRequest::new(
        MediaFormat::RawRgba,
        MediaFormat::Png,
        decoded.output_bytes.clone(),
    );
    reencode_req.metadata.width = Some(320);
    reencode_req.metadata.height = Some(180);
    let reencoded = converter
        .convert(&reencode_req)
        .expect("RawRgba -> Png re-encode");
    let redecoded = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            reencoded.output_bytes,
        ))
        .expect("re-encoded Png -> RawRgba");
    assert_eq!(
        redecoded.output_bytes, decoded.output_bytes,
        "exact RGBA8 pixels must survive compressed PNG round-trip"
    );

    // 2. Decode capture_granular_screenshot output back into exact RGBA8 pixels.
    let granular = engine
        .capture_granular_screenshot(
            &GranularScreenshotRequest::for_device(CaptureDeviceProfile::Phone)
                .with_dimensions(200, 300)
                .with_set_of_mark(true),
        )
        .expect("granular screenshot");
    let granular_rgba = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            granular.png_bytes,
        ))
        .expect("file-normalizer must decode granular PNG");
    assert_eq!(granular_rgba.metadata.width, Some(granular.width));
    assert_eq!(granular_rgba.metadata.height, Some(granular.height));
    assert_eq!(
        granular_rgba.output_bytes.len(),
        (granular.width as usize) * (granular.height as usize) * 4
    );
}

#[test]
fn file_normalizer_decodes_stored_and_compressed_zlib_streams_and_rejects_decompression_bombs() {
    let converter = BidirectionalFormatConverter::new();

    // 1. BTYPE=00 (uncompressed stored zlib stream, level 0)
    let width = 4u32;
    let height = 2u32;
    let mut expected_rgba = Vec::with_capacity((width * height * 4) as usize);
    let mut scanlines = Vec::with_capacity((height as usize) * (1 + (width as usize) * 4));
    for y in 0..height {
        scanlines.push(0u8); // Filter None
        for x in 0..width {
            let px = [(x * 40) as u8, (y * 90) as u8, ((x + y) * 30) as u8, 255];
            expected_rgba.extend_from_slice(&px);
            scanlines.extend_from_slice(&px);
        }
    }

    for level in [0u8, 1u8, 6u8] {
        let zlib = miniz_oxide::deflate::compress_to_vec_zlib(&scanlines, level);
        let png = build_png(width, height, &zlib);
        let decoded = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Png,
                MediaFormat::RawRgba,
                png,
            ))
            .expect("must decode stored, fast, and dynamic-Huffman zlib PNGs");
        assert_eq!(decoded.output_bytes, expected_rgba);
    }

    // 2. Decompression bomb: 2x2 PNG header (expects 18 bytes) whose IDAT inflates to 1 MiB.
    let bomb_payload = vec![0u8; 1024 * 1024];
    let bomb_zlib = miniz_oxide::deflate::compress_to_vec_zlib(&bomb_payload, 6);
    assert!(
        bomb_zlib.len() < 4096,
        "bomb payload should compress tightly"
    );
    let bomb_png = build_png(2, 2, &bomb_zlib);

    let strict_converter = BidirectionalFormatConverter::with_limits(ConversionLimits::default());
    let err = strict_converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            bomb_png,
        ))
        .expect_err("decompression bomb must be rejected");
    assert!(
        matches!(err, ConversionError::OutputTooLarge { max: 18, .. }),
        "expected OutputTooLarge bounded by expected_scanlines (18), got {err:?}"
    );
}
