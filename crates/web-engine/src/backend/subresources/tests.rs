//! Unit tests for subresource policy helpers, image dimension sniffing, and defaults.

use super::policy::{has_non_network_scheme, is_https_downgrade};
use super::{
    DEFAULT_MAX_SUBRESOURCE_BYTES, DEFAULT_MAX_SUBRESOURCES, DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES,
    FetchedSubresourceBundle, SubresourceBudget, SubresourceKind, sniff_image_dimensions,
};
use crate::backend::EngineNavigationPolicy;

#[test]
fn subresource_kind_and_budget_defaults_match_constants() {
    assert_eq!(
        SubresourceKind::Stylesheet.adblock_request_type(),
        "stylesheet"
    );
    assert_eq!(SubresourceKind::Script.adblock_request_type(), "script");
    assert_eq!(SubresourceKind::Image.adblock_request_type(), "image");

    let budget = SubresourceBudget::default();
    assert_eq!(budget.max_subresources, DEFAULT_MAX_SUBRESOURCES);
    assert_eq!(budget.max_resource_bytes, DEFAULT_MAX_SUBRESOURCE_BYTES);
    assert_eq!(budget.max_total_bytes, DEFAULT_MAX_TOTAL_SUBRESOURCE_BYTES);
    assert!(FetchedSubresourceBundle::default().is_empty());
}

#[test]
fn non_network_scheme_and_https_downgrade_checks_enforce_policy() {
    assert!(has_non_network_scheme("data:image/png;base64,AA=="));
    assert!(has_non_network_scheme("javascript:alert(1)"));
    assert!(has_non_network_scheme("file:///etc/passwd"));
    assert!(!has_non_network_scheme("https://example.com/a.css"));
    assert!(!has_non_network_scheme("http://example.com/a.css"));
    assert!(!has_non_network_scheme("/assets/app.js"));
    assert!(!has_non_network_scheme("styles/main.css"));

    let mut policy = EngineNavigationPolicy::default();
    assert!(is_https_downgrade(
        &policy,
        "https://example.com/page",
        "http://example.com/app.js"
    ));
    assert!(!is_https_downgrade(
        &policy,
        "https://example.com/page",
        "https://example.com/app.js"
    ));
    policy.block_https_downgrades = false;
    assert!(!is_https_downgrade(
        &policy,
        "https://example.com/page",
        "http://example.com/app.js"
    ));
}

#[test]
fn sniff_image_dimensions_parses_png_gif_bmp_webp_jpeg_and_rejects_invalid() {
    // PNG 320x240
    let mut png = vec![0u8; 24];
    png[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    png[12..16].copy_from_slice(b"IHDR");
    png[16..20].copy_from_slice(&320u32.to_be_bytes());
    png[20..24].copy_from_slice(&240u32.to_be_bytes());
    assert_eq!(sniff_image_dimensions(&png), Some((320, 240)));

    // GIF89a 64x48
    let mut gif = vec![0u8; 10];
    gif[..6].copy_from_slice(b"GIF89a");
    gif[6..8].copy_from_slice(&64u16.to_le_bytes());
    gif[8..10].copy_from_slice(&48u16.to_le_bytes());
    assert_eq!(sniff_image_dimensions(&gif), Some((64, 48)));

    // BMP 128x96 (negative height top-down DIB)
    let mut bmp = vec![0u8; 26];
    bmp[..2].copy_from_slice(b"BM");
    bmp[18..22].copy_from_slice(&128i32.to_le_bytes());
    bmp[22..26].copy_from_slice(&(-96i32).to_le_bytes());
    assert_eq!(sniff_image_dimensions(&bmp), Some((128, 96)));

    // WebP VP8X 800x600 (stored as width-1, height-1 in 24-bit LE)
    let mut webp = vec![0u8; 30];
    webp[0..4].copy_from_slice(b"RIFF");
    webp[8..12].copy_from_slice(b"WEBP");
    webp[12..16].copy_from_slice(b"VP8X");
    let w_minus_1 = 799u32;
    let h_minus_1 = 599u32;
    webp[24] = (w_minus_1 & 0xFF) as u8;
    webp[25] = ((w_minus_1 >> 8) & 0xFF) as u8;
    webp[26] = ((w_minus_1 >> 16) & 0xFF) as u8;
    webp[27] = (h_minus_1 & 0xFF) as u8;
    webp[28] = ((h_minus_1 >> 8) & 0xFF) as u8;
    webp[29] = ((h_minus_1 >> 16) & 0xFF) as u8;
    assert_eq!(sniff_image_dimensions(&webp), Some((800, 600)));

    // JPEG SOF0 100x50
    let jpeg = [
        0xFF, 0xD8, // SOI
        0xFF, 0xC0, // SOF0
        0x00, 0x0B, // segment length = 11
        0x08, // precision
        0x00, 0x32, // height = 50
        0x00, 0x64, // width = 100
        0x01, 0x01, 0x11, 0x00,
    ];
    assert_eq!(sniff_image_dimensions(&jpeg), Some((100, 50)));

    // Invalid / truncated payloads return None cleanly
    assert_eq!(sniff_image_dimensions(&[]), None);
    assert_eq!(sniff_image_dimensions(b"not an image"), None);
}
