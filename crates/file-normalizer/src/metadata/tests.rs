use std::io::{Cursor, Write};

use browser_core::TrustLevel;
use image::{ImageFormat, RgbImage, RgbaImage};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

use crate::converter::{
    BidirectionalFormatConverter, ConversionLimits, ConversionRequest, ExtractedMediaFrame,
    MediaFormat, MediaMetadata, encode_avi_png_for_internal, encode_pfs1_for_internal,
    encode_rgba_png_for_internal, encode_wav_pcm,
};

use super::{FileMetadataInspector, MediaProperties, MetadataInspectionConfig, sha256_hex};

fn build_png_with_text_chunks(extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
    let rgba = vec![
        10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255,
    ];
    let base = encode_rgba_png_for_internal(2, 2, &rgba, ConversionLimits::default())
        .expect("base png encode");
    // Insert extra chunks right before the 12-byte IEND chunk at the end.
    let iend_start = base.len() - 12;
    let mut out = Vec::with_capacity(base.len() + 128);
    out.extend_from_slice(&base[..iend_start]);
    for (chunk_type, data) in extra_chunks {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(*chunk_type);
        out.extend_from_slice(data);
        out.extend_from_slice(&0u32.to_be_bytes()); // CRC not required for metadata scan
    }
    out.extend_from_slice(&base[iend_start..]);
    out
}

#[test]
fn sha256_matches_nist_test_vectors() {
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
}

#[test]
fn inspects_png_with_embedded_text_itxt_bidi_stripping_and_redaction() {
    let mut itxt_payload = Vec::new();
    itxt_payload.extend_from_slice(b"Comment\0");
    itxt_payload.push(0); // uncompressed
    itxt_payload.push(0); // method
    itxt_payload.extend_from_slice(b"en\0");
    itxt_payload.extend_from_slice(b"\0");
    itxt_payload.extend_from_slice(
        "Hello \u{202E}World\u{200B} https://example.org/cb?access_token=gho_topsecret&ok=1"
            .as_bytes(),
    );

    let png = build_png_with_text_chunks(&[
        (b"tEXt", b"Author\0Alice\x07"),
        (b"tEXt", b"api_key\0sk_live_supersecret123"),
        (b"iTXt", &itxt_payload),
    ]);

    let inspector = FileMetadataInspector::new();
    let report = inspector.inspect(
        &png,
        Some("shot.png"),
        TrustLevel::UntrustedWebContent,
        "capture:test",
    );

    assert_eq!(report.detected_format, Some(MediaFormat::Png));
    assert_eq!(report.canonical_extension, "png");
    assert_eq!(report.mime_type, "image/png");
    assert!(!report.extension_mismatch);
    assert_eq!(report.byte_size, png.len());
    assert_eq!(report.sha256_hex, sha256_hex(&png));
    assert_eq!(report.trust, TrustLevel::UntrustedWebContent);

    match &report.properties {
        MediaProperties::Image(img) => {
            assert_eq!(img.width, Some(2));
            assert_eq!(img.height, Some(2));
            assert_eq!(img.color_model.as_deref(), Some("RGBA"));
            assert_eq!(img.bit_depth, Some(8));
            assert_eq!(img.has_alpha, Some(true));
            assert_eq!(img.frame_count, Some(1));
        }
        other => panic!("expected Image properties, got {other:?}"),
    }

    assert_eq!(report.embedded_metadata.len(), 3);
    assert_eq!(report.embedded_metadata[0].key, "Author");
    assert_eq!(report.embedded_metadata[0].value, "Alice");
    assert!(!report.embedded_metadata[0].redacted);

    assert_eq!(report.embedded_metadata[1].key, "api_key");
    assert_eq!(report.embedded_metadata[1].value, "[REDACTED]");
    assert!(report.embedded_metadata[1].redacted);

    assert_eq!(report.embedded_metadata[2].key, "Comment");
    assert!(!report.embedded_metadata[2].value.contains('\u{202E}'));
    assert!(!report.embedded_metadata[2].value.contains('\u{200B}'));
    assert!(!report.embedded_metadata[2].value.contains("gho_topsecret"));
    assert!(
        report.embedded_metadata[2]
            .value
            .contains("access_token=[REDACTED]")
    );
    assert!(report.embedded_metadata[2].redacted);
}

#[test]
fn detects_extension_spoofing_and_allows_legitimate_aliases() {
    let rgba = vec![0u8; 4 * 4 * 4];
    let png = encode_rgba_png_for_internal(4, 4, &rgba, ConversionLimits::default()).expect("png");
    let inspector = FileMetadataInspector::new();

    // PNG bytes masquerading as .txt -> spoofing detected!
    let spoofed = inspector.inspect(
        &png,
        Some("invoice.txt"),
        TrustLevel::UntrustedWebContent,
        "web",
    );
    assert_eq!(spoofed.detected_format, Some(MediaFormat::Png));
    assert_eq!(
        spoofed.filename_extension_format,
        Some(MediaFormat::PlainText)
    );
    assert!(spoofed.extension_mismatch);
    assert!(!spoofed.warnings.is_empty());

    // JPEG header with .jpg extension -> legitimate alias (no mismatch).
    let mut jpeg = Vec::new();
    RgbImage::new(32, 16)
        .write_to(&mut Cursor::new(&mut jpeg), ImageFormat::Jpeg)
        .expect("jpeg encode");
    let jpg_report = inspector.inspect(&jpeg, Some("photo.jpg"), TrustLevel::UserDirect, "local");
    assert!(!jpg_report.extension_mismatch);
    assert_eq!(jpg_report.mime_type, "image/jpeg");
    match jpg_report.properties {
        MediaProperties::Image(img) => {
            assert_eq!(img.width, Some(32));
            assert_eq!(img.height, Some(16));
            assert_eq!(img.color_model.as_deref(), Some("YCbCr"));
            assert_eq!(img.bit_depth, Some(8));
        }
        other => panic!("expected JPEG image properties, got {other:?}"),
    }
}

#[test]
fn inspects_image_headers_ppm_webp_gif_bmp_svg_and_raw_rgba() {
    let inspector = FileMetadataInspector::new();

    // PPM
    let ppm = b"P6\n3 2\n255\n0123456789abcdefgh";
    let ppm_rep = inspector.inspect(ppm, Some("img.ppm"), TrustLevel::UserDirect, "test");
    assert!(matches!(
        ppm_rep.properties,
        MediaProperties::Image(ref i) if i.width == Some(3) && i.height == Some(2) && i.has_alpha == Some(false)
    ));

    // WebP (100x50 with alpha)
    let mut webp = Vec::new();
    RgbaImage::new(100, 50)
        .write_to(&mut Cursor::new(&mut webp), ImageFormat::WebP)
        .expect("webp encode");
    let webp_rep = inspector.inspect(&webp, Some("a.webp"), TrustLevel::UserDirect, "test");
    assert!(matches!(
        webp_rep.properties,
        MediaProperties::Image(ref i) if i.width == Some(100) && i.height == Some(50) && i.has_alpha == Some(true)
    ));

    // GIF89a (64x32)
    let mut gif = Vec::new();
    RgbaImage::new(64, 32)
        .write_to(&mut Cursor::new(&mut gif), ImageFormat::Gif)
        .expect("gif encode");
    let gif_rep = inspector.inspect(&gif, Some("a.gif"), TrustLevel::UserDirect, "test");
    assert!(matches!(
        gif_rep.properties,
        MediaProperties::Image(ref i)
            if i.width == Some(64)
                && i.height == Some(32)
                && i.color_model.as_deref() == Some("Indexed")
                && i.bit_depth == Some(8)
                && i.has_alpha == Some(true)
    ));

    // BMP (16x8, 32bpp RGBA)
    let mut bmp = Vec::new();
    RgbaImage::new(16, 8)
        .write_to(&mut Cursor::new(&mut bmp), ImageFormat::Bmp)
        .expect("bmp encode");
    let bmp_rep = inspector.inspect(&bmp, Some("a.bmp"), TrustLevel::UserDirect, "test");
    assert!(matches!(
        bmp_rep.properties,
        MediaProperties::Image(ref i)
            if i.width == Some(16)
                && i.height == Some(8)
                && i.has_alpha == Some(true)
                && i.color_model.as_deref() == Some("RGBA")
    ));

    // SVG
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" width="120px" height="80px"></svg>"#;
    let svg_rep = inspector.inspect(svg, Some("icon.svg"), TrustLevel::UserDirect, "test");
    assert!(matches!(
        svg_rep.properties,
        MediaProperties::Image(ref i) if i.width == Some(120) && i.height == Some(80) && i.color_model.as_deref() == Some("Vector")
    ));

    // RawRgba with media_hint
    let hint = MediaMetadata {
        width: Some(2),
        height: Some(2),
        ..MediaMetadata::default()
    };
    let raw_rep = inspector.inspect_with_format(
        &[0u8; 16],
        Some(&MediaFormat::RawRgba),
        Some("frame.rgba"),
        Some(&hint),
        TrustLevel::UserDirect,
        "test",
    );
    assert!(matches!(
        raw_rep.properties,
        MediaProperties::Image(ref i) if i.width == Some(2) && i.height == Some(2) && i.format_detail == "raw_rgba"
    ));
}

#[test]
fn inspects_video_audio_documents_and_archives() {
    let inspector = FileMetadataInspector::new();
    let png =
        encode_rgba_png_for_internal(4, 4, &[255u8; 64], ConversionLimits::default()).expect("png");
    let frame = ExtractedMediaFrame {
        timestamp_ms: 0,
        duration_ms: 100,
        semantic_root_hash: 0,
        pixel_hash: 0,
        width: 4,
        height: 4,
        som_marker_count: 0,
        png_bytes: png,
    };

    // AVI MPNG (10 fps, 5 frames -> 500ms)
    let frames = vec![frame.clone(); 5];
    let avi =
        encode_avi_png_for_internal(4, 4, 10, &frames, ConversionLimits::default()).expect("avi");
    let avi_rep = inspector.inspect(&avi, Some("clip.avi"), TrustLevel::UserDirect, "rec");
    assert!(matches!(
        avi_rep.properties,
        MediaProperties::Video(ref v)
            if v.width == Some(4)
                && v.height == Some(4)
                && v.fps == Some(10)
                && v.frame_count == Some(5)
                && v.estimated_duration_ms == Some(500)
    ));

    // PFS1 (20 fps, 10 frames -> 500ms)
    let pfs_frames = vec![frame; 10];
    let pfs = encode_pfs1_for_internal(4, 4, 20, 0, &pfs_frames, ConversionLimits::default())
        .expect("pfs1");
    let pfs_rep = inspector.inspect(&pfs, Some("clip.pfs1"), TrustLevel::UserDirect, "rec");
    assert!(matches!(
        pfs_rep.properties,
        MediaProperties::Video(ref v)
            if v.fps == Some(20) && v.frame_count == Some(10) && v.estimated_duration_ms == Some(500)
    ));

    // WAV PCM (16kHz mono 16-bit, 0.5 sec = 16000 bytes)
    let wav = encode_wav_pcm(
        16_000,
        1,
        16,
        &vec![0u8; 16_000],
        ConversionLimits::default(),
    )
    .expect("wav");
    let wav_rep = inspector.inspect(&wav, Some("tone.wav"), TrustLevel::UserDirect, "audio");
    assert!(matches!(
        wav_rep.properties,
        MediaProperties::Audio(ref a)
            if a.sample_rate == Some(16_000)
                && a.channels == Some(1)
                && a.bits_per_sample == Some(16)
                && a.estimated_duration_ms == Some(500)
    ));

    // HTML with <title> and <meta>
    let html = br#"<!DOCTYPE html><html><head><title>Test Page</title><meta name="description" content="Pure Rust Browser"><meta name="auth_token" content="secret_val"></head><body>Hi</body></html>"#;
    let html_rep = inspector.inspect(
        html,
        Some("page.html"),
        TrustLevel::UntrustedWebContent,
        "web",
    );
    assert!(matches!(
        html_rep.properties,
        MediaProperties::Document(ref d) if d.is_valid_utf8 && d.format_detail == "html"
    ));
    assert!(
        html_rep
            .embedded_metadata
            .iter()
            .any(|e| e.key == "title" && e.value == "Test Page")
    );
    assert!(
        html_rep
            .embedded_metadata
            .iter()
            .any(|e| e.key == "auth_token" && e.value == "[REDACTED]" && e.redacted)
    );

    // PDF with /Info and /Type /Page
    let pdf = b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj\n2 0 obj << /Type /Page >> endobj\n3 0 obj << /Title (Quarterly Report) /Author (Jane Doe) >> endobj\n%%EOF";
    let pdf_rep = inspector.inspect(pdf, Some("doc.pdf"), TrustLevel::UntrustedWebContent, "web");
    assert!(matches!(
        pdf_rep.properties,
        MediaProperties::Document(ref d) if d.estimated_pages == Some(2) && d.format_detail == "pdf"
    ));
    assert!(
        pdf_rep
            .embedded_metadata
            .iter()
            .any(|e| e.key == "Title" && e.value == "Quarterly Report")
    );

    // Valid minimal ZIP archive with EOCD and central directory
    let mut zip_buf = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut zip_buf));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("a.txt", opts).expect("start zip entry");
        writer.write_all(&[b'x'; 128]).expect("write zip entry");
        writer.finish().expect("finish zip archive");
    }
    let zip_rep = inspector.inspect(
        &zip_buf,
        Some("archive.zip"),
        TrustLevel::UserDirect,
        "local",
    );
    assert!(
        zip_rep.warnings.is_empty(),
        "unexpected warnings: {:?}",
        zip_rep.warnings
    );
    assert!(matches!(
        zip_rep.properties,
        MediaProperties::Archive(ref a) if a.entry_count == Some(1) && a.estimated_uncompressed_bytes == Some(128)
    ));
}

#[test]
fn enforces_anti_dos_entry_and_length_caps() {
    let mut chunks = Vec::new();
    let long_val = format!("Key\0{}", "A".repeat(200));
    for _ in 0..10 {
        chunks.push((b"tEXt", long_val.as_bytes()));
    }
    let png = build_png_with_text_chunks(&chunks);

    let cfg = MetadataInspectionConfig {
        max_embedded_entries: 3,
        max_key_len: 16,
        max_value_len: 32,
        ..MetadataInspectionConfig::default()
    };
    let report = FileMetadataInspector::with_config(cfg).inspect(
        &png,
        Some("many.png"),
        TrustLevel::UntrustedWebContent,
        "test",
    );

    assert_eq!(report.embedded_metadata.len(), 3);
    assert!(report.embedded_truncated);
    assert!(report.embedded_metadata.iter().all(|e| e.value.len() <= 32));
}

#[test]
fn converter_convenience_helpers_attach_metadata_report() {
    let converter = BidirectionalFormatConverter::new();
    let md = b"# Hello\n\nWorld\n".to_vec();
    let req = ConversionRequest::new(MediaFormat::Markdown, MediaFormat::Html, md);
    let (res, report) = converter
        .convert_with_metadata(&req)
        .expect("convert_with_metadata succeeds");

    assert_eq!(report.detected_format, Some(MediaFormat::Html));
    assert_eq!(report.byte_size, res.output_bytes.len());
    assert_eq!(report.trust, TrustLevel::UntrustedWebContent);

    let direct = converter.inspect_metadata(
        &res.output_bytes,
        Some("out.html"),
        TrustLevel::UserDirect,
        "direct",
    );
    assert_eq!(direct.sha256_hex, report.sha256_hex);
}

#[test]
fn inspects_native_image_and_audio_magic_bytes_without_external_drift() {
    let inspector = FileMetadataInspector::new();

    // JPEG magic bytes with `.jpg` filename -> native MediaFormat::Jpeg and no mismatch.
    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x10, 0x00, 0x20, 0x03, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    let jpg_rep = inspector.inspect(&jpeg, Some("photo.jpg"), TrustLevel::UserDirect, "local");
    assert_eq!(jpg_rep.detected_format, Some(MediaFormat::Jpeg));
    assert_eq!(
        jpg_rep.filename_extension_format,
        Some(MediaFormat::ExternalMedia("jpg".to_owned()))
    );
    assert!(!jpg_rep.extension_mismatch);
    assert_eq!(jpg_rep.mime_type, "image/jpeg");

    // WebP magic bytes -> native MediaFormat::Webp.
    let webp =
        b"RIFF\x16\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x03\x00\x00";
    let webp_rep = inspector.inspect(webp, Some("shot.webp"), TrustLevel::UserDirect, "local");
    assert_eq!(webp_rep.detected_format, Some(MediaFormat::Webp));
    assert!(!webp_rep.extension_mismatch);
    assert_eq!(webp_rep.mime_type, "image/webp");

    // GIF89a magic bytes -> native MediaFormat::Gif.
    let gif = b"GIF89a\x04\x00\x04\x00";
    let gif_rep = inspector.inspect(gif, Some("anim.gif"), TrustLevel::UserDirect, "local");
    assert_eq!(gif_rep.detected_format, Some(MediaFormat::Gif));
    assert!(!gif_rep.extension_mismatch);
    assert_eq!(gif_rep.mime_type, "image/gif");

    // FLAC magic bytes -> native MediaFormat::Flac.
    let flac = b"fLaC\x80\x00\x00\x22";
    let flac_rep = inspector.inspect(flac, Some("track.flac"), TrustLevel::UserDirect, "local");
    assert_eq!(flac_rep.detected_format, Some(MediaFormat::Flac));
    assert!(!flac_rep.extension_mismatch);
    assert_eq!(flac_rep.mime_type, "audio/flac");

    // OGG magic bytes -> native MediaFormat::Ogg.
    let ogg = b"OggS\x00\x02";
    let ogg_rep = inspector.inspect(ogg, Some("voice.ogg"), TrustLevel::UserDirect, "local");
    assert_eq!(ogg_rep.detected_format, Some(MediaFormat::Ogg));
    assert!(!ogg_rep.extension_mismatch);
    assert_eq!(ogg_rep.mime_type, "audio/ogg");

    // MP3 ID3 and raw MPEG sync frame -> native MediaFormat::Mp3.
    let mp3_id3 = b"ID3\x03\x00\x00\x00\x00\x00\x00";
    let mp3_rep = inspector.inspect(mp3_id3, Some("song.mp3"), TrustLevel::UserDirect, "local");
    assert_eq!(mp3_rep.detected_format, Some(MediaFormat::Mp3));
    assert!(!mp3_rep.extension_mismatch);
    assert_eq!(mp3_rep.mime_type, "audio/mpeg");

    let mp3_sync = [0xFF, 0xFB, 0x90, 0x00];
    let mp3_sync_rep = inspector.inspect(
        &mp3_sync,
        Some("frame.mp3"),
        TrustLevel::UserDirect,
        "local",
    );
    assert_eq!(mp3_sync_rep.detected_format, Some(MediaFormat::Mp3));
    assert!(!mp3_sync_rep.extension_mismatch);

    // AAC ADTS sync frame -> native MediaFormat::Aac.
    let aac = [0xFF, 0xF1, 0x50, 0x40, 0x01, 0xDF, 0xFC];
    let aac_rep = inspector.inspect(&aac, Some("clip.aac"), TrustLevel::UserDirect, "local");
    assert_eq!(aac_rep.detected_format, Some(MediaFormat::Aac));
    assert!(!aac_rep.extension_mismatch);
    assert_eq!(aac_rep.mime_type, "audio/aac");
}

#[test]
fn zip_inspection_rejects_payload_embedded_central_directory_spoofing() {
    let mut spoof_payload = Vec::new();
    // Embed 3 fake PK\x01\x02 central directory headers with huge spoofed uncompressed sizes
    // and a fake PK\x03\x04 local header inside a legitimate stored entry's payload bytes.
    for _ in 0..3 {
        let mut fake_cd = vec![0u8; 46];
        fake_cd[0..4].copy_from_slice(b"PK\x01\x02");
        fake_cd[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        spoof_payload.extend_from_slice(&fake_cd);
    }
    let mut fake_lh = vec![0u8; 30];
    fake_lh[0..4].copy_from_slice(b"PK\x03\x04");
    fake_lh[22..26].copy_from_slice(&999_999u32.to_le_bytes());
    spoof_payload.extend_from_slice(&fake_lh);

    let mut archive_bytes = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut archive_bytes));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer
            .start_file("spoof.bin", opts)
            .expect("start spoof entry");
        writer
            .write_all(&spoof_payload)
            .expect("write spoof payload");
        writer.finish().expect("finish archive");
    }

    let inspector = FileMetadataInspector::new();
    let report = inspector.inspect(
        &archive_bytes,
        Some("spoof.zip"),
        TrustLevel::UntrustedWebContent,
        "web:download",
    );
    assert!(
        report.warnings.is_empty(),
        "valid archive should not emit warnings: {:?}",
        report.warnings
    );
    match report.properties {
        MediaProperties::Archive(arch) => {
            assert_eq!(arch.container, "zip");
            assert_eq!(arch.entry_count, Some(1));
            assert_eq!(
                arch.estimated_uncompressed_bytes,
                Some(spoof_payload.len() as u64)
            );
        }
        other => panic!("expected Archive properties, got {other:?}"),
    }
}

#[test]
fn zip_inspection_parses_zip64_archives_accurately() {
    let mut archive_bytes = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut archive_bytes));
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Stored)
            .large_file(true);
        writer
            .start_file("alpha.txt", opts)
            .expect("start zip64 entry 1");
        writer.write_all(&[b'a'; 64]).expect("write zip64 entry 1");
        writer
            .start_file("beta.bin", opts)
            .expect("start zip64 entry 2");
        writer.write_all(&[b'b'; 192]).expect("write zip64 entry 2");
        writer.finish().expect("finish zip64 archive");
    }

    let inspector = FileMetadataInspector::new();
    let report = inspector.inspect(
        &archive_bytes,
        Some("big.zip"),
        TrustLevel::UserDirect,
        "local",
    );
    assert!(
        report.warnings.is_empty(),
        "valid ZIP64 archive should not emit warnings: {:?}",
        report.warnings
    );
    match report.properties {
        MediaProperties::Archive(arch) => {
            assert_eq!(arch.container, "zip");
            assert_eq!(arch.entry_count, Some(2));
            assert_eq!(arch.estimated_uncompressed_bytes, Some(256));
        }
        other => panic!("expected Archive properties, got {other:?}"),
    }
}

#[test]
fn zip_inspection_fails_closed_with_warning_on_malformed_or_truncated_archives() {
    let inspector = FileMetadataInspector::new();

    // Local file header only (no Central Directory / EOCD) must fail closed, not fall back to raw scanning.
    let mut local_only = Vec::new();
    local_only.extend_from_slice(b"PK\x03\x04");
    local_only.extend_from_slice(&[0u8; 14]);
    local_only.extend_from_slice(&5u32.to_le_bytes());
    local_only.extend_from_slice(&128u32.to_le_bytes());
    local_only.extend_from_slice(&5u16.to_le_bytes());
    local_only.extend_from_slice(&0u16.to_le_bytes());
    local_only.extend_from_slice(b"a.txt12345");

    let local_rep = inspector.inspect(
        &local_only,
        Some("partial.zip"),
        TrustLevel::UntrustedWebContent,
        "web",
    );
    match local_rep.properties {
        MediaProperties::Archive(arch) => {
            assert_eq!(arch.entry_count, None);
            assert_eq!(arch.estimated_uncompressed_bytes, None);
        }
        other => panic!("expected Archive properties, got {other:?}"),
    }
    assert!(
        local_rep
            .warnings
            .iter()
            .any(|w| w.contains("Unable to read ZIP archive directory")),
        "expected plain-language ZIP failure warning, got {:?}",
        local_rep.warnings
    );

    // Truncated real ZIP archive must also fail closed with a warning.
    let mut valid_zip = Vec::new();
    {
        let mut writer = ZipWriter::new(Cursor::new(&mut valid_zip));
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("doc.txt", opts).expect("start entry");
        writer.write_all(b"hello world").expect("write entry");
        writer.finish().expect("finish archive");
    }
    let truncated = &valid_zip[..valid_zip.len() - 10];
    let trunc_rep = inspector.inspect(
        truncated,
        Some("truncated.zip"),
        TrustLevel::UntrustedWebContent,
        "web",
    );
    match trunc_rep.properties {
        MediaProperties::Archive(arch) => {
            assert_eq!(arch.entry_count, None);
            assert_eq!(arch.estimated_uncompressed_bytes, None);
        }
        other => panic!("expected Archive properties, got {other:?}"),
    }
    assert!(
        trunc_rep
            .warnings
            .iter()
            .any(|w| w.contains("Unable to read ZIP archive directory")),
        "expected plain-language warning for truncated ZIP, got {:?}",
        trunc_rep.warnings
    );
}

#[test]
fn inspects_apng_frame_count_and_bmp_webp_alpha_variants() {
    let inspector = FileMetadataInspector::new();

    // APNG with acTL chunk declaring 4 frames.
    let mut actl_data = Vec::with_capacity(8);
    actl_data.extend_from_slice(&4u32.to_be_bytes()); // num_frames = 4
    actl_data.extend_from_slice(&0u32.to_be_bytes()); // num_plays = infinite
    let apng = build_png_with_text_chunks(&[(b"acTL", &actl_data)]);
    let apng_rep = inspector.inspect(&apng, Some("anim.png"), TrustLevel::UserDirect, "test");
    match apng_rep.properties {
        MediaProperties::Image(img) => {
            assert_eq!(img.width, Some(2));
            assert_eq!(img.height, Some(2));
            assert_eq!(img.color_model.as_deref(), Some("RGBA"));
            assert_eq!(img.bit_depth, Some(8));
            assert_eq!(img.has_alpha, Some(true));
            assert_eq!(img.frame_count, Some(4));
            assert_eq!(img.format_detail, "png");
        }
        other => panic!("expected APNG image properties, got {other:?}"),
    }

    // 24-bit RGB BMP (no alpha).
    let mut rgb_bmp = Vec::new();
    RgbImage::new(12, 6)
        .write_to(&mut Cursor::new(&mut rgb_bmp), ImageFormat::Bmp)
        .expect("rgb bmp encode");
    let rgb_bmp_rep = inspector.inspect(&rgb_bmp, Some("rgb.bmp"), TrustLevel::UserDirect, "test");
    match rgb_bmp_rep.properties {
        MediaProperties::Image(img) => {
            assert_eq!(img.width, Some(12));
            assert_eq!(img.height, Some(6));
            assert_eq!(img.color_model.as_deref(), Some("RGB"));
            assert_eq!(img.bit_depth, Some(8));
            assert_eq!(img.has_alpha, Some(false));
            assert_eq!(img.frame_count, Some(1));
            assert_eq!(img.format_detail, "bmp");
        }
        other => panic!("expected RGB BMP image properties, got {other:?}"),
    }

    // RGB WebP (no alpha).
    let mut rgb_webp = Vec::new();
    RgbImage::new(20, 10)
        .write_to(&mut Cursor::new(&mut rgb_webp), ImageFormat::WebP)
        .expect("rgb webp encode");
    let rgb_webp_rep =
        inspector.inspect(&rgb_webp, Some("rgb.webp"), TrustLevel::UserDirect, "test");
    match rgb_webp_rep.properties {
        MediaProperties::Image(img) => {
            assert_eq!(img.width, Some(20));
            assert_eq!(img.height, Some(10));
            assert_eq!(img.color_model.as_deref(), Some("RGB"));
            assert_eq!(img.bit_depth, Some(8));
            assert_eq!(img.has_alpha, Some(false));
            assert_eq!(img.frame_count, Some(1));
            assert_eq!(img.format_detail, "webp");
        }
        other => panic!("expected RGB WebP image properties, got {other:?}"),
    }
}
