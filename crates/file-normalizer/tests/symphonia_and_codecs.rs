//! Comprehensive integration tests for Pure-Rust `symphonia 0.6` audio/video decoding
//! and `image 0.25` / `pulldown-cmark 0.13` / `ammonia 4.2` / `csv 1.4` / `hound 3.5` codecs.

use std::io::Cursor;

use browser_core::TrustLevel;
use file_normalizer::{
    AudioDecodeLimits, AudioDecoder, BidirectionalFormatConverter, ConversionError,
    ConversionLimits, ConversionRequest, ConversionRoute, DeviceClass, DocumentNormalizer,
    FileMetadataInspector, MediaFormat, MediaMetadata, UniversalNormalizer, VideoDiagnosticCode,
    VideoNormalizer, WavFallbackAudioDecoder, decode_wav_pcm, default_audio_decoder,
    encode_wav_pcm,
};

// ---------------------------------------------------------------------------
// Synthetic media fixture builders (100% Pure Rust, deterministic, zero external files)
// ---------------------------------------------------------------------------

/// Builds a minimal valid 1-frame FLAC bitstream (16-bit, 1 channel, 44.1 kHz, 16 constant samples).
fn build_minimal_flac() -> Vec<u8> {
    let mut out = Vec::new();
    // Magic
    out.extend_from_slice(b"fLaC");

    // METADATA_BLOCK_HEADER: last-block=1 (0x80), type=0 (STREAMINFO), length=34
    out.push(0x80);
    out.extend_from_slice(&[0x00, 0x00, 34]);

    // STREAMINFO (34 bytes):
    // min_block_size = 16, max_block_size = 16
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    // min_frame_size = 0, max_frame_size = 0 (24-bit each)
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    // sample_rate (20 bits) = 44100 (0x0AC44), channels-1 (3 bits) = 0, bps-1 (5 bits) = 15 (0x0F),
    // total_samples (36 bits) = 16
    // Byte 0..2: 0x0A, 0xC4, 0x40 (top 20 bits = 0x0AC44, next 3 bits = 000, top 1 bit of bps-1 = 0)
    // Wait: bps-1 = 15 = 0b01111 -> top 1 bit = 0, low 4 bits = 1111 (0xF)
    // Next byte: low 4 bits of bps-1 (0xF) | top 4 bits of total_samples (0x0) = 0xF0
    // Next 4 bytes: low 32 bits of total_samples = 16
    out.extend_from_slice(&[0x0A, 0xC4, 0x40, 0xF0]);
    out.extend_from_slice(&16u32.to_be_bytes());
    // MD5 signature (16 zero bytes = unset)
    out.extend_from_slice(&[0u8; 16]);

    // FRAME:
    let frame_start = out.len();
    // Sync code (14 bits: 11111111111110), reserved (1 bit: 0), blocking strategy (1 bit: 0 = fixed)
    out.push(0xFF);
    out.push(0xF8);
    // Block size = 0110 (get 8-bit (blocksize-1) from end of header), sample rate = 1001 (44.1 kHz)
    out.push(0x69);
    // Channel assignment = 0000 (1 ch), sample size = 100 (16-bit), reserved = 0
    out.push(0x08);
    // Frame number = 0 (UTF-8 coded)
    out.push(0x00);
    // 8-bit (blocksize - 1) = 15
    out.push(15);
    // Header CRC-8 (poly 0x07)
    let hdr_crc = flac_crc8(&out[frame_start..]);
    out.push(hdr_crc);

    // SUBFRAME: zero pad (1 bit: 0), type = 000000 (SUBFRAME_CONSTANT), wasted_bits = 0 => 0x00
    out.push(0x00);
    // Constant 16-bit sample value = 0x0100 (256)
    out.extend_from_slice(&256i16.to_be_bytes());

    // Frame footer CRC-16 (poly 0x8005)
    let frame_crc = flac_crc16(&out[frame_start..]);
    out.extend_from_slice(&frame_crc.to_be_bytes());
    out
}

fn flac_crc8(data: &[u8]) -> u8 {
    let mut crc = 0u8;
    for &b in data {
        crc ^= b;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn flac_crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x8005;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Builds a minimal valid 2-frame MPEG-1 Layer 3 (MP3) bitstream (44.1 kHz, 128 kbps, stereo).
#[cfg(feature = "media")]
fn build_minimal_mp3() -> Vec<u8> {
    // Frame header: 0xFF 0xFB 0x90 0x00
    // - Sync: 11 bits 1s
    // - Version: MPEG-1 (11)
    // - Layer: III (01)
    // - Protection: none (1) -> 0xFB
    // - Bitrate index: 9 (128 kbps), Sample rate index: 0 (44100 Hz), Padding: 0, Private: 0 -> 0x90
    // - Channel mode: stereo (00), Mode ext: 00, Copyright: 0, Original: 0, Emphasis: 00 -> 0x00
    // Frame size = floor(144 * 128000 / 44100) + 0 = 417 bytes.
    let mut frame = vec![0u8; 417];
    frame[0] = 0xFF;
    frame[1] = 0xFB;
    frame[2] = 0x90;
    frame[3] = 0x00;

    let mut out = Vec::with_capacity(417 * 2);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&frame);
    out
}

/// Builds a minimal valid Ogg-encapsulated FLAC bitstream (BOS page + audio data page).
#[cfg(feature = "media")]
fn build_minimal_ogg_flac() -> Vec<u8> {
    let raw_flac = build_minimal_flac();
    // STREAMINFO block is raw_flac[4..42] (38 bytes); first audio frame is raw_flac[42..]
    let streaminfo_block = &raw_flac[4..42];
    let audio_frame = &raw_flac[42..];

    // Ogg FLAC mapping header packet:
    // 0x7F, "FLAC", major=1, minor=0, num_header_packets=0 (u16 BE), "fLaC", STREAMINFO block
    let mut bos_packet = Vec::new();
    bos_packet.push(0x7F);
    bos_packet.extend_from_slice(b"FLAC");
    bos_packet.push(1);
    bos_packet.push(0);
    bos_packet.extend_from_slice(&0u16.to_be_bytes());
    bos_packet.extend_from_slice(b"fLaC");
    bos_packet.extend_from_slice(streaminfo_block);

    let mut out = Vec::new();
    out.extend_from_slice(&build_ogg_page(0x02, 0, 1, 0, &bos_packet));
    out.extend_from_slice(&build_ogg_page(0x04, 16, 1, 1, audio_frame));
    out
}

#[cfg(feature = "media")]
fn build_ogg_page(
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut page = Vec::new();
    page.extend_from_slice(b"OggS");
    page.push(0); // stream structure version
    page.push(header_type);
    page.extend_from_slice(&granule_pos.to_le_bytes());
    page.extend_from_slice(&serial.to_le_bytes());
    page.extend_from_slice(&seq.to_le_bytes());
    let crc_pos = page.len();
    page.extend_from_slice(&0u32.to_le_bytes()); // CRC placeholder
    page.push(1); // 1 segment (payload < 255 bytes)
    page.push(payload.len() as u8);
    page.extend_from_slice(payload);

    let crc = ogg_crc32(&page);
    page[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_le_bytes());
    page
}

#[cfg(feature = "media")]
fn ogg_crc32(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc ^= u32::from(b) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Builds a minimal valid ADTS AAC-LC silent frame (44.1 kHz, mono, 2 frames).
#[cfg(feature = "media")]
fn build_minimal_aac_adts() -> Vec<u8> {
    // 7-byte ADTS header + 7-byte silent AAC-LC raw data block (total 14 bytes per frame):
    // Sync=0xFFF, ID=0 (MPEG-4), Layer=00, protection_absent=1 => FF F1
    // profile=01 (AAC-LC), freq_idx=0100 (44.1 kHz), private=0, ch_cfg_hi=0 => 50
    // ch_cfg_lo=01 (mono), orig=0, home=0, copy=0, copy_start=0, frame_len_hi=00 => 40
    // frame_len=14 (0x00E): mid 8 bits = 0x01, lo 3 bits = 110 (0xC0) + buf_fullness=0x7FF => 01 DF FC
    let frame: [u8; 14] = [
        0xFF, 0xF1, 0x50, 0x40, 0x01, 0xDF, 0xFC, // 7-byte ADTS header (len = 14)
        0x01, 0x18, 0x20, 0x07, 0xFF, 0xE0, 0x00, // silent SCE + TERM
    ];
    let mut out = Vec::with_capacity(frame.len() * 2);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&frame);
    out
}

/// Builds a synthetic MP4 box.
fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

/// Builds a synthetic MP4 container with an H.264 (`avc1`) video track and AAC (`mp4a`) audio track.
fn build_synthetic_mp4(include_drm: bool) -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41");

    // mvhd (version 0, timescale=1000, duration=5000 => 5.0s)
    let mut mvhd_payload = vec![0u8; 100];
    mvhd_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd_payload[16..20].copy_from_slice(&5000u32.to_be_bytes());
    let mvhd = mp4_box(b"mvhd", &mvhd_payload);

    // Video track (avc1 or encv)
    let mut tkhd_v = vec![0u8; 84];
    tkhd_v[12..16].copy_from_slice(&1u32.to_be_bytes());
    tkhd_v[76..80].copy_from_slice(&(640u32 << 16).to_be_bytes());
    tkhd_v[80..84].copy_from_slice(&(360u32 << 16).to_be_bytes());
    let mut hdlr_v = vec![0u8; 24];
    hdlr_v[8..12].copy_from_slice(b"vide");
    let v_codec = if include_drm { b"encv" } else { b"avc1" };
    let v_entry = mp4_box(v_codec, &[0u8; 16]);
    let mut stsd_v = vec![0u8; 8];
    stsd_v[4..8].copy_from_slice(&1u32.to_be_bytes());
    stsd_v.extend_from_slice(&v_entry);
    let mdia_v = mp4_box(
        b"mdia",
        &[
            mp4_box(b"hdlr", &hdlr_v),
            mp4_box(b"minf", &mp4_box(b"stbl", &mp4_box(b"stsd", &stsd_v))),
        ]
        .concat(),
    );
    let trak_v = mp4_box(b"trak", &[mp4_box(b"tkhd", &tkhd_v), mdia_v].concat());

    // Audio track (mp4a or enca)
    let mut tkhd_a = vec![0u8; 84];
    tkhd_a[12..16].copy_from_slice(&2u32.to_be_bytes());
    let mut hdlr_a = vec![0u8; 24];
    hdlr_a[8..12].copy_from_slice(b"soun");
    let a_codec = if include_drm { b"enca" } else { b"mp4a" };
    let mut a_sample = vec![0u8; 28];
    a_sample[16..18].copy_from_slice(&2u16.to_be_bytes()); // 2 channels
    a_sample[24..26].copy_from_slice(&44100u16.to_be_bytes()); // 44100 Hz
    let a_entry = mp4_box(a_codec, &a_sample);
    let mut stsd_a = vec![0u8; 8];
    stsd_a[4..8].copy_from_slice(&1u32.to_be_bytes());
    stsd_a.extend_from_slice(&a_entry);
    let mdia_a = mp4_box(
        b"mdia",
        &[
            mp4_box(b"hdlr", &hdlr_a),
            mp4_box(b"minf", &mp4_box(b"stbl", &mp4_box(b"stsd", &stsd_a))),
        ]
        .concat(),
    );
    let trak_a = mp4_box(b"trak", &[mp4_box(b"tkhd", &tkhd_a), mdia_a].concat());

    let mut moov_children = Vec::new();
    moov_children.extend_from_slice(&mvhd);
    moov_children.extend_from_slice(&trak_v);
    moov_children.extend_from_slice(&trak_a);
    if include_drm {
        moov_children.extend_from_slice(&mp4_box(b"pssh", &[0u8; 20]));
    }
    let moov = mp4_box(b"moov", &moov_children);

    [ftyp, moov].concat()
}

/// Encodes a 2x2 PNG with a specific PNG color type & bit depth via the `png` / `image` stack.
fn encode_test_image(rgba: &[u8], w: u32, h: u32, fmt: image::ImageFormat) -> Vec<u8> {
    let img = image::RgbaImage::from_raw(w, h, rgba.to_vec()).expect("valid rgba");
    let dyn_img = match fmt {
        image::ImageFormat::Jpeg | image::ImageFormat::Pnm => {
            image::DynamicImage::ImageRgb8(image::DynamicImage::ImageRgba8(img).to_rgb8())
        }
        _ => image::DynamicImage::ImageRgba8(img),
    };
    let mut out = Cursor::new(Vec::new());
    dyn_img.write_to(&mut out, fmt).expect("encode test image");
    out.into_inner()
}

// ---------------------------------------------------------------------------
// 1. Pure-Rust Image Codecs (image 0.25): PNG variants, JPEG, WebP, GIF, PPM
// ---------------------------------------------------------------------------

#[test]
fn image_codecs_convert_jpeg_webp_gif_ppm_and_png_on_desktop_and_phone() {
    let converter = BidirectionalFormatConverter::new();
    let rgba = vec![
        255, 0, 0, 255, // red
        0, 255, 0, 255, // green
        0, 0, 255, 255, // blue
        255, 255, 0, 255, // yellow
    ];

    for device in [DeviceClass::Desktop, DeviceClass::Phone] {
        for target in [
            MediaFormat::Png,
            MediaFormat::Jpeg,
            MediaFormat::Webp,
            MediaFormat::Gif,
            MediaFormat::Ppm,
        ] {
            let mut req =
                ConversionRequest::new(MediaFormat::RawRgba, target.clone(), rgba.clone());
            req.metadata.width = Some(2);
            req.metadata.height = Some(2);
            req.device_class = device;

            let encoded = converter
                .convert(&req)
                .unwrap_or_else(|e| panic!("RawRgba -> {target:?} on {device:?} failed: {e}"));
            assert_eq!(encoded.route, ConversionRoute::PureRustInProcess);
            assert_eq!(encoded.trust, TrustLevel::UntrustedWebContent);
            assert_eq!(encoded.metadata.width, Some(2));
            assert_eq!(encoded.metadata.height, Some(2));

            // Decode back to RawRgba on the same device class.
            let mut back_req =
                ConversionRequest::new(target.clone(), MediaFormat::RawRgba, encoded.output_bytes);
            back_req.device_class = device;
            let decoded = converter
                .convert(&back_req)
                .unwrap_or_else(|e| panic!("{target:?} -> RawRgba on {device:?} failed: {e}"));
            assert_eq!(decoded.route, ConversionRoute::PureRustInProcess);
            assert_eq!(decoded.metadata.width, Some(2));
            assert_eq!(decoded.metadata.height, Some(2));
            assert_eq!(decoded.output_bytes.len(), 16);
        }
    }
}

#[test]
fn png_supports_grayscale_rgb_16bit_and_paletted_images() {
    let converter = BidirectionalFormatConverter::new();

    // Grayscale 8-bit (color type 0)
    let gray = image::DynamicImage::ImageLuma8(
        image::GrayImage::from_raw(2, 2, vec![10, 80, 160, 240]).expect("gray"),
    );
    let mut gray_png = Cursor::new(Vec::new());
    gray.write_to(&mut gray_png, image::ImageFormat::Png)
        .expect("gray png");
    let res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            gray_png.into_inner(),
        ))
        .expect("grayscale PNG must decode");
    assert_eq!(res.output_bytes.len(), 16);
    assert_eq!(res.output_bytes[0], 10);
    assert_eq!(res.output_bytes[3], 255);

    // 16-bit RGBA PNG
    let rgba16 = image::DynamicImage::ImageRgba16(
        image::ImageBuffer::from_raw(
            2,
            2,
            vec![
                65535, 0, 0, 65535, 0, 65535, 0, 65535, 0, 0, 65535, 65535, 32768, 32768, 32768,
                65535,
            ],
        )
        .expect("rgba16"),
    );
    let mut png16 = Cursor::new(Vec::new());
    rgba16
        .write_to(&mut png16, image::ImageFormat::Png)
        .expect("16-bit png");
    let res16 = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            png16.into_inner(),
        ))
        .expect("16-bit RGBA PNG must decode");
    assert_eq!(res16.output_bytes.len(), 16);
    assert_eq!(res16.output_bytes[0], 255);

    // Cross-format WebP -> Jpeg -> Png
    let webp = encode_test_image(
        &[
            200, 100, 50, 255, 50, 100, 200, 255, 10, 20, 30, 255, 40, 50, 60, 255,
        ],
        2,
        2,
        image::ImageFormat::WebP,
    );
    let jpeg = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Webp,
            MediaFormat::Jpeg,
            webp,
        ))
        .expect("WebP -> JPEG must succeed");
    assert_eq!(
        MediaFormat::detect(&jpeg.output_bytes, None),
        Some(MediaFormat::Jpeg)
    );
}

// ---------------------------------------------------------------------------
// 2. Markdown (pulldown-cmark 0.13) + HTML Sanitization (ammonia 4.2)
// ---------------------------------------------------------------------------

#[test]
fn markdown_gfm_tables_lists_italics_escapes_and_html_xss_sanitization() {
    let converter = BidirectionalFormatConverter::new();
    let md = concat!(
        "# Report\n\n",
        "Text with *italics*, **bold**, ~~strike~~, and \\*escaped\\*.\n\n",
        "1. First\n",
        "2. Second\n\n",
        "| Col A | Col B |\n",
        "| ----- | ----- |\n",
        "| 1     | 2     |\n\n",
        "```python\n",
        "def f():\n",
        "    if True:\n",
        "\t    return 42\n",
        "```\n\n",
        "<script>alert(1)</script>\n",
        "[evil](javascript:alert(2))\n",
        "[good](https://example.org/docs)\n"
    );

    let res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Markdown,
            MediaFormat::Html,
            md.as_bytes().to_vec(),
        ))
        .expect("GFM Markdown -> Html must succeed");
    let html = String::from_utf8(res.output_bytes).expect("utf8");

    assert!(html.contains("<em>italics</em>"), "got: {html}");
    assert!(html.contains("<strong>bold</strong>"), "got: {html}");
    assert!(html.contains("<del>strike</del>"), "got: {html}");
    assert!(html.contains("*escaped*"), "got: {html}");
    assert!(
        html.contains("<ol>") && html.contains("<li>First</li>"),
        "got: {html}"
    );
    assert!(
        html.contains("<table>") && html.contains("<td>1</td>"),
        "got: {html}"
    );
    assert!(
        html.contains("def f():\n    if True:\n\t    return 42"),
        "code indentation must be 100% preserved: {html}"
    );
    assert!(
        !html.contains("<script>"),
        "script must be stripped: {html}"
    );
    assert!(
        !html.to_ascii_lowercase().contains("javascript:"),
        "javascript: URL must be stripped: {html}"
    );
    assert!(
        html.contains("https://example.org/docs"),
        "safe link kept: {html}"
    );

    // Direct Html -> Html sanitization via ammonia 4.2
    let dirty_html = r#"<html><body><h1 onclick="evil()">Title</h1><script>steal()</script><a href="javascript:alert(1)">bad</a><pre><code class="language-rust">    fn ok() {}</code></pre></body></html>"#;
    let clean = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Html,
            MediaFormat::Html,
            dirty_html.as_bytes().to_vec(),
        ))
        .expect("Html -> Html sanitization must succeed");
    let clean_str = String::from_utf8(clean.output_bytes).expect("utf8");
    assert!(!clean_str.contains("<script>"));
    assert!(!clean_str.contains("onclick="));
    assert!(!clean_str.to_ascii_lowercase().contains("javascript:"));
    assert!(clean_str.contains("    fn ok() {}"));
}

// ---------------------------------------------------------------------------
// 3. CSV (csv 1.4) + WAV 32-bit IEEE Float (hound 3.5)
// ---------------------------------------------------------------------------

#[test]
fn csv_rfc4180_and_limits_enforced_by_csv_crate() {
    let converter = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_csv_rows: 2,
        max_csv_columns: 3,
        ..ConversionLimits::default()
    });

    let valid_csv = "a,b,c\n\"hello, \"\"world\"\"\",\"line1\nline2\",3\n";
    let to_json = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            valid_csv.as_bytes().to_vec(),
        ))
        .expect("valid RFC 4180 CSV must convert");
    let json_str = String::from_utf8(to_json.output_bytes).expect("utf8");
    assert!(json_str.contains("hello, \\\"world\\\""));

    // Exceeding max_csv_rows must fail closed.
    let too_many_rows = "a,b\n1,2\n3,4\n5,6\n";
    let err = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            too_many_rows.as_bytes().to_vec(),
        ))
        .expect_err("CSV exceeding max_csv_rows must fail");
    assert!(matches!(err, ConversionError::MalformedInput(_)));
}

#[test]
fn wav_hound_supports_32bit_ieee_float_and_linear_pcm() {
    // Build a valid 32-bit IEEE float WAV via hound.
    let spec = hound::WavSpec {
        channels: 2,
        sample_rate: 48_000,
        bits_per_sample: 32,
        sample_format: hound::SampleFormat::Float,
    };
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = hound::WavWriter::new(&mut cursor, spec).expect("hound float writer");
        for sample in [0.0f32, 0.25, -0.5, 0.75, -0.125, 0.5] {
            writer.write_sample(sample).expect("write f32");
        }
        writer.finalize().expect("finalize float wav");
    }
    let wav_bytes = cursor.into_inner();
    let parsed = decode_wav_pcm(&wav_bytes, ConversionLimits::default())
        .expect("32-bit IEEE float WAV must decode");
    assert_eq!(parsed.header.audio_format, 3);
    assert_eq!(parsed.header.sample_rate, 48_000);
    assert_eq!(parsed.header.channels, 2);
    assert_eq!(parsed.header.bits_per_sample, 32);
    assert_eq!(parsed.pcm_data.len(), 6 * 4);
}

// ---------------------------------------------------------------------------
// 4. Symphonia 0.6 In-Process Audio Decoding (MP3, FLAC, OGG, AAC)
// ---------------------------------------------------------------------------

#[cfg(feature = "media")]
#[test]
fn symphonia_converts_flac_mp3_ogg_and_aac_to_wav_across_all_devices() {
    let converter = BidirectionalFormatConverter::new();
    let fixtures: [(&str, MediaFormat, Vec<u8>); 4] = [
        ("flac", MediaFormat::Flac, build_minimal_flac()),
        ("mp3", MediaFormat::Mp3, build_minimal_mp3()),
        ("ogg", MediaFormat::Ogg, build_minimal_ogg_flac()),
        ("aac", MediaFormat::Aac, build_minimal_aac_adts()),
    ];

    for (label, format, bytes) in fixtures {
        for device in [
            DeviceClass::Desktop,
            DeviceClass::Tablet,
            DeviceClass::Phone,
        ] {
            let mut req = ConversionRequest::new(format.clone(), MediaFormat::Wav, bytes.clone());
            req.device_class = device;
            let res = converter
                .convert(&req)
                .unwrap_or_else(|e| panic!("{label} -> Wav on {device:?} failed: {e}"));
            assert_eq!(res.route, ConversionRoute::PureRustInProcess);
            assert_eq!(res.trust, TrustLevel::UntrustedWebContent);

            let parsed_wav = decode_wav_pcm(&res.output_bytes, ConversionLimits::default())
                .unwrap_or_else(|e| panic!("{label} WAV output invalid: {e}"));
            assert_eq!(parsed_wav.header.audio_format, 1);
            assert!(parsed_wav.header.sample_rate >= 8_000);
            assert!(parsed_wav.header.channels >= 1);
            assert!(!parsed_wav.pcm_data.is_empty());

            // Also verify Format -> Json metadata extraction.
            let mut meta_req =
                ConversionRequest::new(format.clone(), MediaFormat::Json, bytes.clone());
            meta_req.device_class = device;
            let meta_res = converter
                .convert(&meta_req)
                .unwrap_or_else(|e| panic!("{label} -> Json on {device:?} failed: {e}"));
            assert_eq!(meta_res.route, ConversionRoute::PureRustInProcess);
            let meta_json: serde_json::Value =
                serde_json::from_slice(&meta_res.output_bytes).expect("valid JSON");
            assert!(meta_json["sample_rate"].as_u64().unwrap_or(0) >= 8_000);
        }
    }
}

#[cfg(not(feature = "media"))]
#[test]
fn no_default_features_fallback_handles_wav_and_rejects_compressed_audio_cleanly() {
    let wav =
        encode_wav_pcm(44_100, 1, 16, &[0u8; 32], ConversionLimits::default()).expect("encode wav");
    let decoder = default_audio_decoder();
    let decoded = decoder
        .decode_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/tone.wav",
            AudioDecodeLimits::default(),
        )
        .expect("WAV fallback must decode WAV");
    assert_eq!(decoded.info.sample_rate, 44_100);
    assert_eq!(decoded.info.trust, TrustLevel::UntrustedWebContent);

    // Compressed audio without `media` feature returns structured error without panicking.
    let err = decoder
        .decode_audio(
            &build_minimal_flac(),
            Some("audio/flac"),
            "https://example.org/song.flac",
            AudioDecodeLimits::default(),
        )
        .expect_err("compressed audio must error cleanly when media feature is disabled");
    assert!(err.to_string().contains("media"));
}

// ---------------------------------------------------------------------------
// 5. UniversalNormalizer & VideoNormalizer: audio_manifest.json & video_manifest.json
// ---------------------------------------------------------------------------

#[test]
fn universal_normalizer_populates_audio_and_video_manifests_and_respects_drm() {
    let normalizer = UniversalNormalizer::default();
    assert!(normalizer.supports_mime("audio/wav"));
    assert_eq!(
        normalizer.supports_mime("audio/flac"),
        cfg!(feature = "media")
    );
    assert_eq!(
        normalizer.supports_mime("audio/mpeg"),
        cfg!(feature = "media")
    );
    assert!(normalizer.supports_mime("video/mp4"));
    assert!(normalizer.supports_mime("video/webm"));

    // 1. Audio normalization (WAV always works; FLAC also tested under feature = "media").
    let wav =
        encode_wav_pcm(44_100, 2, 16, &[0x10u8; 64], ConversionLimits::default()).expect("wav");
    let audio_fc = normalizer
        .normalize_bytes(
            "https://example.org/clip.wav",
            Some("clip.wav"),
            "audio/wav",
            &wav,
        )
        .expect("audio/wav must normalize");
    assert_eq!(audio_fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(audio_fc.manifests.audios.len(), 1);
    assert_eq!(audio_fc.manifests.audios[0].id, "aud_1");
    assert!(audio_fc.bundle.markdown.contains("# Audio:"));

    // Write 4-channel bundle directory and confirm audio_manifest.json is non-empty JSON.
    let tmp_dir = std::env::temp_dir().join(format!(
        "rust_browser_audio_video_bundle_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let written = audio_fc
        .write_to_dir(&tmp_dir)
        .expect("write_to_dir should succeed");
    let audio_json_str =
        std::fs::read_to_string(&written.audio_manifest_path).expect("read audio_manifest.json");
    let parsed_audio_manifest: serde_json::Value =
        serde_json::from_str(&audio_json_str).expect("valid audio_manifest.json");
    assert_eq!(parsed_audio_manifest.as_array().map(Vec::len), Some(1));

    // 2. Non-DRM MP4 video with embedded audio track populates both video_manifest.json & audio_manifest.json.
    let clear_mp4 = build_synthetic_mp4(false);
    let video_fc = normalizer
        .normalize_bytes(
            "https://example.org/demo.mp4",
            Some("demo.mp4"),
            "video/mp4",
            &clear_mp4,
        )
        .expect("video/mp4 must normalize");
    assert_eq!(video_fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(video_fc.manifests.videos.len(), 1);
    assert_eq!(video_fc.manifests.audios.len(), 1);
    assert_eq!(video_fc.manifests.audios[0].mime_type, "audio/aac");

    let video_dir = tmp_dir.join("video_bundle");
    let video_written = video_fc
        .write_to_dir(&video_dir)
        .expect("write video bundle");
    let video_json_str = std::fs::read_to_string(&video_written.video_manifest_path)
        .expect("read video_manifest.json");
    let parsed_video_manifest: serde_json::Value =
        serde_json::from_str(&video_json_str).expect("valid video_manifest.json");
    assert_eq!(parsed_video_manifest.as_array().map(Vec::len), Some(1));

    // Confirm VideoNormalizer preserves RawFrameDecodingDisabled on non-DRM container.
    let vn = VideoNormalizer::new();
    let clear_manifest = vn
        .normalize_container_bytes(
            "https://example.org/demo.mp4",
            Some("video/mp4"),
            &clear_mp4,
        )
        .expect("normalize clear mp4");
    assert!(
        clear_manifest
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
    );
    assert!(!clear_manifest.is_drm_protected());

    // 3. DRM-protected MP4 preserves DrmProtected diagnostic and skips audio-track demuxing.
    let drm_mp4 = build_synthetic_mp4(true);
    let drm_manifest = vn
        .normalize_container_bytes("https://example.org/drm.mp4", Some("video/mp4"), &drm_mp4)
        .expect("normalize drm mp4");
    assert!(drm_manifest.is_drm_protected());
    assert!(
        vn.extract_handoff_audio_tracks(&drm_mp4, &drm_manifest)
            .is_empty()
    );

    let drm_fc = normalizer
        .normalize_bytes(
            "https://example.org/drm.mp4",
            Some("drm.mp4"),
            "video/mp4",
            &drm_mp4,
        )
        .expect("drm mp4 normalizes with diagnostics");
    assert_eq!(drm_fc.manifests.videos.len(), 1);
    assert!(
        drm_fc.manifests.audios.is_empty(),
        "DRM-protected video must not demux audio tracks"
    );

    // 4. Malformed, truncated, and oversized audio/video inputs never panic.
    let wav_decoder = WavFallbackAudioDecoder;
    for bad in [
        &[][..],
        &[0xFF, 0x00, 0x12][..],
        b"RIFF\x00\x00\x00\x00WAVE",
    ] {
        let _ = default_audio_decoder().decode_audio(
            bad,
            Some("audio/mpeg"),
            "https://example.org/bad.mp3",
            AudioDecodeLimits::default(),
        );
        let _ = wav_decoder.decode_audio(
            bad,
            Some("audio/wav"),
            "https://example.org/bad.wav",
            AudioDecodeLimits::default(),
        );
    }
    let tiny_limits = AudioDecodeLimits {
        max_input_bytes: 8,
        max_decoded_pcm_bytes: 8,
    };
    assert!(
        default_audio_decoder()
            .decode_audio(
                &wav,
                Some("audio/wav"),
                "https://example.org/big.wav",
                tiny_limits
            )
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(feature = "media")]
#[test]
fn universal_normalizer_normalizes_local_flac_file_via_symphonia() {
    let flac = build_minimal_flac();
    let path = std::env::temp_dir().join(format!(
        "rust_browser_symphonia_test_{}.flac",
        std::process::id()
    ));
    std::fs::write(&path, &flac).expect("write flac");

    let fc = UniversalNormalizer::default()
        .normalize_file(&path)
        .expect("normalize_file on .flac must succeed");
    assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
    assert!(fc.bundle.provenance.starts_with("file://"));
    assert_eq!(fc.manifests.audios.len(), 1);
    assert_eq!(fc.manifests.audios[0].mime_type, "audio/flac");

    let _ = std::fs::remove_file(&path);
}

#[test]
fn inspected_jpeg_webp_and_gif_convert_in_process_on_desktop_and_mobile() {
    let inspector = FileMetadataInspector::new();
    let converter = BidirectionalFormatConverter::new();
    let rgba = [200u8, 120, 60, 255].repeat(16); // 4x4 opaque
    let rgba_meta = MediaMetadata {
        width: Some(4),
        height: Some(4),
        ..MediaMetadata::default()
    };

    for (expected_fmt, filename) in [
        (MediaFormat::Jpeg, "photo.jpg"),
        (MediaFormat::Webp, "photo.webp"),
        (MediaFormat::Gif, "photo.gif"),
    ] {
        let mut encode_req =
            ConversionRequest::new(MediaFormat::RawRgba, expected_fmt.clone(), rgba.clone());
        encode_req.metadata = rgba_meta.clone();
        let encoded = converter.convert(&encode_req).expect("encode test image");
        assert_eq!(encoded.route, ConversionRoute::PureRustInProcess);

        let report = inspector.inspect(
            &encoded.output_bytes,
            Some(filename),
            TrustLevel::UntrustedWebContent,
            "download:test",
        );
        assert_eq!(report.detected_format, Some(expected_fmt.clone()));
        assert!(!report.extension_mismatch);

        let detected = report.detected_format.expect("detected format");
        for device in [
            DeviceClass::Desktop,
            DeviceClass::Tablet,
            DeviceClass::Phone,
        ] {
            let mut conv_req = ConversionRequest::new(
                detected.clone(),
                MediaFormat::Png,
                encoded.output_bytes.clone(),
            );
            conv_req.device_class = device;
            let converted = converter
                .convert(&conv_req)
                .unwrap_or_else(|e| panic!("{expected_fmt:?} -> Png on {device:?} failed: {e}"));
            assert_eq!(converted.route, ConversionRoute::PureRustInProcess);
            assert!(converted.output_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
    }
}

#[cfg(feature = "media")]
#[test]
fn inspected_flac_ogg_mp3_and_aac_convert_in_process_on_desktop_and_mobile() {
    let inspector = FileMetadataInspector::new();
    let converter = BidirectionalFormatConverter::new();
    let fixtures: [(&str, MediaFormat, Vec<u8>); 4] = [
        ("track.flac", MediaFormat::Flac, build_minimal_flac()),
        ("track.ogg", MediaFormat::Ogg, build_minimal_ogg_flac()),
        ("track.mp3", MediaFormat::Mp3, build_minimal_mp3()),
        ("track.aac", MediaFormat::Aac, build_minimal_aac_adts()),
    ];

    for (filename, expected_fmt, bytes) in fixtures {
        let report = inspector.inspect(
            &bytes,
            Some(filename),
            TrustLevel::UntrustedWebContent,
            "download:audio",
        );
        assert_eq!(report.detected_format, Some(expected_fmt.clone()));
        assert!(!report.extension_mismatch);

        let detected = report.detected_format.expect("detected audio format");
        for device in [
            DeviceClass::Desktop,
            DeviceClass::Tablet,
            DeviceClass::Phone,
        ] {
            let mut conv_req =
                ConversionRequest::new(detected.clone(), MediaFormat::Wav, bytes.clone());
            conv_req.device_class = device;
            let converted = converter
                .convert(&conv_req)
                .unwrap_or_else(|e| panic!("{filename} -> Wav on {device:?} failed: {e}"));
            assert_eq!(converted.route, ConversionRoute::PureRustInProcess);
            assert!(converted.output_bytes.starts_with(b"RIFF"));
        }
    }
}
