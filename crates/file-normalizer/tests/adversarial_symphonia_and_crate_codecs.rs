#![forbid(unsafe_code)]
//! Comprehensive adversarial security, malformed-input, and codec-hardening integration test
//! suite for Pure-Rust codecs in `file-normalizer`:
//!
//! 1. **Image Codec & Decompression-Bomb Hardening (`image 0.25`)**:
//!    - Crafted PNG/JPEG/GIF/WebP headers claiming `65535x65535`, `> MAX_IMAGE_DIMENSION`,
//!      or `0x0` dimensions, PNG IDAT zlib decompression bombs, invalid color types/bit depths,
//!      truncated/corrupt bitstreams, trailing garbage, and deterministic fuzzing.
//! 2. **Markdown & HTML Sanitization (`pulldown-cmark 0.13` + `ammonia 4.2`)**:
//!    - Nested/obfuscated XSS payloads, dangerous URL schemes, event handlers, SVG/MathML/form
//!      smuggling, Unicode bidi overrides, HTML & conditional comments, deeply nested lists and
//!      blockquotes, 100% `<pre>`/`<code>` indentation preservation, and monotonic
//!      `TrustLevel::UntrustedWebContent` taint propagation.
//! 3. **CSV & WAV Codec Edge Cases (`csv 1.4` + `hound 3.5`)**:
//!    - Malformed CSV quotes, embedded NUL/CRLF/UTF-8 multibyte fields, ragged rows, row/column
//!      and output byte caps, `Json <-> Csv` round-trip fidelity; malformed RIFF/WAVE headers,
//!      invalid sample rates/channels/bit-depths, mismatched `block_align`/`byte_rate`, truncated
//!      or oversized `data` chunks, `WAVE_FORMAT_EXTENSIBLE` checks, 32-bit IEEE float edge cases,
//!      and deterministic WAV mutation fuzzing.
//! 4. **Symphonia 0.6 (`#[cfg(feature = "media")]`) & `--no-default-features` Parity**:
//!    - Malformed/truncated MP3/WAV/OGG/FLAC/AAC/MP4/MKV payloads, fake MIME vs. magic bytes,
//!      DRM-flagged MP4 & MKV/WebM containers (fail-closed, zero Symphonia bypass), oversized
//!      inputs & decoded PCM decompression-bomb caps, `UniversalNormalizer` `audio/*` + `video/*`
//!      dispatch with taint/SSRF enforcement, and graceful `--no-default-features` degradation.

use std::io::Cursor;

use browser_core::TrustLevel;
use file_normalizer::{
    AudioDecodeLimits, AudioDecoder, BidirectionalFormatConverter, ConversionError,
    ConversionLimits, ConversionRequest, ConversionRoute, MAX_IMAGE_DIMENSION, MAX_WAV_CHANNELS,
    MAX_WAV_SAMPLE_RATE, MIN_WAV_SAMPLE_RATE, MediaFormat, NormalizerError, UniversalNormalizer,
    VideoDiagnosticCode, VideoExtractionLimits, VideoNormalizer, WavFallbackAudioDecoder,
    decode_wav_pcm, encode_wav_pcm,
};
#[cfg(not(feature = "media"))]
use file_normalizer::{DeviceClass, default_audio_decoder};

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

// ---------------------------------------------------------------------------
// Deterministic PRNG & Synthetic Pure-Rust Media Fixture Builders
// ---------------------------------------------------------------------------

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    fn mutate_copy(&mut self, base: &[u8], flips: usize) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return out;
        }
        for _ in 0..flips {
            let idx = self.gen_range(out.len());
            let mask = ((self.next_u64() & 0xFF) as u8).max(1);
            out[idx] ^= mask;
        }
        out
    }
}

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

fn push_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&png_crc32(chunk_type, data).to_be_bytes());
}

fn build_crafted_png(
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    idat_payload: &[u8],
) -> Vec<u8> {
    let mut out = PNG_SIGNATURE.to_vec();
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = bit_depth;
    ihdr[9] = color_type;
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    if !idat_payload.is_empty() {
        push_png_chunk(&mut out, b"IDAT", idat_payload);
    }
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

/// Builds a minimal JPEG header declaring `width x height` in SOF0 (Baseline DCT).
fn build_crafted_jpeg_header(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    // SOI
    out.extend_from_slice(&[0xFF, 0xD8]);
    // APP0 JFIF
    out.extend_from_slice(&[
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ]);
    // SOF0: length = 17 (3 components), precision = 8, height, width, 3 components
    out.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 0x08]);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&width.to_be_bytes());
    out.extend_from_slice(&[
        0x03, // 3 components
        0x01, 0x11, 0x00, // Y
        0x02, 0x11, 0x00, // Cb
        0x03, 0x11, 0x00, // Cr
    ]);
    // EOI (no SOS scan data)
    out.extend_from_slice(&[0xFF, 0xD9]);
    out
}

/// Builds a minimal GIF89a header declaring `width x height` in the logical screen descriptor.
fn build_crafted_gif(width: u16, height: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"GIF89a");
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    // Global color table flag = 1, 2 colors (size = 0)
    out.extend_from_slice(&[0x80, 0x00, 0x00]);
    // 2-entry RGB global color table
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF]);
    // Image descriptor claiming same dimensions
    out.push(0x2C);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.push(0x00); // no local color table
    out.push(0x02); // LZW min code size
    out.push(0x00); // empty sub-block terminator
    out.push(0x3B); // GIF trailer
    out
}

/// Builds a minimal WebP VP8X container claiming `width x height` canvas dimensions.
fn build_crafted_webp_vp8x(width: u32, height: u32) -> Vec<u8> {
    let w_minus_1 = width.saturating_sub(1);
    let h_minus_1 = height.saturating_sub(1);
    let mut vp8x_payload = [0u8; 10];
    // 24-bit little-endian (width - 1) and (height - 1)
    vp8x_payload[4] = (w_minus_1 & 0xFF) as u8;
    vp8x_payload[5] = ((w_minus_1 >> 8) & 0xFF) as u8;
    vp8x_payload[6] = ((w_minus_1 >> 16) & 0xFF) as u8;
    vp8x_payload[7] = (h_minus_1 & 0xFF) as u8;
    vp8x_payload[8] = ((h_minus_1 >> 8) & 0xFF) as u8;
    vp8x_payload[9] = ((h_minus_1 >> 16) & 0xFF) as u8;

    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    let riff_size = 4u32 + 8u32 + vp8x_payload.len() as u32;
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(b"VP8X");
    out.extend_from_slice(&(vp8x_payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&vp8x_payload);
    out
}

fn encode_valid_raster(w: u32, h: u32, fmt: image::ImageFormat) -> Vec<u8> {
    let rgba = vec![128u8; (w as usize) * (h as usize) * 4];
    let img = image::RgbaImage::from_raw(w, h, rgba).expect("valid rgba");
    let dyn_img = match fmt {
        image::ImageFormat::Jpeg => {
            image::DynamicImage::ImageRgb8(image::DynamicImage::ImageRgba8(img).to_rgb8())
        }
        _ => image::DynamicImage::ImageRgba8(img),
    };
    let mut out = Cursor::new(Vec::new());
    dyn_img.write_to(&mut out, fmt).expect("encode valid image");
    out.into_inner()
}

/// Builds a raw RIFF/WAVE payload with fully controllable header fields for adversarial testing.
#[allow(clippy::too_many_arguments)]
fn build_raw_wav(
    audio_format: u16,
    channels: u16,
    sample_rate: u32,
    byte_rate: u32,
    block_align: u16,
    bits_per_sample: u16,
    declared_data_len: u32,
    actual_data: &[u8],
) -> Vec<u8> {
    let mut fmt_chunk = Vec::with_capacity(24);
    fmt_chunk.extend_from_slice(b"fmt ");
    fmt_chunk.extend_from_slice(&16u32.to_le_bytes());
    fmt_chunk.extend_from_slice(&audio_format.to_le_bytes());
    fmt_chunk.extend_from_slice(&channels.to_le_bytes());
    fmt_chunk.extend_from_slice(&sample_rate.to_le_bytes());
    fmt_chunk.extend_from_slice(&byte_rate.to_le_bytes());
    fmt_chunk.extend_from_slice(&block_align.to_le_bytes());
    fmt_chunk.extend_from_slice(&bits_per_sample.to_le_bytes());

    let mut data_chunk = Vec::with_capacity(8 + actual_data.len());
    data_chunk.extend_from_slice(b"data");
    data_chunk.extend_from_slice(&declared_data_len.to_le_bytes());
    data_chunk.extend_from_slice(actual_data);

    let riff_size = (4 + fmt_chunk.len() + data_chunk.len()) as u32;
    let mut out = Vec::with_capacity(12 + fmt_chunk.len() + data_chunk.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(&fmt_chunk);
    out.extend_from_slice(&data_chunk);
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

/// Builds a minimal valid 1-frame FLAC bitstream (16-bit, 1 channel, 44.1 kHz, 16 constant samples).
fn build_minimal_flac() -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"fLaC");
    out.push(0x80);
    out.extend_from_slice(&[0x00, 0x00, 34]);
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&[0x0A, 0xC4, 0x40, 0xF0]);
    out.extend_from_slice(&16u32.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]);

    let frame_start = out.len();
    out.push(0xFF);
    out.push(0xF8);
    out.push(0x69);
    out.push(0x08);
    out.push(0x00);
    out.push(15);
    out.push(flac_crc8(&out[frame_start..]));
    out.push(0x00);
    out.extend_from_slice(&256i16.to_be_bytes());
    let frame_crc = flac_crc16(&out[frame_start..]);
    out.extend_from_slice(&frame_crc.to_be_bytes());
    out
}

fn build_minimal_mp3() -> Vec<u8> {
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

fn build_ogg_page(
    header_type: u8,
    granule_pos: u64,
    serial: u32,
    seq: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut page = Vec::new();
    page.extend_from_slice(b"OggS");
    page.push(0);
    page.push(header_type);
    page.extend_from_slice(&granule_pos.to_le_bytes());
    page.extend_from_slice(&serial.to_le_bytes());
    page.extend_from_slice(&seq.to_le_bytes());
    let crc_pos = page.len();
    page.extend_from_slice(&0u32.to_le_bytes());
    page.push(1);
    page.push(payload.len() as u8);
    page.extend_from_slice(payload);
    let crc = ogg_crc32(&page);
    page[crc_pos..crc_pos + 4].copy_from_slice(&crc.to_le_bytes());
    page
}

fn build_minimal_ogg_flac() -> Vec<u8> {
    let raw_flac = build_minimal_flac();
    let streaminfo_block = &raw_flac[4..42];
    let audio_frame = &raw_flac[42..];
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

fn build_minimal_aac_adts() -> Vec<u8> {
    let frame: [u8; 14] = [
        0xFF, 0xF1, 0x50, 0x40, 0x01, 0xDF, 0xFC, 0x01, 0x18, 0x20, 0x07, 0xFF, 0xE0, 0x00,
    ];
    let mut out = Vec::with_capacity(frame.len() * 2);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&frame);
    out
}

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(len as usize);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

/// Builds a synthetic MP4 container, optionally injecting DRM (`pssh`, `encv`, `enca`, `sinf`).
fn build_synthetic_mp4(include_drm: bool, top_level_pssh_only: bool) -> Vec<u8> {
    let ftyp = mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isommp41");

    let mut mvhd_payload = vec![0u8; 100];
    mvhd_payload[12..16].copy_from_slice(&1000u32.to_be_bytes());
    mvhd_payload[16..20].copy_from_slice(&5000u32.to_be_bytes());
    let mvhd = mp4_box(b"mvhd", &mvhd_payload);

    let mut tkhd_v = vec![0u8; 84];
    tkhd_v[12..16].copy_from_slice(&1u32.to_be_bytes());
    tkhd_v[76..80].copy_from_slice(&(640u32 << 16).to_be_bytes());
    tkhd_v[80..84].copy_from_slice(&(360u32 << 16).to_be_bytes());
    let mut hdlr_v = vec![0u8; 24];
    hdlr_v[8..12].copy_from_slice(b"vide");
    let v_codec = if include_drm && !top_level_pssh_only {
        b"encv"
    } else {
        b"avc1"
    };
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

    let mut tkhd_a = vec![0u8; 84];
    tkhd_a[12..16].copy_from_slice(&2u32.to_be_bytes());
    let mut hdlr_a = vec![0u8; 24];
    hdlr_a[8..12].copy_from_slice(b"soun");
    let a_codec = if include_drm && !top_level_pssh_only {
        b"enca"
    } else {
        b"mp4a"
    };
    let mut a_sample = vec![0u8; 28];
    a_sample[16..18].copy_from_slice(&2u16.to_be_bytes());
    a_sample[24..26].copy_from_slice(&44100u16.to_be_bytes());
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
    if include_drm && !top_level_pssh_only {
        moov_children.extend_from_slice(&mp4_box(b"pssh", &[0u8; 20]));
    }
    let moov = mp4_box(b"moov", &moov_children);

    let mut out = [ftyp, moov].concat();
    if include_drm && top_level_pssh_only {
        out.extend_from_slice(&mp4_box(b"pssh", &[0u8; 20]));
    }
    out
}

fn ebml_vint_size(len: usize) -> Vec<u8> {
    if len < 0x7E {
        vec![0x80 | (len as u8)]
    } else {
        let v = (len as u16) | 0x4000;
        v.to_be_bytes().to_vec()
    }
}

fn ebml_element(id: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(id.len() + 2 + payload.len());
    out.extend_from_slice(id);
    out.extend_from_slice(&ebml_vint_size(payload.len()));
    out.extend_from_slice(payload);
    out
}

/// Builds a synthetic Matroska/WebM EBML container, optionally injecting `ContentEncryption` DRM.
fn build_synthetic_mkv(doctype: &str, include_drm: bool) -> Vec<u8> {
    let ebml_header = ebml_element(
        &[0x1A, 0x45, 0xDF, 0xA3],
        &ebml_element(&[0x42, 0x82], doctype.as_bytes()),
    );

    let mut audio_track_children = Vec::new();
    audio_track_children.extend_from_slice(&ebml_element(&[0xD7], &[2])); // TrackNumber = 2
    audio_track_children.extend_from_slice(&ebml_element(&[0x83], &[2])); // TrackType = audio (2)
    audio_track_children.extend_from_slice(&ebml_element(&[0x86], b"A_OPUS")); // CodecID
    let audio_settings = [
        ebml_element(&[0xB5], &48_000.0f32.to_be_bytes()),
        ebml_element(&[0x9F], &[2]),
    ]
    .concat();
    audio_track_children.extend_from_slice(&ebml_element(&[0xE1], &audio_settings));

    if include_drm {
        // ContentEncodings (0x6D80) -> ContentEncoding (0x6240) -> ContentEncryption (0x5035)
        let encryption = ebml_element(&[0x50, 0x35], &[0x47, 0xE1, 0x81, 0x05]);
        let encoding = ebml_element(&[0x62, 0x40], &encryption);
        let encodings = ebml_element(&[0x6D, 0x80], &encoding);
        audio_track_children.extend_from_slice(&encodings);
    }

    let track_entry = ebml_element(&[0xAE], &audio_track_children);
    let tracks = ebml_element(&[0x16, 0x54, 0xAE, 0x6B], &track_entry);
    let segment = ebml_element(&[0x18, 0x53, 0x80, 0x67], &tracks);

    [ebml_header, segment].concat()
}

// ===========================================================================
// 1. Image Codec & Decompression-Bomb Hardening (`image 0.25`)
// ===========================================================================

#[test]
fn image_codecs_reject_dimension_bombs_zero_dims_and_output_caps_across_png_jpeg_gif_webp() {
    let converter = BidirectionalFormatConverter::new();
    let over_max = MAX_IMAGE_DIMENSION + 1;

    // 1. Crafted PNG headers: 65535x65535, MAX_IMAGE_DIMENSION+1, 0x0, 0x1, 1x0.
    for (w, h) in [
        (65_535, 65_535),
        (over_max, 1),
        (1, over_max),
        (0, 0),
        (0, 10),
        (10, 0),
    ] {
        let png = build_crafted_png(w, h, 8, 6, &[]);
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Png,
                MediaFormat::RawRgba,
                png,
            ))
            .expect_err(&format!("crafted PNG {w}x{h} must fail closed"));
        assert!(
            matches!(err, ConversionError::InvalidDimensions { .. }),
            "expected InvalidDimensions for PNG {w}x{h}, got {err:?}"
        );
    }

    // 2. Crafted JPEG headers: 65535x65535 and > MAX_IMAGE_DIMENSION.
    for (w, h) in [(65_535u16, 65_535u16), (over_max as u16, 16), (0, 16)] {
        let jpeg = build_crafted_jpeg_header(w, h);
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Jpeg,
                MediaFormat::RawRgba,
                jpeg,
            ))
            .expect_err(&format!("crafted JPEG {w}x{h} must fail closed"));
        assert!(
            matches!(
                err,
                ConversionError::InvalidDimensions { .. } | ConversionError::MalformedInput(_)
            ),
            "unexpected error for crafted JPEG {w}x{h}: {err:?}"
        );
    }

    // 3. Crafted GIF headers: 65535x65535, > MAX_IMAGE_DIMENSION, 0x0.
    for (w, h) in [(65_535u16, 65_535u16), (over_max as u16, 4), (0, 0)] {
        let gif = build_crafted_gif(w, h);
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Gif,
                MediaFormat::RawRgba,
                gif,
            ))
            .expect_err(&format!("crafted GIF {w}x{h} must fail closed"));
        assert!(
            matches!(
                err,
                ConversionError::InvalidDimensions { .. }
                    | ConversionError::MalformedInput(_)
                    | ConversionError::OutputTooLarge { .. }
            ),
            "unexpected error for crafted GIF {w}x{h}: {err:?}"
        );
    }

    // 4. Crafted WebP VP8X headers: 65535x65535 and > MAX_IMAGE_DIMENSION.
    for (w, h) in [(65_535u32, 65_535u32), (over_max, 8), (8, over_max)] {
        let webp = build_crafted_webp_vp8x(w, h);
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Webp,
                MediaFormat::RawRgba,
                webp,
            ))
            .expect_err(&format!("crafted WebP {w}x{h} must fail closed"));
        assert!(
            matches!(
                err,
                ConversionError::InvalidDimensions { .. }
                    | ConversionError::MalformedInput(_)
                    | ConversionError::OutputTooLarge { .. }
            ),
            "unexpected error for crafted WebP {w}x{h}: {err:?}"
        );
    }

    // 5. Tight max_output_bytes rejects a valid 16x16 image (1024 RGBA bytes > 256 byte cap).
    let tight = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_output_bytes: 256,
        ..ConversionLimits::default()
    });
    for (media_fmt, img_fmt) in [
        (MediaFormat::Png, image::ImageFormat::Png),
        (MediaFormat::Jpeg, image::ImageFormat::Jpeg),
        (MediaFormat::Gif, image::ImageFormat::Gif),
        (MediaFormat::Webp, image::ImageFormat::WebP),
    ] {
        let encoded = encode_valid_raster(16, 16, img_fmt);
        let err = tight
            .convert(&ConversionRequest::new(
                media_fmt.clone(),
                MediaFormat::RawRgba,
                encoded,
            ))
            .expect_err(&format!(
                "{media_fmt:?} exceeding max_output_bytes must fail"
            ));
        assert!(
            matches!(err, ConversionError::OutputTooLarge { .. }),
            "expected OutputTooLarge for {media_fmt:?}, got {err:?}"
        );
    }
}

#[test]
fn png_rejects_idat_zlib_decompression_bomb_invalid_color_types_and_trailing_garbage() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Small 1x1 PNG whose IDAT zlib stream inflates to 2 MiB of zeros (decompression bomb).
    //    Expected scanline budget for 1x1 RGBA8 is only (1 * 4 + 1) = 5 bytes.
    let bomb_raw = vec![0u8; 2 * 1024 * 1024];
    let bomb_zlib = miniz_oxide::deflate::compress_to_vec_zlib(&bomb_raw, 9);
    assert!(
        bomb_zlib.len() < 8_192,
        "compressed bomb should be tiny (got {} bytes)",
        bomb_zlib.len()
    );
    let bomb_png = build_crafted_png(1, 1, 8, 6, &bomb_zlib);
    let err = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Png,
            MediaFormat::RawRgba,
            bomb_png,
        ))
        .expect_err("PNG IDAT decompression bomb must fail closed");
    assert!(
        matches!(err, ConversionError::OutputTooLarge { .. }),
        "expected OutputTooLarge for PNG IDAT bomb, got {err:?}"
    );

    // 2. Invalid PNG color types (1, 5, 7, 255) and invalid bit depths (0, 3, 17, 255).
    let tiny_idat = miniz_oxide::deflate::compress_to_vec_zlib(&[0u8; 16], 1);
    for (bit_depth, color_type) in [
        (8, 1),
        (8, 5),
        (8, 7),
        (8, 255),
        (0, 6),
        (3, 6),
        (17, 6),
        (16, 3), // indexed palette cannot be 16-bit per PNG spec
    ] {
        let bad_png = build_crafted_png(2, 2, bit_depth, color_type, &tiny_idat);
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Png,
                MediaFormat::RawRgba,
                bad_png,
            ))
            .expect_err(&format!(
                "invalid PNG bit_depth={bit_depth} color_type={color_type} must fail"
            ));
        assert!(
            matches!(err, ConversionError::MalformedInput(_)),
            "expected MalformedInput for bit_depth={bit_depth} color_type={color_type}, got {err:?}"
        );
    }

    // 3. Truncated PNG/JPEG/GIF/WebP bitstreams & trailing garbage never panic.
    for (media_fmt, img_fmt) in [
        (MediaFormat::Png, image::ImageFormat::Png),
        (MediaFormat::Jpeg, image::ImageFormat::Jpeg),
        (MediaFormat::Gif, image::ImageFormat::Gif),
        (MediaFormat::Webp, image::ImageFormat::WebP),
    ] {
        let valid = encode_valid_raster(4, 4, img_fmt);
        // Every prefix truncation up to len-1 must either fail cleanly or never panic.
        for cut in [
            0,
            1,
            4,
            8,
            12,
            valid.len() / 2,
            valid.len().saturating_sub(1),
        ] {
            let truncated = valid[..cut.min(valid.len())].to_vec();
            let res = converter.convert(&ConversionRequest::new(
                media_fmt.clone(),
                MediaFormat::RawRgba,
                truncated,
            ));
            if cut < 12 {
                assert!(
                    res.is_err(),
                    "heavily truncated {media_fmt:?} ({cut} bytes) must fail"
                );
            }
        }
        // Trailing garbage after a valid image must never panic or corrupt output dimensions.
        let mut with_trailing = valid.clone();
        with_trailing.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0xAA, 0x55]);
        if let Ok(decoded) = converter.convert(&ConversionRequest::new(
            media_fmt.clone(),
            MediaFormat::RawRgba,
            with_trailing,
        )) {
            assert_eq!(decoded.metadata.width, Some(4));
            assert_eq!(decoded.metadata.height, Some(4));
            assert_eq!(decoded.output_bytes.len(), 64);
            assert_eq!(decoded.trust, TrustLevel::UntrustedWebContent);
        }
    }
}

#[test]
fn image_codecs_deterministic_mutation_fuzzing_never_panics() {
    let converter = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_dimension: 256,
        max_output_bytes: 256 * 256 * 4,
        ..ConversionLimits::default()
    });
    let mut rng = SplitMix64::new(0x1A6E_C0DE_2026_0001);

    let seeds = [
        (
            MediaFormat::Png,
            encode_valid_raster(4, 4, image::ImageFormat::Png),
        ),
        (
            MediaFormat::Jpeg,
            encode_valid_raster(4, 4, image::ImageFormat::Jpeg),
        ),
        (
            MediaFormat::Gif,
            encode_valid_raster(4, 4, image::ImageFormat::Gif),
        ),
        (
            MediaFormat::Webp,
            encode_valid_raster(4, 4, image::ImageFormat::WebP),
        ),
    ];

    for (fmt, seed_bytes) in &seeds {
        for _ in 0..40 {
            let flips = 1 + rng.gen_range(8);
            let mutated = rng.mutate_copy(seed_bytes, flips);
            let _ = converter.convert(&ConversionRequest::new(
                fmt.clone(),
                MediaFormat::RawRgba,
                mutated,
            ));
        }
        for _ in 0..20 {
            let random = rng.gen_bytes(128);
            let _ = converter.convert(&ConversionRequest::new(
                fmt.clone(),
                MediaFormat::RawRgba,
                random,
            ));
        }
    }
}

// ===========================================================================
// 2. Markdown & HTML Sanitization (`pulldown-cmark 0.13` + `ammonia 4.2`)
// ===========================================================================

#[test]
fn markdown_and_html_ammonia_strip_nested_obfuscated_xss_svg_mathml_comments_and_preserve_code() {
    let converter = BidirectionalFormatConverter::new();

    // Adversarial Markdown combining GFM features, nested/obfuscated XSS, SVG/MathML smuggling,
    // HTML & conditional comments, bidi overrides, malicious input types, and exact-indented code.
    let adversarial_md = concat!(
        "# Security Audit \u{202E}txt.exe\u{202C}\n\n",
        "<!-- <script>alert('comment')</script> -->\n",
        "<!--[if IE]><script>alert('cond')</script><![endif]-->\n\n",
        "<ScRiPt>alert(1)</ScRiPt>\n",
        "<scr<script>ipt>alert(2)</scr</script>ipt>\n",
        "<img src=x onerror=\"alert(3)\" onload='alert(4)'>\n",
        "<svg onload=alert(5)><script>alert(6)</script><foreignObject><iframe src=\"javascript:alert(7)\"></iframe></foreignObject></svg>\n",
        "<math><mtext><img src=x onerror=alert(8)></mtext></math>\n",
        "<iframe src=\"https://evil.test/frame\"></iframe>\n",
        "<object data=\"javascript:alert(9)\"></object>\n",
        "<embed src=\"data:text/html,<script>alert(10)</script>\">\n",
        "<form action=\"https://evil.test/phish\"><input type=\"text\" name=\"pw\"><input type=\"password\"></form>\n",
        "<div onfocus=\"alert(11)\" onanimationstart=\"alert(12)\" style=\"background:url(javascript:alert(13))\">styled</div>\n\n",
        "[js1](javascript:alert(14))\n",
        "[js2](JaVaScRiPt:alert(15))\n",
        "[js3](&#x6a;avascript:alert(16))\n",
        "[vbs](vbscript:msgbox(17))\n",
        "[data](data:text/html;base64,PHNjcmlwdD5hbGVydCgxOCk8L3NjcmlwdD4=)\n",
        "[safe](https://example.org/safe?x=1&y=2)\n\n",
        "- [x] Completed task\n",
        "- [ ] Pending task\n\n",
        "```python\n",
        "def verify_indent(items):\n",
        "    for item in items:\n",
        "\t    if item:\n",
        "            # 12 spaces preserved\n",
        "            return \"<script>not_executed</script>\"\n",
        "```\n"
    );

    let mut req = ConversionRequest::new(
        MediaFormat::Markdown,
        MediaFormat::Html,
        adversarial_md.as_bytes().to_vec(),
    );
    req.provenance = "https://untrusted.example/xss.md".to_owned();
    let res = converter
        .convert(&req)
        .expect("adversarial Markdown -> Html must succeed safely");
    assert_eq!(res.route, ConversionRoute::PureRustInProcess);
    assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(res.provenance, "https://untrusted.example/xss.md");

    let html = String::from_utf8(res.output_bytes.clone()).expect("valid UTF-8");
    let lower = html.to_ascii_lowercase();

    // Dangerous tags, event handlers, schemes, and comments must be completely stripped.
    for forbidden in [
        "<script",
        "</script",
        "<svg",
        "<math",
        "<foreignobject",
        "<iframe",
        "<object",
        "<embed",
        "<form",
        "onerror=",
        "onload=",
        "onfocus=",
        "onanimationstart=",
        "javascript:",
        "vbscript:",
        "data:text/html",
        "<!--",
        "type=\"text\"",
        "type=\"password\"",
    ] {
        assert!(
            !lower.contains(forbidden),
            "forbidden XSS token {forbidden:?} survived sanitization in:\n{html}"
        );
    }

    // Safe link, GFM task list checkboxes, and 100% code indentation must survive.
    assert!(
        html.contains("https://example.org/safe?x=1&amp;y=2"),
        "safe link must survive: {html}"
    );
    assert!(
        html.contains("type=\"checkbox\""),
        "GFM task list checkbox should survive: {html}"
    );
    assert!(
        html.contains("def verify_indent(items):\n    for item in items:\n\t    if item:\n            # 12 spaces preserved"),
        "100% <pre><code> indentation must be preserved: {html}"
    );

    // Direct Html -> Html sanitization must also filter malicious `code` classes and non-checkbox inputs.
    let dirty_html = concat!(
        "<html><body>",
        "<input type=\"text\" value=\"phish\">",
        "<input type=\"checkbox\" checked disabled onclick=\"evil()\">",
        "<pre><code class=\"language-rust evil-class js-hook\" onmouseover=\"alert(1)\">",
        "    fn keep_indent() {\n\t    let v = 1;\n    }",
        "</code></pre>",
        "<a href=\"  JaVaScRiPt:alert(1)\">bad</a>",
        "<svg><desc><![CDATA[</desc><script>alert(1)</script>]]></svg>",
        "</body></html>"
    );
    let clean_res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Html,
            MediaFormat::Html,
            dirty_html.as_bytes().to_vec(),
        ))
        .expect("Html -> Html sanitization must succeed");
    assert_eq!(clean_res.trust, TrustLevel::UntrustedWebContent);
    let clean_html = String::from_utf8(clean_res.output_bytes).expect("valid UTF-8");
    let clean_lower = clean_html.to_ascii_lowercase();
    assert!(!clean_lower.contains("<script"));
    assert!(!clean_lower.contains("<svg"));
    assert!(!clean_lower.contains("onclick="));
    assert!(!clean_lower.contains("onmouseover="));
    assert!(!clean_lower.contains("javascript:"));
    assert!(!clean_lower.contains("type=\"text\""));
    assert!(!clean_html.contains("evil-class"));
    assert!(!clean_html.contains("js-hook"));
    assert!(clean_html.contains("class=\"language-rust\""));
    assert!(clean_html.contains("    fn keep_indent() {\n\t    let v = 1;\n    }"));
}

#[test]
fn markdown_deeply_nested_lists_and_blockquotes_never_overflow_stack_and_preserve_taint() {
    let converter = BidirectionalFormatConverter::new();

    // 256-level nested blockquotes + 256-level nested lists + code block.
    let mut deep_md = String::new();
    for _ in 0..256 {
        deep_md.push_str("> ");
    }
    deep_md.push_str("Deep quote leaf\n\n");
    for depth in 0..256 {
        for _ in 0..depth {
            deep_md.push_str("  ");
        }
        deep_md.push_str("- item\n");
    }
    deep_md.push_str("\n```rust\n    let ok = true;\n```\n");

    for target in [MediaFormat::Html, MediaFormat::PlainText] {
        let res = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Markdown,
                target.clone(),
                deep_md.as_bytes().to_vec(),
            ))
            .expect("deeply nested Markdown must convert without stack overflow");
        assert_eq!(res.trust, TrustLevel::UntrustedWebContent);
        let text = String::from_utf8(res.output_bytes).expect("valid UTF-8");
        assert!(text.contains("Deep quote leaf"));
        assert!(text.contains("    let ok = true;"));
    }
}

// ===========================================================================
// 3. CSV & WAV Codec Edge Cases (`csv 1.4` + `hound 3.5`)
// ===========================================================================

#[test]
fn csv_handles_embedded_nul_crlf_multibyte_utf8_roundtrip_and_rejects_malformed_or_oversized() {
    let converter = BidirectionalFormatConverter::new();

    // 1. Embedded NUL, mixed CRLF/LF/CR, multibyte UTF-8 (CJK, emoji, Arabic, bidi), quotes, commas.
    let tricky_json = serde_json::json!([
        {
            "nul_field": "before\u{0000}after",
            "crlf_field": "row1\r\nrow2\rrow3\nrow4",
            "utf8_field": "日本語 🧪 مرحبا \u{202E}bidi\u{202C} café",
            "quote_field": "\"\"quoted,field\"\"",
            "formula": "=1+1"
        }
    ]);
    let csv_res = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Json,
            MediaFormat::Csv,
            serde_json::to_vec(&tricky_json).expect("serialize json"),
        ))
        .expect("Json -> Csv with NUL/CRLF/UTF-8 must succeed");
    assert_eq!(csv_res.trust, TrustLevel::UntrustedWebContent);

    let json_back = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            csv_res.output_bytes.clone(),
        ))
        .expect("Csv -> Json round-trip must succeed");
    assert_eq!(json_back.trust, TrustLevel::UntrustedWebContent);
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_back.output_bytes).expect("valid JSON");
    assert_eq!(parsed, tricky_json);

    // 2. Csv -> Csv normalization preserves embedded NUL and multibyte UTF-8.
    let csv_norm = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Csv,
            csv_res.output_bytes,
        ))
        .expect("Csv -> Csv must succeed");
    let json_after_norm = converter
        .convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            csv_norm.output_bytes,
        ))
        .expect("Csv -> Json after Csv -> Csv must succeed");
    let parsed_after_norm: serde_json::Value =
        serde_json::from_slice(&json_after_norm.output_bytes).expect("valid JSON");
    assert_eq!(parsed_after_norm, tricky_json);

    // 3. Malformed CSV quoting variants must fail closed.
    for bad_csv in [
        "a,b\n\"unclosed quote",
        "a,b\n\"ok\"garbage,2",
        "a,b\nmid\"quote,2",
        "a,b\n\"\"\"odd,2",
        "a,b\n1,2,3\n", // ragged wide row (> header count)
    ] {
        let err = converter
            .convert(&ConversionRequest::new(
                MediaFormat::Csv,
                MediaFormat::Json,
                bad_csv.as_bytes().to_vec(),
            ))
            .expect_err(&format!("malformed/wide CSV {bad_csv:?} must fail"));
        assert!(
            matches!(err, ConversionError::MalformedInput(_)),
            "expected MalformedInput for {bad_csv:?}, got {err:?}"
        );
    }

    // 4. Oversized row count, column count, and max_output_bytes enforcement.
    let tight = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_csv_rows: 3,
        max_csv_columns: 2,
        max_output_bytes: 32,
        ..ConversionLimits::default()
    });
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a,b\n1,2\n3,4\n5,6\n".to_vec(),
        )),
        Err(ConversionError::MalformedInput(_))
    ));
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Csv,
            MediaFormat::Json,
            b"a,b,c\n1,2,3\n".to_vec(),
        )),
        Err(ConversionError::MalformedInput(_))
    ));
    let big_cell_json = serde_json::json!([{"a": "x".repeat(64)}]);
    assert!(matches!(
        tight.convert(&ConversionRequest::new(
            MediaFormat::Json,
            MediaFormat::Csv,
            serde_json::to_vec(&big_cell_json).expect("json"),
        )),
        Err(ConversionError::OutputTooLarge { .. })
    ));
}

#[test]
fn wav_hound_rejects_malformed_headers_invalid_rates_channels_truncated_and_oversized_data() {
    let limits = ConversionLimits::default();

    // 1. Short / invalid magic / RIFF size exceeding buffer.
    for bad in [
        &[][..],
        b"RIFF",
        b"NOPE\x24\x00\x00\x00WAVEfmt ",
        &[0u8; 44][..],
    ] {
        assert!(
            matches!(
                decode_wav_pcm(bad, limits),
                Err(ConversionError::MalformedInput(_))
            ),
            "bad WAV header must fail"
        );
    }

    // 2. Zero / under-min / over-max sample rates.
    for bad_sr in [
        0u32,
        MIN_WAV_SAMPLE_RATE - 1,
        MAX_WAV_SAMPLE_RATE + 1,
        u32::MAX,
    ] {
        let block_align = 2u16;
        let byte_rate = bad_sr.saturating_mul(u32::from(block_align));
        let wav = build_raw_wav(1, 1, bad_sr, byte_rate, block_align, 16, 4, &[0u8; 4]);
        assert!(
            matches!(
                decode_wav_pcm(&wav, limits),
                Err(ConversionError::MalformedInput(_))
            ),
            "invalid sample_rate {bad_sr} must fail"
        );
    }

    // 3. Zero and > MAX_WAV_CHANNELS channel counts.
    for bad_ch in [0u16, MAX_WAV_CHANNELS + 1, 64, u16::MAX] {
        let block_align = bad_ch.saturating_mul(2);
        let byte_rate = 44_100u32.saturating_mul(u32::from(block_align));
        let wav = build_raw_wav(1, bad_ch, 44_100, byte_rate, block_align, 16, 0, &[]);
        assert!(
            matches!(
                decode_wav_pcm(&wav, limits),
                Err(ConversionError::MalformedInput(_))
            ),
            "invalid channel count {bad_ch} must fail"
        );
    }

    // 4. Invalid bit depths, unsupported format tags (ADPCM=2, ALAW=6, MULAW=7, MP3=85),
    //    and mismatched block_align / byte_rate.
    for bad_bps in [0u16, 4, 12, 64] {
        let wav = build_raw_wav(1, 1, 44_100, 88_200, 2, bad_bps, 4, &[0u8; 4]);
        assert!(matches!(
            decode_wav_pcm(&wav, limits),
            Err(ConversionError::MalformedInput(_))
        ));
    }
    for bad_fmt in [0u16, 2, 6, 7, 85, 0xFFFE] {
        let wav = build_raw_wav(bad_fmt, 1, 44_100, 88_200, 2, 16, 4, &[0u8; 4]);
        assert!(
            matches!(
                decode_wav_pcm(&wav, limits),
                Err(ConversionError::MalformedInput(_))
            ),
            "unsupported audio_format {bad_fmt} must fail"
        );
    }
    // Mismatched block_align (says 4 instead of 2).
    let bad_align = build_raw_wav(1, 1, 44_100, 88_200, 4, 16, 4, &[0u8; 4]);
    assert!(matches!(
        decode_wav_pcm(&bad_align, limits),
        Err(ConversionError::MalformedInput(_))
    ));
    // Mismatched byte_rate (says 12345 instead of 88200).
    let bad_rate = build_raw_wav(1, 1, 44_100, 12_345, 2, 16, 4, &[0u8; 4]);
    assert!(matches!(
        decode_wav_pcm(&bad_rate, limits),
        Err(ConversionError::MalformedInput(_))
    ));

    // 5. Truncated data chunk (declares 1024 bytes, provides 4) & oversized PCM claim (u32::MAX).
    let truncated_data = build_raw_wav(1, 1, 44_100, 88_200, 2, 16, 1024, &[0u8; 4]);
    assert!(matches!(
        decode_wav_pcm(&truncated_data, limits),
        Err(ConversionError::MalformedInput(_))
    ));
    let huge_claim = build_raw_wav(1, 1, 44_100, 88_200, 2, 16, u32::MAX, &[0u8; 4]);
    assert!(matches!(
        decode_wav_pcm(&huge_claim, limits),
        Err(ConversionError::MalformedInput(_))
    ));

    // 6. Tight max_output_bytes rejects valid WAV whose data chunk exceeds output cap.
    let valid_wav =
        encode_wav_pcm(44_100, 2, 16, &[0x11u8; 128], limits).expect("encode valid wav");
    let tight = ConversionLimits {
        max_output_bytes: 64,
        ..ConversionLimits::default()
    };
    assert!(matches!(
        decode_wav_pcm(&valid_wav, tight),
        Err(ConversionError::OutputTooLarge { .. })
    ));

    // 7. 32-bit IEEE float WAV with special float samples (0.0, -0.0, subnormal, NaN, Inf) never panics.
    let mut float_bytes = Vec::new();
    for s in [
        0.0f32,
        -0.0,
        1e-40,
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
    ] {
        float_bytes.extend_from_slice(&s.to_le_bytes());
    }
    let float_wav = build_raw_wav(
        3,
        1,
        48_000,
        48_000 * 4,
        4,
        32,
        float_bytes.len() as u32,
        &float_bytes,
    );
    let parsed_float = decode_wav_pcm(&float_wav, limits).expect("32-bit float WAV must decode");
    assert_eq!(parsed_float.header.audio_format, 3);
    assert_eq!(parsed_float.pcm_data.len(), float_bytes.len());

    // 8. Deterministic WAV mutation fuzzing never panics.
    let mut rng = SplitMix64::new(0x5741_5646_555A_0003);
    for _ in 0..80 {
        let flips = 1 + rng.gen_range(6);
        let mutated = rng.mutate_copy(&valid_wav, flips);
        let _ = decode_wav_pcm(&mutated, limits);
    }
}

// ===========================================================================
// 4. Symphonia 0.6 (`#[cfg(feature = "media")]`) & `--no-default-features` Parity
// ===========================================================================

#[cfg(feature = "media")]
#[test]
fn symphonia_rejects_malformed_truncated_oversized_and_spoofed_media_without_panicking() {
    use file_normalizer::SymphoniaAudioDecoder;

    let decoder = SymphoniaAudioDecoder;
    let converter = BidirectionalFormatConverter::new();
    let limits = AudioDecodeLimits::default();

    // 1. Empty, truncated, and corrupted bitstreams across MP3, WAV, OGG, FLAC, AAC, MP4, MKV.
    let valid_fixtures: [(&str, Option<&str>, Vec<u8>); 7] = [
        ("flac", Some("audio/flac"), build_minimal_flac()),
        ("mp3", Some("audio/mpeg"), build_minimal_mp3()),
        ("ogg", Some("audio/ogg"), build_minimal_ogg_flac()),
        ("aac", Some("audio/aac"), build_minimal_aac_adts()),
        (
            "wav",
            Some("audio/wav"),
            encode_wav_pcm(44_100, 1, 16, &[0u8; 64], ConversionLimits::default()).expect("wav"),
        ),
        ("mp4", Some("video/mp4"), build_synthetic_mp4(false, false)),
        (
            "mkv",
            Some("video/x-matroska"),
            build_synthetic_mkv("matroska", false),
        ),
    ];

    for (label, mime, bytes) in &valid_fixtures {
        // Empty input always fails closed.
        assert!(
            decoder
                .decode_audio(&[], *mime, "https://example.org/empty", limits)
                .is_err(),
            "empty {label} must fail"
        );
        assert!(
            decoder
                .probe_tracks(&[], *mime, "https://example.org/empty", limits)
                .is_err(),
            "empty {label} probe must fail"
        );

        // Prefix truncations must never panic.
        for cut in [1, 3, 4, 8, 12, bytes.len() / 2] {
            let slice = &bytes[..cut.min(bytes.len())];
            let _ = decoder.decode_audio(slice, *mime, "https://example.org/trunc", limits);
            let _ = decoder.inspect_audio(slice, *mime, "https://example.org/trunc", limits);
            let _ = decoder.probe_tracks(slice, *mime, "https://example.org/trunc", limits);
        }
    }

    // 1b. Explicit regression test for symphonia-format-riff u16 overflow:
    //     channels = 32768, bits_per_sample = 16 -> 32768 * 2 overflows u16.
    let overflow_wav = build_raw_wav(1, 32_768, 44_100, 88_200, 2, 16, 4, &[0u8; 4]);
    assert!(
        decoder
            .decode_audio(
                &overflow_wav,
                Some("audio/wav"),
                "https://example.org/overflow.wav",
                limits
            )
            .is_err(),
        "crafted WAV with u16 channel*bps overflow must fail closed without panicking"
    );
    assert!(
        decoder
            .probe_tracks(
                &overflow_wav,
                Some("audio/wav"),
                "https://example.org/overflow.wav",
                limits
            )
            .is_err(),
        "probe_tracks on crafted overflow WAV must fail closed without panicking"
    );

    // 2. Fake MIME types vs. magic bytes (HTML/PNG bytes disguised as audio/mpeg or audio/flac).
    let fake_png = encode_valid_raster(2, 2, image::ImageFormat::Png);
    let fake_html = b"<!DOCTYPE html><html><body><script>alert(1)</script></body></html>";
    for (payload, spoofed_mime) in [
        (fake_png.as_slice(), "audio/mpeg"),
        (fake_png.as_slice(), "audio/flac"),
        (fake_html.as_slice(), "audio/ogg"),
        (fake_html.as_slice(), "audio/aac"),
        (fake_html.as_slice(), "audio/wav"),
    ] {
        assert!(
            decoder
                .decode_audio(
                    payload,
                    Some(spoofed_mime),
                    "https://example.org/spoof",
                    limits
                )
                .is_err(),
            "non-audio payload spoofed as {spoofed_mime} must fail closed"
        );
    }

    // Valid FLAC magic bytes beat a spoofed `.txt` extension in MediaFormat::detect.
    let flac = build_minimal_flac();
    assert_eq!(
        MediaFormat::detect(&flac, Some("innocent.txt")),
        Some(MediaFormat::Flac)
    );
    // Feeding FLAC bytes with a mismatched MIME hint (`audio/mpeg`) must never panic.
    let _ = decoder.decode_audio(
        &flac,
        Some("audio/mpeg"),
        "https://example.org/mismatch",
        limits,
    );

    // 3. Oversized input buffer and tight decoded PCM cap (decompression-bomb defense).
    let tiny_input_limit = AudioDecodeLimits {
        max_input_bytes: 16,
        max_decoded_pcm_bytes: 1024 * 1024,
    };
    assert!(
        decoder
            .decode_audio(
                &flac,
                Some("audio/flac"),
                "https://example.org/big",
                tiny_input_limit
            )
            .is_err(),
        "input exceeding max_input_bytes must fail closed"
    );

    let tiny_pcm_limit = AudioDecodeLimits {
        max_input_bytes: 1024 * 1024,
        max_decoded_pcm_bytes: 4, // 16 samples * 2 bytes = 32 bytes > 4 byte cap
    };
    let bomb_err = decoder
        .decode_audio(
            &flac,
            Some("audio/flac"),
            "https://example.org/bomb",
            tiny_pcm_limit,
        )
        .expect_err("decoded PCM exceeding max_decoded_pcm_bytes must fail closed");
    assert!(
        bomb_err.to_string().contains("exceeds limit"),
        "expected limit error, got: {bomb_err}"
    );

    // Tight converter output limit also blocks MP3/FLAC -> Wav decompression bombs.
    let tight_converter = BidirectionalFormatConverter::with_limits(ConversionLimits {
        max_output_bytes: 16,
        ..ConversionLimits::default()
    });
    assert!(
        tight_converter
            .convert(&ConversionRequest::new(
                MediaFormat::Flac,
                MediaFormat::Wav,
                flac.clone(),
            ))
            .is_err()
    );

    // 4. Deterministic PRNG mutation fuzzing over Symphonia audio formats (zero panics).
    let mut rng = SplitMix64::new(0x5359_4D50_484F_0004);
    for (_, mime, seed) in &valid_fixtures {
        for _ in 0..30 {
            let flips = 1 + rng.gen_range(8);
            let mutated = rng.mutate_copy(seed, flips);
            let _ = decoder.decode_audio(&mutated, *mime, "https://example.org/fuzz", limits);
        }
    }
    for _ in 0..30 {
        let garbage = rng.gen_bytes(256);
        for fmt in [
            MediaFormat::Mp3,
            MediaFormat::Flac,
            MediaFormat::Ogg,
            MediaFormat::Aac,
        ] {
            let _ = converter.convert(&ConversionRequest::new(
                fmt,
                MediaFormat::Wav,
                garbage.clone(),
            ));
        }
    }
}

#[test]
fn drm_containers_mp4_and_mkv_fail_closed_with_zero_audio_bypass_and_preserve_taint() {
    let vn = VideoNormalizer::new();
    let normalizer = UniversalNormalizer::default();

    let drm_cases: [(&str, &str, Vec<u8>); 3] = [
        (
            "mp4_encv_enca_pssh",
            "video/mp4",
            build_synthetic_mp4(true, false),
        ),
        (
            "mp4_top_level_pssh",
            "video/mp4",
            build_synthetic_mp4(true, true),
        ),
        (
            "mkv_content_encryption",
            "video/x-matroska",
            build_synthetic_mkv("matroska", true),
        ),
    ];

    for (label, mime, bytes) in drm_cases {
        let uri = format!("https://example.org/{label}");
        let manifest = vn
            .normalize_container_bytes(&uri, Some(mime), &bytes)
            .expect("DRM container should return structured diagnostic manifest");
        assert!(
            manifest.is_drm_protected(),
            "{label} must be flagged as DRM-protected"
        );
        assert!(
            manifest
                .diagnostics
                .iter()
                .any(|d| d.code == VideoDiagnosticCode::DrmProtected),
            "{label} must emit VideoDiagnosticCode::DrmProtected"
        );
        assert!(
            manifest.untrusted_source,
            "{label} manifest must remain untrusted"
        );
        assert!(
            vn.extract_handoff_audio_tracks(&bytes, &manifest)
                .is_empty(),
            "{label} must never bypass DRM into Symphonia audio handoff"
        );

        let fc = normalizer
            .normalize_bytes(&uri, Some(label), mime, &bytes)
            .expect("UniversalNormalizer should emit diagnostic bundle for DRM video");
        assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(fc.bundle.provenance, uri);
        assert_eq!(fc.manifests.videos.len(), 1);
        assert!(
            fc.manifests.audios.is_empty(),
            "{label} must produce empty audio_manifest on DRM video"
        );
    }

    // Oversized video container triggers SizeLimitExceeded diagnostic without panicking.
    let tiny_vn = VideoNormalizer::new()
        .with_limits(VideoExtractionLimits::default().with_max_file_bytes(16));
    let clear_mp4 = build_synthetic_mp4(false, false);
    let oversized_manifest = tiny_vn
        .normalize_container_bytes(
            "https://example.org/huge.mp4",
            Some("video/mp4"),
            &clear_mp4,
        )
        .expect("oversized video should return diagnostic manifest");
    assert!(
        oversized_manifest
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::SizeLimitExceeded)
    );
}

#[test]
fn universal_normalizer_audio_video_dispatch_enforces_taint_ssrf_and_feature_parity() {
    let normalizer = UniversalNormalizer::default();
    let wav =
        encode_wav_pcm(44_100, 1, 16, &[0x20u8; 64], ConversionLimits::default()).expect("wav");
    let mp4 = build_synthetic_mp4(false, false);

    // 1. SSRF / disallowed URI schemes must be rejected even for audio/* and video/* payloads.
    for bad_uri in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:audio/wav;base64,AAAA",
        "http://127.0.0.1/secret.wav",
        "http://169.254.169.254/latest/meta-data/",
        "",
    ] {
        assert!(
            matches!(
                normalizer.normalize_bytes(bad_uri, Some("clip.wav"), "audio/wav", &wav),
                Err(NormalizerError::InvalidSourceUri(_))
            ),
            "audio/wav must reject disallowed URI {bad_uri:?}"
        );
        assert!(
            matches!(
                normalizer.normalize_bytes(bad_uri, Some("clip.mp4"), "video/mp4", &mp4),
                Err(NormalizerError::InvalidSourceUri(_))
            ),
            "video/mp4 must reject disallowed URI {bad_uri:?}"
        );
    }

    // 2. Oversized UniversalNormalizer cap rejects audio/* and video/* payloads cleanly.
    let bounded = UniversalNormalizer::default().with_max_bytes(16);
    assert!(matches!(
        bounded.normalize_bytes(
            "https://example.org/clip.wav",
            Some("clip.wav"),
            "audio/wav",
            &wav,
        ),
        Err(NormalizerError::ConversionFailed(_))
    ));
    assert!(matches!(
        bounded.normalize_bytes(
            "https://example.org/clip.mp4",
            Some("clip.mp4"),
            "video/mp4",
            &mp4,
        ),
        Err(NormalizerError::ConversionFailed(_))
    ));

    // 3. WavFallbackAudioDecoder always handles WAV and degrades compressed audio gracefully
    //    regardless of whether `feature = "media"` is compiled in.
    let fallback = WavFallbackAudioDecoder;
    let decoded_wav = fallback
        .decode_audio(
            &wav,
            Some("audio/wav"),
            "https://example.org/tone.wav",
            AudioDecodeLimits::default(),
        )
        .expect("WavFallbackAudioDecoder must decode WAV");
    assert_eq!(decoded_wav.info.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(decoded_wav.info.sample_rate, 44_100);

    for (mime, payload) in [
        ("audio/flac", build_minimal_flac()),
        ("audio/mpeg", build_minimal_mp3()),
        ("audio/ogg", build_minimal_ogg_flac()),
        ("audio/aac", build_minimal_aac_adts()),
    ] {
        let err = fallback
            .decode_audio(
                &payload,
                Some(mime),
                "https://example.org/compressed",
                AudioDecodeLimits::default(),
            )
            .expect_err("WavFallbackAudioDecoder must reject compressed audio cleanly");
        assert!(
            matches!(err, NormalizerError::ConversionFailed(_)),
            "expected ConversionFailed, got {err:?}"
        );
        assert!(
            err.to_string().contains("media"),
            "diagnostic should explain optional 'media' feature: {err}"
        );
    }

    // 4. Under `feature = "media"`, UniversalNormalizer dispatches compressed audio via Symphonia
    //    and preserves UntrustedWebContent taint.
    #[cfg(feature = "media")]
    {
        let flac = build_minimal_flac();
        let fc = normalizer
            .normalize_bytes(
                "https://example.org/track.flac",
                Some("track.flac"),
                "audio/flac",
                &flac,
            )
            .expect("audio/flac must normalize when media feature is enabled");
        assert_eq!(fc.bundle.trust, TrustLevel::UntrustedWebContent);
        assert_eq!(fc.bundle.provenance, "https://example.org/track.flac");
        assert_eq!(fc.manifests.audios.len(), 1);
        assert!(fc.bundle.markdown.contains("44100Hz"));
    }

    // 5. Under `--no-default-features` (no `media` feature), compressed audio degrades gracefully
    //    with structured errors/fallback descriptors and zero panics.
    #[cfg(not(feature = "media"))]
    {
        let converter = BidirectionalFormatConverter::new();
        for (fmt, mime, payload) in [
            (MediaFormat::Flac, "audio/flac", build_minimal_flac()),
            (MediaFormat::Mp3, "audio/mpeg", build_minimal_mp3()),
            (MediaFormat::Ogg, "audio/ogg", build_minimal_ogg_flac()),
            (MediaFormat::Aac, "audio/aac", build_minimal_aac_adts()),
        ] {
            assert!(!BidirectionalFormatConverter::can_convert_in_process(
                &fmt,
                &MediaFormat::Wav
            ));

            // default_audio_decoder() returns structured feature-disabled diagnostic.
            let dec_err = default_audio_decoder()
                .decode_audio(
                    &payload,
                    Some(mime),
                    "https://example.org/audio",
                    AudioDecodeLimits::default(),
                )
                .expect_err("compressed audio must error cleanly without media feature");
            assert!(dec_err.to_string().contains("media"));

            // UniversalNormalizer degrades gracefully with ConversionFailed.
            let norm_err = normalizer
                .normalize_bytes("https://example.org/audio", None, mime, &payload)
                .expect_err(
                    "UniversalNormalizer must fail closed on compressed audio without media",
                );
            assert!(matches!(norm_err, NormalizerError::ConversionFailed(_)));

            // Phone/Tablet fail closed with MobileFallbackDenied; Desktop returns shell-free argv.
            let mut mobile_req =
                ConversionRequest::new(fmt.clone(), MediaFormat::Wav, payload.clone());
            mobile_req.device_class = DeviceClass::Phone;
            assert!(matches!(
                converter.convert(&mobile_req),
                Err(ConversionError::MobileFallbackDenied { .. })
            ));

            let mut desktop_req = ConversionRequest::new(fmt, MediaFormat::Wav, payload);
            desktop_req.device_class = DeviceClass::Desktop;
            let desktop_res = converter
                .convert(&desktop_req)
                .expect("Desktop fallback descriptor should succeed");
            assert!(matches!(
                desktop_res.route,
                ConversionRoute::RequiresDesktopConverterFallback { .. }
            ));
            assert_eq!(desktop_res.trust, TrustLevel::UntrustedWebContent);
        }
    }
}
