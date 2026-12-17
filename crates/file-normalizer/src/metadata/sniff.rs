use crate::bundle::NormalizedBundle;
use crate::converter::{ConversionLimits, MediaFormat, MediaMetadata, parse_wav_header};
use crate::video::{VideoExtractionLimits, inspect_video_container};

use super::embedded::find_subslice;
use super::{
    ArchiveMetadata, AudioMetadata, DocumentMetadata, ImageMetadata, MediaProperties,
    MetadataInspectionConfig, VideoMetadata,
};

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Detects a [`MediaFormat`] strictly from payload magic bytes or structural header sniffing
/// (ignoring filename extensions so spoofing can be detected independently).
pub(super) fn sniff_magic_format(bytes: &[u8]) -> Option<MediaFormat> {
    if bytes.starts_with(&PNG_SIG) {
        return Some(MediaFormat::Png);
    }
    if bytes.starts_with(web_engine::recorder::PFS_MAGIC) {
        return Some(MediaFormat::PngFrameSequence);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" {
        if &bytes[8..12] == b"WAVE" {
            return Some(MediaFormat::Wav);
        }
        if &bytes[8..12] == b"AVI " {
            return Some(MediaFormat::AviPng);
        }
        if &bytes[8..12] == b"WEBP" {
            return Some(MediaFormat::ExternalMedia("webp".to_owned()));
        }
    }
    if bytes.len() >= 3 && &bytes[0..2] == b"P6" && bytes[2].is_ascii_whitespace() {
        return Some(MediaFormat::Ppm);
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(MediaFormat::ExternalMedia("jpeg".to_owned()));
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(MediaFormat::ExternalMedia("gif".to_owned()));
    }
    if bytes.len() >= 26 && &bytes[0..2] == b"BM" {
        return Some(MediaFormat::ExternalMedia("bmp".to_owned()));
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some(MediaFormat::ExternalMedia("mp4".to_owned()));
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let head = &bytes[..bytes.len().min(64)];
        if head.windows(8).any(|w| w == b"matroska") {
            return Some(MediaFormat::ExternalMedia("mkv".to_owned()));
        }
        return Some(MediaFormat::ExternalMedia("webm".to_owned()));
    }
    if bytes.starts_with(b"%PDF-") {
        return Some(MediaFormat::ExternalMedia("pdf".to_owned()));
    }
    if bytes.starts_with(b"fLaC") {
        return Some(MediaFormat::ExternalMedia("flac".to_owned()));
    }
    if bytes.starts_with(b"OggS") {
        return Some(MediaFormat::ExternalMedia("ogg".to_owned()));
    }
    if bytes.starts_with(b"ID3")
        || (bytes.len() >= 2
            && bytes[0] == 0xFF
            && matches!(bytes[1] & 0xE0, 0xE0)
            && matches!(bytes[1], 0xFB | 0xF3 | 0xF2 | 0xFA))
    {
        return Some(MediaFormat::ExternalMedia("mp3".to_owned()));
    }
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        let scan = &bytes[..bytes.len().min(4096)];
        if find_subslice(scan, b"word/").is_some() {
            return Some(MediaFormat::ExternalMedia("docx".to_owned()));
        }
        return Some(MediaFormat::ExternalMedia("zip".to_owned()));
    }

    // Structural UTF-8 text sniffing for HTML / SVG / JSON / 4CB.
    let head_len = bytes.len().min(4096);
    if let Ok(head) = std::str::from_utf8(&bytes[..head_len]) {
        let trimmed = head.trim_start();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
            return Some(MediaFormat::ExternalMedia("svg".to_owned()));
        }
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return Some(MediaFormat::Html);
        }
        if (trimmed.starts_with('{') || trimmed.starts_with('['))
            && bytes.len() <= 1_048_576
            && let Ok(full) = std::str::from_utf8(bytes)
            && serde_json::from_str::<serde_json::Value>(full.trim_start()).is_ok()
        {
            if serde_json::from_str::<NormalizedBundle>(full.trim_start()).is_ok() {
                return Some(MediaFormat::FourChannelBundle);
            }
            return Some(MediaFormat::Json);
        }
    }

    None
}

/// Infers the filename extension format for metadata inspection, preserving legacy
/// `ExternalMedia("jpg")` reporting for `.jpg` extension-spoofing callers while mapping other
/// extensions via [`MediaFormat::from_extension`].
pub(super) fn extension_format_for_metadata(filename_or_ext: &str) -> Option<MediaFormat> {
    let trimmed = filename_or_ext.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ext = trimmed
        .rsplit('.')
        .next()
        .unwrap_or(trimmed)
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if ext == "jpg" {
        return Some(MediaFormat::ExternalMedia("jpg".to_owned()));
    }
    MediaFormat::from_extension(filename_or_ext)
}

/// Returns `true` when `magic` and `ext` formats disagree in a way that indicates extension
/// spoofing (allowing legitimate aliases such as `jpg`/`jpeg` and ZIP-backed containers like
/// `docx`/`epub`/`xlsx`/`pptx`).
pub(super) fn is_extension_mismatch(magic: &MediaFormat, ext: &MediaFormat) -> bool {
    if magic == ext {
        return false;
    }
    match (magic, ext) {
        (MediaFormat::Jpeg, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Jpeg) => {
            normalize_ext_alias(&e.to_ascii_lowercase()) != "jpeg"
        }
        (MediaFormat::Webp, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Webp) => !e.eq_ignore_ascii_case("webp"),
        (MediaFormat::Gif, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Gif) => !e.eq_ignore_ascii_case("gif"),
        (MediaFormat::Mp3, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Mp3) => !e.eq_ignore_ascii_case("mp3"),
        (MediaFormat::Flac, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Flac) => !e.eq_ignore_ascii_case("flac"),
        (MediaFormat::Ogg, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Ogg) => {
            !matches!(e.to_ascii_lowercase().as_str(), "ogg" | "oga")
        }
        (MediaFormat::Aac, MediaFormat::ExternalMedia(e))
        | (MediaFormat::ExternalMedia(e), MediaFormat::Aac) => !e.eq_ignore_ascii_case("aac"),
        (MediaFormat::ExternalMedia(m), MediaFormat::ExternalMedia(e)) => {
            let m_norm = normalize_ext_alias(m);
            let e_norm = normalize_ext_alias(e);
            if m_norm == e_norm {
                return false;
            }
            // ZIP magic bytes legitimately back Office/EPUB/JAR/APK containers.
            if m_norm == "zip"
                && matches!(e_norm, "docx" | "xlsx" | "pptx" | "epub" | "odt" | "jar")
            {
                return false;
            }
            true
        }
        (MediaFormat::FourChannelBundle, MediaFormat::Json)
        | (MediaFormat::Json, MediaFormat::FourChannelBundle) => false,
        _ => true,
    }
}

fn normalize_ext_alias(ext: &str) -> &str {
    match ext {
        "jpg" | "jpe" => "jpeg",
        "tif" => "tiff",
        "htm" | "xhtml" => "html",
        "m4v" => "mp4",
        other => other,
    }
}

/// Canonical MIME type lookup covering extended sniffed formats (`jpeg`, `webp`, `gif`, `bmp`,
/// `svg`, `zip`, etc.) in addition to [`MediaFormat::mime_type`].
pub(super) fn canonical_mime_type(format: &MediaFormat) -> String {
    if let MediaFormat::ExternalMedia(ext) = format {
        match ext.to_ascii_lowercase().as_str() {
            "jpg" | "jpeg" => return "image/jpeg".to_owned(),
            "webp" => return "image/webp".to_owned(),
            "gif" => return "image/gif".to_owned(),
            "bmp" => return "image/bmp".to_owned(),
            "svg" => return "image/svg+xml".to_owned(),
            "zip" => return "application/zip".to_owned(),
            _ => {}
        }
    }
    format.mime_type()
}

/// Dispatches format-specific bounded property inspection.
pub(super) fn inspect_properties(
    bytes: &[u8],
    format: Option<&MediaFormat>,
    media_hint: Option<&MediaMetadata>,
    config: MetadataInspectionConfig,
    warnings: &mut Vec<String>,
) -> MediaProperties {
    match format {
        Some(MediaFormat::Png) => MediaProperties::Image(inspect_png(bytes)),
        Some(MediaFormat::Jpeg) => MediaProperties::Image(inspect_jpeg(bytes)),
        Some(MediaFormat::Webp) => MediaProperties::Image(inspect_webp(bytes)),
        Some(MediaFormat::Gif) => MediaProperties::Image(inspect_gif(bytes)),
        Some(MediaFormat::Ppm) => MediaProperties::Image(inspect_ppm(bytes)),
        Some(MediaFormat::RawRgba) => MediaProperties::Image(inspect_raw_rgba(bytes, media_hint)),
        Some(MediaFormat::AviPng) => MediaProperties::Video(inspect_avi_png(bytes, warnings)),
        Some(MediaFormat::PngFrameSequence) => {
            MediaProperties::Video(inspect_pfs1(bytes, warnings))
        }
        Some(MediaFormat::Wav) => MediaProperties::Audio(inspect_wav(bytes, warnings)),
        Some(MediaFormat::Flac) => MediaProperties::Audio(inspect_flac(bytes)),
        Some(MediaFormat::Mp3) => inspect_external(bytes, "mp3", config, warnings),
        Some(MediaFormat::Ogg) => inspect_external(bytes, "ogg", config, warnings),
        Some(MediaFormat::Aac) => MediaProperties::Audio(AudioMetadata {
            sample_rate: None,
            channels: None,
            bits_per_sample: None,
            estimated_duration_ms: None,
            container: "aac".to_owned(),
            codec: Some("aac".to_owned()),
        }),
        Some(
            fmt @ (MediaFormat::Html
            | MediaFormat::Markdown
            | MediaFormat::PlainText
            | MediaFormat::Json
            | MediaFormat::Csv
            | MediaFormat::FourChannelBundle),
        ) => MediaProperties::Document(inspect_text_document(bytes, fmt, config)),
        Some(MediaFormat::ExternalMedia(ext)) => inspect_external(bytes, ext, config, warnings),
        None => {
            if std::str::from_utf8(&bytes[..bytes.len().min(4096)]).is_ok() && !bytes.is_empty() {
                MediaProperties::Document(inspect_text_document(
                    bytes,
                    &MediaFormat::PlainText,
                    config,
                ))
            } else {
                MediaProperties::Unknown
            }
        }
    }
}

fn inspect_external(
    bytes: &[u8],
    ext: &str,
    config: MetadataInspectionConfig,
    warnings: &mut Vec<String>,
) -> MediaProperties {
    match ext.to_ascii_lowercase().as_str() {
        "jpeg" | "jpg" => MediaProperties::Image(inspect_jpeg(bytes)),
        "webp" => MediaProperties::Image(inspect_webp(bytes)),
        "gif" => MediaProperties::Image(inspect_gif(bytes)),
        "bmp" => MediaProperties::Image(inspect_bmp(bytes)),
        "svg" => MediaProperties::Image(inspect_svg(bytes, config)),
        "mp4" | "m4v" | "webm" | "mkv" | "mov" => {
            MediaProperties::Video(inspect_external_video(bytes, ext, warnings))
        }
        "flac" => MediaProperties::Audio(inspect_flac(bytes)),
        "ogg" | "mp3" => MediaProperties::Audio(AudioMetadata {
            sample_rate: None,
            channels: None,
            bits_per_sample: None,
            estimated_duration_ms: None,
            container: ext.to_ascii_lowercase(),
            codec: Some(if ext.eq_ignore_ascii_case("mp3") {
                "mpeg".to_owned()
            } else {
                "ogg".to_owned()
            }),
        }),
        "pdf" => MediaProperties::Document(inspect_pdf(bytes, config, warnings)),
        "docx" => {
            let zip_info = inspect_zip(bytes, "docx", warnings);
            MediaProperties::Document(DocumentMetadata {
                is_valid_utf8: false,
                line_count: None,
                word_count: None,
                char_count: None,
                estimated_records: zip_info.entry_count,
                estimated_pages: None,
                format_detail: "docx".to_owned(),
            })
        }
        "zip" | "epub" | "xlsx" | "pptx" | "odt" => {
            MediaProperties::Archive(inspect_zip(bytes, ext, warnings))
        }
        _ => MediaProperties::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Image Sniffers
// ---------------------------------------------------------------------------

fn inspect_png(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: None,
        bit_depth: None,
        has_alpha: None,
        frame_count: Some(1),
        format_detail: "png".to_owned(),
    };
    if bytes.len() >= 29 && bytes.starts_with(&PNG_SIG) && &bytes[12..16] == b"IHDR" {
        meta.width = read_u32_be(bytes, 16);
        meta.height = read_u32_be(bytes, 20);
        meta.bit_depth = Some(bytes[24]);
        let (model, alpha) = match bytes[25] {
            0 => ("Grayscale", false),
            2 => ("RGB", false),
            3 => ("Indexed", false),
            4 => ("GrayscaleAlpha", true),
            6 => ("RGBA", true),
            _ => ("Unknown", false),
        };
        meta.color_model = Some(model.to_owned());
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

fn inspect_ppm(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "ppm".to_owned(),
    };
    let head = &bytes[..bytes.len().min(256)];
    let mut tokens = Vec::with_capacity(4);
    let mut i = 0usize;
    while i < head.len() && tokens.len() < 4 {
        while i < head.len() && head[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < head.len() && head[i] == b'#' {
            while i < head.len() && head[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < head.len() && !head[i].is_ascii_whitespace() && head[i] != b'#' {
            i += 1;
        }
        if i > start {
            tokens.push(&head[start..i]);
        }
    }
    if tokens.len() >= 3 && tokens[0] == b"P6" {
        meta.width = std::str::from_utf8(tokens[1])
            .ok()
            .and_then(|s| s.parse().ok());
        meta.height = std::str::from_utf8(tokens[2])
            .ok()
            .and_then(|s| s.parse().ok());
    }
    meta
}

fn inspect_raw_rgba(bytes: &[u8], media_hint: Option<&MediaMetadata>) -> ImageMetadata {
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

fn inspect_jpeg(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: None,
        bit_depth: None,
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "jpeg".to_owned(),
    };
    let limit = bytes.len().min(65_536);
    let mut pos = 2usize;
    while pos.saturating_add(4) <= limit {
        if bytes[pos] != 0xFF {
            break;
        }
        while pos < limit && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= limit {
            break;
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        let Some(seg_len) = read_u16_be(bytes, pos).map(usize::from) else {
            break;
        };
        if seg_len < 2 || pos.saturating_add(seg_len) > limit {
            break;
        }
        // SOF0..SOF3 (baseline, extended, progressive, lossless)
        if matches!(marker, 0xC0..=0xC3) && seg_len >= 8 {
            meta.bit_depth = Some(bytes[pos + 2]);
            meta.height = read_u16_be(bytes, pos + 3).map(u32::from);
            meta.width = read_u16_be(bytes, pos + 5).map(u32::from);
            let comps = bytes[pos + 7];
            meta.color_model = Some(
                match comps {
                    1 => "Grayscale",
                    3 => "YCbCr",
                    4 => "CMYK",
                    _ => "Unknown",
                }
                .to_owned(),
            );
            break;
        }
        pos += seg_len;
    }
    meta
}

fn inspect_webp(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "webp".to_owned(),
    };
    if bytes.len() < 30 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return meta;
    }
    let chunk = &bytes[12..16];
    if chunk == b"VP8X" && bytes.len() >= 30 {
        let flags = bytes[20];
        let has_alpha = (flags & 0x10) != 0;
        meta.has_alpha = Some(has_alpha);
        if has_alpha {
            meta.color_model = Some("RGBA".to_owned());
        }
        let w_minus_1 =
            u32::from(bytes[24]) | (u32::from(bytes[25]) << 8) | (u32::from(bytes[26]) << 16);
        let h_minus_1 =
            u32::from(bytes[27]) | (u32::from(bytes[28]) << 8) | (u32::from(bytes[29]) << 16);
        meta.width = Some(w_minus_1.saturating_add(1));
        meta.height = Some(h_minus_1.saturating_add(1));
    } else if chunk == b"VP8L" && bytes.len() >= 25 && bytes[20] == 0x2F {
        if let Some(bits) = read_u32_le(bytes, 21) {
            meta.width = Some((bits & 0x3FFF) + 1);
            meta.height = Some(((bits >> 14) & 0x3FFF) + 1);
            let alpha = ((bits >> 28) & 1) != 0;
            meta.has_alpha = Some(alpha);
            meta.color_model = Some(if alpha { "RGBA" } else { "RGB" }.to_owned());
        }
    } else if chunk == b"VP8 "
        && bytes.len() >= 30
        && bytes[23] == 0x9D
        && bytes[24] == 0x01
        && bytes[25] == 0x2A
    {
        meta.width = read_u16_le(bytes, 26).map(|v| u32::from(v & 0x3FFF));
        meta.height = read_u16_le(bytes, 28).map(|v| u32::from(v & 0x3FFF));
    }
    meta
}

fn inspect_gif(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("Indexed".to_owned()),
        bit_depth: Some(8),
        has_alpha: Some(true),
        frame_count: Some(1),
        format_detail: "gif".to_owned(),
    };
    if bytes.len() >= 10 {
        meta.width = read_u16_le(bytes, 6).map(u32::from);
        meta.height = read_u16_le(bytes, 8).map(u32::from);
    }
    meta
}

fn inspect_bmp(bytes: &[u8]) -> ImageMetadata {
    let mut meta = ImageMetadata {
        width: None,
        height: None,
        color_model: Some("RGB".to_owned()),
        bit_depth: None,
        has_alpha: Some(false),
        frame_count: Some(1),
        format_detail: "bmp".to_owned(),
    };
    if bytes.len() >= 30 {
        if let Some(w) = read_u32_le(bytes, 18) {
            meta.width = Some((w as i32).unsigned_abs());
        }
        if let Some(h) = read_u32_le(bytes, 22) {
            meta.height = Some((h as i32).unsigned_abs());
        }
        if let Some(bpp) = read_u16_le(bytes, 28) {
            meta.bit_depth = u8::try_from(bpp).ok();
            let alpha = bpp == 32;
            meta.has_alpha = Some(alpha);
            if alpha {
                meta.color_model = Some("RGBA".to_owned());
            }
        }
    }
    meta
}

fn inspect_svg(bytes: &[u8], config: MetadataInspectionConfig) -> ImageMetadata {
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

// ---------------------------------------------------------------------------
// Video & Audio Sniffers
// ---------------------------------------------------------------------------

fn inspect_avi_png(bytes: &[u8], warnings: &mut Vec<String>) -> VideoMetadata {
    let mut meta = VideoMetadata {
        width: None,
        height: None,
        fps: None,
        frame_count: None,
        estimated_duration_ms: None,
        container: "avi_png".to_owned(),
        codec: Some("MPNG".to_owned()),
        has_audio: Some(false),
    };
    match crate::converter::inspect_avi_png_header_for_internal(bytes, ConversionLimits::default())
    {
        Ok(header) => {
            let count = header.frame_count;
            let duration = u64::from(count)
                .saturating_mul(1_000)
                .checked_div(u64::from(header.fps.max(1)));
            meta.width = Some(header.width);
            meta.height = Some(header.height);
            meta.fps = Some(header.fps);
            meta.frame_count = Some(count);
            meta.estimated_duration_ms = duration;
        }
        Err(err) => warnings.push(format!("AVI MPNG inspection fallback: {err}")),
    }
    meta
}

fn inspect_pfs1(bytes: &[u8], warnings: &mut Vec<String>) -> VideoMetadata {
    let mut meta = VideoMetadata {
        width: None,
        height: None,
        fps: None,
        frame_count: None,
        estimated_duration_ms: None,
        container: "pfs1".to_owned(),
        codec: Some("PNG".to_owned()),
        has_audio: Some(false),
    };
    if bytes.len() >= 24 && bytes.starts_with(web_engine::recorder::PFS_MAGIC) {
        let fps = read_u16_le(bytes, 6)
            .map(|v| u8::try_from(v.clamp(1, 60)).unwrap_or(1))
            .unwrap_or(1);
        let width = read_u32_le(bytes, 8);
        let height = read_u32_le(bytes, 12);
        let frame_count = read_u32_le(bytes, 16);
        meta.width = width;
        meta.height = height;
        meta.fps = Some(fps);
        meta.frame_count = frame_count;
        if let Some(count) = frame_count {
            meta.estimated_duration_ms = u64::from(count)
                .saturating_mul(1_000)
                .checked_div(u64::from(fps.max(1)));
        }
    } else {
        warnings.push("PFS1 header is truncated or malformed".to_owned());
    }
    meta
}

fn inspect_external_video(bytes: &[u8], ext: &str, warnings: &mut Vec<String>) -> VideoMetadata {
    let manifest = inspect_video_container(
        &format!("file://inspected.{ext}"),
        None,
        bytes,
        &VideoExtractionLimits::default(),
    );
    for diag in &manifest.diagnostics {
        if let Some(codec) = &diag.codec {
            warnings.push(format!(
                "video diagnostic [{}] ({codec}): {}",
                diag.code.as_str(),
                diag.message
            ));
        } else {
            warnings.push(format!(
                "video diagnostic [{}]: {}",
                diag.code.as_str(),
                diag.message
            ));
        }
    }
    VideoMetadata {
        width: manifest.width,
        height: manifest.height,
        fps: None,
        frame_count: None,
        estimated_duration_ms: manifest
            .duration_secs
            .filter(|d| d.is_finite() && *d >= 0.0)
            .map(|d| (d * 1000.0).round() as u64),
        container: ext.to_ascii_lowercase(),
        codec: manifest.video_tracks.first().and_then(|t| t.codec.clone()),
        has_audio: Some(!manifest.audio_tracks.is_empty()),
    }
}

fn inspect_wav(bytes: &[u8], warnings: &mut Vec<String>) -> AudioMetadata {
    let mut meta = AudioMetadata {
        sample_rate: None,
        channels: None,
        bits_per_sample: None,
        estimated_duration_ms: None,
        container: "wav".to_owned(),
        codec: Some("pcm".to_owned()),
    };
    match parse_wav_header(bytes, ConversionLimits::default()) {
        Ok(header) => {
            meta.sample_rate = Some(header.sample_rate);
            meta.channels = Some(header.channels);
            meta.bits_per_sample = Some(header.bits_per_sample);
            if header.byte_rate > 0 {
                meta.estimated_duration_ms = Some(
                    u64::from(header.data_bytes).saturating_mul(1_000)
                        / u64::from(header.byte_rate),
                );
            }
        }
        Err(err) => warnings.push(format!("WAV inspection warning: {err}")),
    }
    meta
}

fn inspect_flac(bytes: &[u8]) -> AudioMetadata {
    let mut meta = AudioMetadata {
        sample_rate: None,
        channels: None,
        bits_per_sample: None,
        estimated_duration_ms: None,
        container: "flac".to_owned(),
        codec: Some("flac".to_owned()),
    };
    // STREAMINFO metadata block starts at byte 8 (4 bytes header + 34 bytes payload)
    if bytes.len() >= 42 && bytes.starts_with(b"fLaC") && (bytes[4] & 0x7F) == 0 {
        let b10 = u64::from(bytes[18]);
        let b11 = u64::from(bytes[19]);
        let b12 = u64::from(bytes[20]);
        let b13 = u64::from(bytes[21]);
        let b14 = u64::from(bytes[22]);
        let b15 = u64::from(bytes[23]);
        let b16 = u64::from(bytes[24]);
        let b17 = u64::from(bytes[25]);
        let packed = (b10 << 56)
            | (b11 << 48)
            | (b12 << 40)
            | (b13 << 32)
            | (b14 << 24)
            | (b15 << 16)
            | (b16 << 8)
            | b17;
        let sample_rate = ((packed >> 44) & 0xF_FFFF) as u32;
        let channels = (((packed >> 41) & 0x7) as u16) + 1;
        let bps = (((packed >> 36) & 0x1F) as u16) + 1;
        let total_samples = packed & 0xF_FFFF_FFFF;
        if sample_rate > 0 {
            meta.sample_rate = Some(sample_rate);
            meta.channels = Some(channels);
            meta.bits_per_sample = Some(bps);
            if total_samples > 0 {
                meta.estimated_duration_ms =
                    Some(total_samples.saturating_mul(1_000) / u64::from(sample_rate));
            }
        }
    }
    meta
}

// ---------------------------------------------------------------------------
// Document & Archive Sniffers
// ---------------------------------------------------------------------------

fn inspect_text_document(
    bytes: &[u8],
    format: &MediaFormat,
    config: MetadataInspectionConfig,
) -> DocumentMetadata {
    let detail = match format {
        MediaFormat::Html => "html",
        MediaFormat::Markdown => "markdown",
        MediaFormat::PlainText => "plain_text",
        MediaFormat::Json => "json",
        MediaFormat::Csv => "csv",
        MediaFormat::FourChannelBundle => "four_channel_bundle",
        _ => "text",
    };

    let scan = &bytes[..bytes.len().min(config.max_input_bytes)];
    match std::str::from_utf8(scan) {
        Ok(text) => {
            let line_count = if text.is_empty() {
                0
            } else {
                text.lines().count()
            };
            let word_count = text.split_whitespace().count();
            let char_count = text.chars().count();
            let estimated_records = match format {
                MediaFormat::Json => {
                    serde_json::from_str::<serde_json::Value>(text)
                        .ok()
                        .map(|v| match v {
                            serde_json::Value::Array(arr) => arr.len(),
                            serde_json::Value::Object(map) => map.len(),
                            _ => 1,
                        })
                }
                MediaFormat::Csv => Some(line_count.saturating_sub(1)),
                MediaFormat::FourChannelBundle => serde_json::from_str::<NormalizedBundle>(text)
                    .ok()
                    .map(|b| b.code_blocks.len()),
                _ => None,
            };
            DocumentMetadata {
                is_valid_utf8: true,
                line_count: Some(line_count),
                word_count: Some(word_count),
                char_count: Some(char_count),
                estimated_records,
                estimated_pages: None,
                format_detail: detail.to_owned(),
            }
        }
        Err(_) => DocumentMetadata {
            is_valid_utf8: false,
            line_count: None,
            word_count: None,
            char_count: None,
            estimated_records: None,
            estimated_pages: None,
            format_detail: detail.to_owned(),
        },
    }
}

fn inspect_pdf(
    bytes: &[u8],
    config: MetadataInspectionConfig,
    warnings: &mut Vec<String>,
) -> DocumentMetadata {
    if crate::diagnostics::has_pdf_encrypt_dictionary(bytes, config.max_embedded_scan_bytes) {
        warnings.push(crate::diagnostics::PDF_ENCRYPTED_WARNING.to_owned());
    }
    let scan = &bytes[..bytes.len().min(config.max_embedded_scan_bytes)];
    let mut page_count = 0u32;
    let needle = b"/Type";
    let mut i = 0usize;
    while i + needle.len() < scan.len() {
        if &scan[i..i + needle.len()] == needle {
            let mut j = i + needle.len();
            while j < scan.len() && scan[j].is_ascii_whitespace() {
                j += 1;
            }
            if scan.get(j..j + 5) == Some(b"/Page") && scan.get(j + 5) != Some(&b's') {
                page_count = page_count.saturating_add(1);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    DocumentMetadata {
        is_valid_utf8: false,
        line_count: None,
        word_count: None,
        char_count: None,
        estimated_records: None,
        estimated_pages: (page_count > 0).then_some(page_count),
        format_detail: "pdf".to_owned(),
    }
}

fn inspect_zip(bytes: &[u8], container: &str, warnings: &mut Vec<String>) -> ArchiveMetadata {
    const MAX_ZIP_ENTRIES_SCAN: usize = 4_096;
    let mut entry_count = 0usize;
    let mut total_uncompressed = 0u64;

    // Scan ZIP Central Directory file headers (`PK\x01\x02`) if present, else local headers (`PK\x03\x04`).
    let mut pos = 0usize;
    let mut saw_central_dir = false;
    while pos.saturating_add(46) <= bytes.len() && entry_count < MAX_ZIP_ENTRIES_SCAN {
        if let Some(rel) = find_subslice(&bytes[pos..], b"PK\x01\x02") {
            saw_central_dir = true;
            let hdr = pos + rel;
            if hdr + 46 > bytes.len() {
                break;
            }
            let uncomp = read_u32_le(bytes, hdr + 24).unwrap_or(0);
            let name_len = read_u16_le(bytes, hdr + 28).unwrap_or(0) as usize;
            let extra_len = read_u16_le(bytes, hdr + 30).unwrap_or(0) as usize;
            let comment_len = read_u16_le(bytes, hdr + 32).unwrap_or(0) as usize;
            entry_count += 1;
            total_uncompressed = total_uncompressed.saturating_add(u64::from(uncomp));
            pos = hdr
                .saturating_add(46)
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        } else {
            break;
        }
    }

    if !saw_central_dir {
        pos = 0;
        while pos.saturating_add(30) <= bytes.len() && entry_count < MAX_ZIP_ENTRIES_SCAN {
            if let Some(rel) = find_subslice(&bytes[pos..], b"PK\x03\x04") {
                let hdr = pos + rel;
                if hdr + 30 > bytes.len() {
                    break;
                }
                let comp = read_u32_le(bytes, hdr + 18).unwrap_or(0) as usize;
                let uncomp = read_u32_le(bytes, hdr + 22).unwrap_or(0);
                let name_len = read_u16_le(bytes, hdr + 26).unwrap_or(0) as usize;
                let extra_len = read_u16_le(bytes, hdr + 28).unwrap_or(0) as usize;
                entry_count += 1;
                total_uncompressed = total_uncompressed.saturating_add(u64::from(uncomp));
                let next = hdr
                    .saturating_add(30)
                    .saturating_add(name_len)
                    .saturating_add(extra_len)
                    .saturating_add(comp);
                pos = next.max(hdr + 4);
            } else {
                break;
            }
        }
    }

    if entry_count >= MAX_ZIP_ENTRIES_SCAN {
        warnings.push(format!(
            "ZIP archive entry scan capped at {MAX_ZIP_ENTRIES_SCAN} entries"
        ));
    }

    ArchiveMetadata {
        container: container.to_ascii_lowercase(),
        entry_count: (entry_count > 0).then_some(entry_count),
        estimated_uncompressed_bytes: (entry_count > 0).then_some(total_uncompressed),
    }
}

// ---------------------------------------------------------------------------
// Non-panicking integer readers
// ---------------------------------------------------------------------------

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let arr: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Option<u16> {
    let arr: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_be_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::converter::{
        ConversionError, ExtractedMediaFrame, encode_avi_png_for_internal,
        encode_rgba_png_for_internal, encode_wav_pcm, inspect_avi_png_header_for_internal,
    };

    #[test]
    fn header_only_wav_inspection_validates_and_extracts_metadata() {
        let pcm = vec![0u8; 22_050 * 2]; // 1.0s of 22.05kHz mono 16-bit PCM
        let wav = encode_wav_pcm(22_050, 1, 16, &pcm, ConversionLimits::default())
            .expect("valid wav should encode");

        let mut warnings = Vec::new();
        let meta = inspect_wav(&wav, &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(meta.sample_rate, Some(22_050));
        assert_eq!(meta.channels, Some(1));
        assert_eq!(meta.bits_per_sample, Some(16));
        assert_eq!(meta.estimated_duration_ms, Some(1_000));

        // Malformed WAV (unaligned data chunk length) must fail closed with a warning.
        let mut unaligned = wav.clone();
        // Append 1 byte to data chunk length and RIFF length so data_len % block_align != 0.
        let riff_len = u32::from_le_bytes([unaligned[4], unaligned[5], unaligned[6], unaligned[7]]);
        unaligned[4..8].copy_from_slice(&(riff_len + 1).to_le_bytes());
        let data_len =
            u32::from_le_bytes([unaligned[40], unaligned[41], unaligned[42], unaligned[43]]);
        unaligned[40..44].copy_from_slice(&(data_len + 1).to_le_bytes());
        unaligned.push(0);

        let mut bad_warnings = Vec::new();
        let bad_meta = inspect_wav(&unaligned, &mut bad_warnings);
        assert!(bad_meta.sample_rate.is_none());
        assert!(
            !bad_warnings.is_empty(),
            "unaligned WAV data chunk must emit warning"
        );
    }

    #[test]
    fn header_only_avi_png_inspection_counts_frames_and_enforces_limits() {
        let rgba = [
            255u8, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
        ];
        let png = encode_rgba_png_for_internal(2, 2, &rgba, ConversionLimits::default())
            .expect("valid 2x2 png");
        let frames = vec![
            ExtractedMediaFrame {
                timestamp_ms: 0,
                duration_ms: 100,
                semantic_root_hash: 0,
                pixel_hash: 0,
                width: 2,
                height: 2,
                som_marker_count: 0,
                png_bytes: png.clone(),
            },
            ExtractedMediaFrame {
                timestamp_ms: 100,
                duration_ms: 100,
                semantic_root_hash: 0,
                pixel_hash: 0,
                width: 2,
                height: 2,
                som_marker_count: 0,
                png_bytes: png,
            },
        ];
        let avi = encode_avi_png_for_internal(2, 2, 10, &frames, ConversionLimits::default())
            .expect("valid avi mpng");

        let mut warnings = Vec::new();
        let meta = inspect_avi_png(&avi, &mut warnings);
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
        assert_eq!(meta.width, Some(2));
        assert_eq!(meta.height, Some(2));
        assert_eq!(meta.fps, Some(10));
        assert_eq!(meta.frame_count, Some(2));
        assert_eq!(meta.estimated_duration_ms, Some(200));

        // Enforce limits.max_frames in header-only AVI parser.
        let one_frame_limit = ConversionLimits {
            max_frames: 1,
            ..ConversionLimits::default()
        };
        let limit_err = inspect_avi_png_header_for_internal(&avi, one_frame_limit)
            .expect_err("2-frame AVI must fail when max_frames == 1");
        assert!(matches!(
            limit_err,
            ConversionError::FrameLimitExceeded { actual: 2, max: 1 }
        ));

        // Corrupt the PNG signature of the first 00dc frame and confirm fail-closed behavior.
        let mut corrupt_avi = avi.clone();
        let pos = find_subslice(&corrupt_avi, &PNG_SIG).expect("png signature must exist in avi");
        corrupt_avi[pos] ^= 0xFF;
        let mut corrupt_warnings = Vec::new();
        let corrupt_meta = inspect_avi_png(&corrupt_avi, &mut corrupt_warnings);
        assert!(corrupt_meta.frame_count.is_none());
        assert!(
            !corrupt_warnings.is_empty(),
            "corrupt 00dc PNG signature must emit warning"
        );
    }
}
