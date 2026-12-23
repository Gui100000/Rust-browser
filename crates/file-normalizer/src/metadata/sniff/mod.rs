mod audio_video;
mod document;
mod format;
mod image;

#[cfg(test)]
mod tests;

use crate::converter::{MediaFormat, MediaMetadata};

use super::{AudioMetadata, DocumentMetadata, MediaProperties, MetadataInspectionConfig};

pub(super) use self::format::{
    canonical_mime_type, extension_format_for_metadata, is_extension_mismatch, sniff_magic_format,
};

/// Dispatches format-specific bounded property inspection.
pub(super) fn inspect_properties(
    bytes: &[u8],
    format: Option<&MediaFormat>,
    media_hint: Option<&MediaMetadata>,
    config: MetadataInspectionConfig,
    warnings: &mut Vec<String>,
) -> MediaProperties {
    match format {
        Some(MediaFormat::Png) => MediaProperties::Image(image::inspect_png(bytes)),
        Some(MediaFormat::Jpeg) => MediaProperties::Image(image::inspect_jpeg(bytes)),
        Some(MediaFormat::Webp) => MediaProperties::Image(image::inspect_webp(bytes)),
        Some(MediaFormat::Gif) => MediaProperties::Image(image::inspect_gif(bytes)),
        Some(MediaFormat::Ppm) => MediaProperties::Image(image::inspect_ppm(bytes)),
        Some(MediaFormat::RawRgba) => {
            MediaProperties::Image(image::inspect_raw_rgba(bytes, media_hint))
        }
        Some(MediaFormat::AviPng) => {
            MediaProperties::Video(audio_video::inspect_avi_png(bytes, warnings))
        }
        Some(MediaFormat::PngFrameSequence) => {
            MediaProperties::Video(audio_video::inspect_pfs1(bytes, warnings))
        }
        Some(MediaFormat::Wav) => MediaProperties::Audio(audio_video::inspect_wav(bytes, warnings)),
        Some(MediaFormat::Flac) => MediaProperties::Audio(audio_video::inspect_flac(bytes)),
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
        ) => MediaProperties::Document(document::inspect_text_document(bytes, fmt, config)),
        Some(MediaFormat::ExternalMedia(ext)) => inspect_external(bytes, ext, config, warnings),
        None => {
            if std::str::from_utf8(&bytes[..bytes.len().min(4096)]).is_ok() && !bytes.is_empty() {
                MediaProperties::Document(document::inspect_text_document(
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
        "jpeg" | "jpg" => MediaProperties::Image(image::inspect_jpeg(bytes)),
        "webp" => MediaProperties::Image(image::inspect_webp(bytes)),
        "gif" => MediaProperties::Image(image::inspect_gif(bytes)),
        "bmp" => MediaProperties::Image(image::inspect_bmp(bytes)),
        "svg" => MediaProperties::Image(image::inspect_svg(bytes, config)),
        "mp4" | "m4v" | "webm" | "mkv" | "mov" => {
            MediaProperties::Video(audio_video::inspect_external_video(bytes, ext, warnings))
        }
        "flac" => MediaProperties::Audio(audio_video::inspect_flac(bytes)),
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
        "pdf" => MediaProperties::Document(document::inspect_pdf(bytes, config, warnings)),
        "docx" => {
            let zip_info = document::inspect_zip(bytes, "docx", warnings);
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
            MediaProperties::Archive(document::inspect_zip(bytes, ext, warnings))
        }
        _ => MediaProperties::Unknown,
    }
}

// ---------------------------------------------------------------------------
// Non-panicking integer readers
// ---------------------------------------------------------------------------

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let arr: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_u32_be(bytes: &[u8], offset: usize) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}
