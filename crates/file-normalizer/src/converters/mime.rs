//! File-extension to MIME type inference helper for local file normalization.

use std::path::Path;

pub(super) fn infer_mime_from_path(path: &Path) -> String {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html" | "htm") => "text/html".to_owned(),
        Some("xhtml") => "application/xhtml+xml".to_owned(),
        Some("md" | "markdown") => "text/markdown".to_owned(),
        Some("txt" | "rs" | "py" | "yaml" | "yml" | "toml" | "json") => "text/plain".to_owned(),
        Some("csv") => "text/csv".to_owned(),
        Some("pdf") => "application/pdf".to_owned(),
        Some("docx") => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document".to_owned()
        }
        Some("xlsx") => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet".to_owned()
        }
        Some("pptx") => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation".to_owned()
        }
        Some("odt") => "application/vnd.oasis.opendocument.text".to_owned(),
        Some("ods") => "application/vnd.oasis.opendocument.spreadsheet".to_owned(),
        Some("odp") => "application/vnd.oasis.opendocument.presentation".to_owned(),
        Some("rtf") => "application/rtf".to_owned(),
        Some("epub") => "application/epub+zip".to_owned(),
        Some("mp3") => "audio/mpeg".to_owned(),
        Some("flac") => "audio/flac".to_owned(),
        Some("ogg" | "oga") => "audio/ogg".to_owned(),
        Some("aac") => "audio/aac".to_owned(),
        Some("m4a") => "audio/mp4".to_owned(),
        Some("wav" | "wave") => "audio/wav".to_owned(),
        Some("mp4" | "m4v") => "video/mp4".to_owned(),
        Some("mov") => "video/quicktime".to_owned(),
        Some("webm") => "video/webm".to_owned(),
        Some("mkv") => "video/x-matroska".to_owned(),
        Some("png") => "image/png".to_owned(),
        Some("jpg" | "jpeg") => "image/jpeg".to_owned(),
        Some("webp") => "image/webp".to_owned(),
        Some("gif") => "image/gif".to_owned(),
        Some("pnm") => "image/x-portable-anymap".to_owned(),
        _ => "application/octet-stream".to_owned(),
    }
}
