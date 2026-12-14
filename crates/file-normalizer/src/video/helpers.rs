use super::{VideoDiagnostic, VideoDiagnosticCode, VideoManifest};

// ============================================================================
// Shared Helpers
// ============================================================================

pub(super) fn record_drm_diagnostic(
    manifest: &mut VideoManifest,
    message: &str,
    codec: Option<String>,
) {
    manifest.diagnostics.push(VideoDiagnostic {
        code: VideoDiagnosticCode::DrmProtected,
        message: message.to_owned(),
        codec,
    });
}

pub(super) fn read_be_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub(super) fn read_be_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes = data.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

pub(super) fn read_be_u64(data: &[u8], offset: usize) -> Option<u64> {
    let bytes = data.get(offset..offset + 8)?;
    Some(u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

pub(super) fn fourcc_to_string(code: [u8; 4]) -> String {
    code.iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '?'
            }
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

pub(super) fn clean_mime_type(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or(mime)
        .trim()
        .to_ascii_lowercase()
}

pub(super) fn infer_video_mime(uri: &str) -> String {
    let lower = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if lower.ends_with(".webm") {
        "video/webm".to_owned()
    } else if lower.ends_with(".mkv") {
        "video/x-matroska".to_owned()
    } else if lower.ends_with(".mov") {
        "video/quicktime".to_owned()
    } else {
        "video/mp4".to_owned()
    }
}

pub(super) fn infer_image_mime(uri: &str) -> String {
    let lower = uri.split('?').next().unwrap_or(uri).to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png".to_owned()
    } else if lower.ends_with(".webp") {
        "image/webp".to_owned()
    } else if lower.ends_with(".gif") {
        "image/gif".to_owned()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_owned()
    } else {
        "image/jpeg".to_owned()
    }
}

pub(super) fn truncate_utf8_to_max_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}
