use super::helpers::record_drm_diagnostic;
use super::{
    MAX_CONTAINER_DEPTH, MAX_CONTAINER_ELEMENTS, VideoAudioTrackInfo, VideoCaptionTrack,
    VideoContainerFormat, VideoDiagnostic, VideoDiagnosticCode, VideoManifest, VideoTrackInfo,
};

// ============================================================================
// Pure-Rust EBML / WebM / Matroska Header Parser
// ============================================================================

const EBML_ID_HEADER: u32 = 0x1A45_DFA3;
const EBML_ID_DOCTYPE: u32 = 0x4282;
const EBML_ID_SEGMENT: u32 = 0x1853_8067;
const EBML_ID_INFO: u32 = 0x1549_A966;
const EBML_ID_TIMESTAMPSCALE: u32 = 0x002A_D7B1;
const EBML_ID_DURATION: u32 = 0x4489;
const EBML_ID_TRACKS: u32 = 0x1654_AE6B;
const EBML_ID_TRACK_ENTRY: u32 = 0xAE;
const EBML_ID_TRACK_NUMBER: u32 = 0xD7;
const EBML_ID_TRACK_TYPE: u32 = 0x83;
const EBML_ID_CODEC_ID: u32 = 0x86;
const EBML_ID_LANGUAGE: u32 = 0x0022_B59C;
const EBML_ID_VIDEO: u32 = 0xE0;
const EBML_ID_PIXEL_WIDTH: u32 = 0xB0;
const EBML_ID_PIXEL_HEIGHT: u32 = 0xBA;
const EBML_ID_AUDIO: u32 = 0xE1;
const EBML_ID_SAMPLING_FREQUENCY: u32 = 0xB5;
const EBML_ID_CHANNELS: u32 = 0x9F;
const EBML_ID_CONTENT_ENCODINGS: u32 = 0x6D80;
const EBML_ID_CONTENT_ENCODING: u32 = 0x6240;
const EBML_ID_CONTENT_ENCRYPTION: u32 = 0x5035;

pub(super) fn parse_ebml_container(
    source_uri: &str,
    mime_hint: &str,
    bytes: &[u8],
) -> VideoManifest {
    let initial_format = if mime_hint == "video/x-matroska" {
        VideoContainerFormat::Matroska
    } else {
        VideoContainerFormat::WebM
    };
    let initial_mime = if mime_hint.is_empty() || mime_hint == "application/octet-stream" {
        "video/webm".to_owned()
    } else {
        mime_hint.to_owned()
    };
    let mut manifest = VideoManifest::new(source_uri, initial_format, initial_mime);

    if bytes.len() < 4 || bytes[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "EBML container missing 0x1A45DFA3 magic header.".to_owned(),
            codec: None,
        });
        return manifest;
    }

    let mut elements_seen = 0usize;
    let mut offset = 0usize;
    let mut found_doctype = false;

    while offset < bytes.len() && elements_seen < MAX_CONTAINER_ELEMENTS {
        elements_seen += 1;
        let Some((id, payload, next_offset, truncated)) = read_ebml_element(bytes, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Malformed EBML element at byte offset {offset}."),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Truncated EBML element 0x{id:X} at byte offset {offset}."),
                codec: None,
            });
        }

        match id {
            EBML_ID_HEADER => {
                if let Some(doctype) = parse_ebml_header_doctype(payload, &mut elements_seen) {
                    found_doctype = true;
                    let lower = doctype.trim_matches('\0').trim().to_ascii_lowercase();
                    if lower == "webm" {
                        manifest.container_format = VideoContainerFormat::WebM;
                        manifest.mime_type = "video/webm".to_owned();
                    } else if lower == "matroska" {
                        manifest.container_format = VideoContainerFormat::Matroska;
                        manifest.mime_type = "video/x-matroska".to_owned();
                    }
                }
            }
            EBML_ID_SEGMENT => {
                parse_ebml_segment(payload, &mut manifest, &mut elements_seen, 1);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if !found_doctype {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "EBML header did not contain a valid DocType element.".to_owned(),
            codec: None,
        });
    }

    if let Some(first_video) = manifest.video_tracks.first() {
        if manifest.width.is_none() {
            manifest.width = first_video.width;
        }
        if manifest.height.is_none() {
            manifest.height = first_video.height;
        }
    }

    manifest
}

fn parse_ebml_header_doctype(data: &[u8], elements_seen: &mut usize) -> Option<String> {
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let (id, payload, next_offset, _) = read_ebml_element(data, offset)?;
        if id == EBML_ID_DOCTYPE {
            return String::from_utf8(payload.to_vec()).ok();
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    None
}

fn parse_ebml_segment(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, truncated)) = read_ebml_element(data, offset) else {
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Truncated EBML segment child 0x{id:X}."),
                codec: None,
            });
        }
        match id {
            EBML_ID_INFO => parse_ebml_info(payload, manifest, elements_seen),
            EBML_ID_TRACKS => parse_ebml_tracks(payload, manifest, elements_seen, depth + 1),
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_ebml_info(data: &[u8], manifest: &mut VideoManifest, elements_seen: &mut usize) {
    let mut timestamp_scale: u64 = 1_000_000; // default 1ms in nanoseconds
    let mut raw_duration: Option<f64> = None;
    let mut offset = 0usize;

    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_TIMESTAMPSCALE => {
                if let Some(scale) = read_ebml_uint(payload)
                    && scale > 0
                {
                    timestamp_scale = scale;
                }
            }
            EBML_ID_DURATION => {
                raw_duration = read_ebml_float(payload);
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if let Some(dur) = raw_duration
        && dur.is_finite()
        && dur >= 0.0
    {
        manifest.duration_secs = Some((dur * timestamp_scale as f64) / 1_000_000_000.0);
    }
}

fn parse_ebml_tracks(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        if id == EBML_ID_TRACK_ENTRY {
            parse_ebml_track_entry(payload, manifest, elements_seen, depth + 1);
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_ebml_track_entry(
    data: &[u8],
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut track_number: Option<u32> = None;
    let mut track_type: Option<u64> = None;
    let mut codec_id: Option<String> = None;
    let mut language: Option<String> = None;
    let mut width: Option<u32> = None;
    let mut height: Option<u32> = None;
    let mut sample_rate_hz: Option<u32> = None;
    let mut channels: Option<u16> = None;
    let mut encrypted = false;

    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_TRACK_NUMBER => {
                track_number = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            EBML_ID_TRACK_TYPE => {
                track_type = read_ebml_uint(payload);
            }
            EBML_ID_CODEC_ID => {
                if let Ok(s) = String::from_utf8(payload.to_vec()) {
                    let clean = s.trim_matches('\0').trim().to_owned();
                    if !clean.is_empty() {
                        codec_id = Some(clean);
                    }
                }
            }
            EBML_ID_LANGUAGE => {
                if let Ok(s) = String::from_utf8(payload.to_vec()) {
                    let clean = s.trim_matches('\0').trim().to_owned();
                    if !clean.is_empty() {
                        language = Some(clean);
                    }
                }
            }
            EBML_ID_VIDEO => {
                let (w, h) = parse_ebml_video_settings(payload, elements_seen);
                if w.is_some() {
                    width = w;
                }
                if h.is_some() {
                    height = h;
                }
            }
            EBML_ID_AUDIO => {
                let (sr, ch) = parse_ebml_audio_settings(payload, elements_seen);
                if sr.is_some() {
                    sample_rate_hz = sr;
                }
                if ch.is_some() {
                    channels = ch;
                }
            }
            EBML_ID_CONTENT_ENCODINGS
                if ebml_has_content_encryption(payload, elements_seen, depth + 1) =>
            {
                encrypted = true;
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if encrypted {
        record_drm_diagnostic(
            manifest,
            "Detected EBML ContentEncryption DRM metadata on track.",
            codec_id.clone(),
        );
    }

    let track_id = track_number
        .unwrap_or_else(|| (manifest.video_tracks.len() + manifest.audio_tracks.len() + 1) as u32);

    match track_type {
        Some(1) => {
            manifest.video_tracks.push(VideoTrackInfo {
                track_id,
                codec: codec_id,
                width,
                height,
                duration_secs: manifest.duration_secs,
                language,
            });
        }
        Some(2) => {
            manifest.audio_tracks.push(VideoAudioTrackInfo {
                track_id,
                codec: codec_id,
                sample_rate_hz,
                channels,
                duration_secs: manifest.duration_secs,
                language,
                symphonia_handoff_ready: !encrypted,
            });
        }
        Some(17) => {
            manifest.captions.push(VideoCaptionTrack {
                kind: "subtitles".to_owned(),
                srclang: language,
                label: codec_id,
                src: None,
                extracted_text: None,
                untrusted_source: true,
            });
        }
        _ => {}
    }
}

fn parse_ebml_video_settings(data: &[u8], elements_seen: &mut usize) -> (Option<u32>, Option<u32>) {
    let mut width = None;
    let mut height = None;
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_PIXEL_WIDTH => {
                width = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            EBML_ID_PIXEL_HEIGHT => {
                height = read_ebml_uint(payload).and_then(|v| u32::try_from(v).ok());
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    (width, height)
}

fn parse_ebml_audio_settings(data: &[u8], elements_seen: &mut usize) -> (Option<u32>, Option<u16>) {
    let mut sample_rate = None;
    let mut channels = None;
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        match id {
            EBML_ID_SAMPLING_FREQUENCY => {
                sample_rate = read_ebml_float(payload)
                    .filter(|v| v.is_finite() && *v > 0.0 && *v <= u32::MAX as f64)
                    .map(|v| v.round() as u32);
            }
            EBML_ID_CHANNELS => {
                channels = read_ebml_uint(payload).and_then(|v| u16::try_from(v).ok());
            }
            _ => {}
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    (sample_rate, channels)
}

fn ebml_has_content_encryption(data: &[u8], elements_seen: &mut usize, depth: usize) -> bool {
    if depth > MAX_CONTAINER_DEPTH {
        return false;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((id, payload, next_offset, _)) = read_ebml_element(data, offset) else {
            break;
        };
        if id == EBML_ID_CONTENT_ENCRYPTION {
            return true;
        }
        if id == EBML_ID_CONTENT_ENCODING
            && ebml_has_content_encryption(payload, elements_seen, depth + 1)
        {
            return true;
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
    false
}

fn read_ebml_element(data: &[u8], offset: usize) -> Option<(u32, &[u8], usize, bool)> {
    let slice = data.get(offset..)?;
    let (id, id_len) = read_ebml_id(slice)?;
    let after_id = slice.get(id_len..)?;
    let (size_opt, size_len) = read_ebml_size(after_id)?;
    let payload_start = id_len.checked_add(size_len)?;
    let remaining = slice.get(payload_start..)?;

    let (payload, truncated) = match size_opt {
        None => (remaining, false),
        Some(declared) => {
            let declared_usize = usize::try_from(declared).unwrap_or(usize::MAX);
            if declared_usize > remaining.len() {
                (remaining, true)
            } else {
                (&remaining[..declared_usize], false)
            }
        }
    };

    let next_offset = offset
        .saturating_add(payload_start)
        .saturating_add(payload.len());
    Some((id, payload, next_offset, truncated))
}

fn read_ebml_id(slice: &[u8]) -> Option<(u32, usize)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 4 || slice.len() < width {
        return None;
    }
    let mut val = 0u32;
    for &b in &slice[..width] {
        val = (val << 8) | u32::from(b);
    }
    Some((val, width))
}

fn read_ebml_size(slice: &[u8]) -> Option<(Option<u64>, usize)> {
    let first = *slice.first()?;
    if first == 0 {
        return None;
    }
    let width = first.leading_zeros() as usize + 1;
    if width > 8 || slice.len() < width {
        return None;
    }
    let mask = if width == 8 {
        0u8
    } else {
        (1u8 << (8 - width)) - 1
    };
    let mut val = u64::from(first & mask);
    for &b in &slice[1..width] {
        val = (val << 8) | u64::from(b);
    }

    // All data bits set to 1 denotes an unknown/streaming size in EBML.
    let unknown_sentinel = (1u64 << (7 * width)) - 1;
    if val == unknown_sentinel {
        Some((None, width))
    } else {
        Some((Some(val), width))
    }
}

fn read_ebml_uint(payload: &[u8]) -> Option<u64> {
    if payload.is_empty() || payload.len() > 8 {
        return None;
    }
    let mut val = 0u64;
    for &b in payload {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

fn read_ebml_float(payload: &[u8]) -> Option<f64> {
    match payload.len() {
        4 => Some(f64::from(f32::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3],
        ]))),
        8 => Some(f64::from_be_bytes([
            payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
            payload[7],
        ])),
        _ => None,
    }
}
