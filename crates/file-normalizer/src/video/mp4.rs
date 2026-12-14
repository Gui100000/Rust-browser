use super::helpers::{
    fourcc_to_string, read_be_u16, read_be_u32, read_be_u64, record_drm_diagnostic,
};
use super::{
    MAX_CONTAINER_DEPTH, MAX_CONTAINER_ELEMENTS, VideoAudioTrackInfo, VideoCaptionTrack,
    VideoContainerFormat, VideoDiagnostic, VideoDiagnosticCode, VideoManifest, VideoTrackInfo,
};

// ============================================================================
// Pure-Rust ISO BMFF / MP4 Header Parser
// ============================================================================

#[derive(Debug, Default)]
struct Mp4TrackAccumulator {
    track_id: Option<u32>,
    handler_type: Option<[u8; 4]>,
    codec: Option<String>,
    width: Option<u32>,
    height: Option<u32>,
    tkhd_duration: Option<u64>,
    mdhd_timescale: Option<u32>,
    mdhd_duration: Option<u64>,
    language: Option<String>,
    sample_rate_hz: Option<u32>,
    channels: Option<u16>,
}

pub(super) fn parse_mp4_container(
    source_uri: &str,
    mime_hint: &str,
    bytes: &[u8],
) -> VideoManifest {
    let mime = if mime_hint.is_empty() || mime_hint == "application/octet-stream" {
        "video/mp4".to_owned()
    } else {
        mime_hint.to_owned()
    };
    let mut manifest = VideoManifest::new(source_uri, VideoContainerFormat::Mp4, mime);
    let mut movie_timescale: Option<u32> = None;
    let mut elements_seen = 0usize;
    let mut found_ftyp = false;

    let mut offset = 0usize;
    while offset < bytes.len() && elements_seen < MAX_CONTAINER_ELEMENTS {
        elements_seen += 1;
        let Some((box_type, payload, next_offset, truncated)) = read_mp4_box(bytes, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!("Malformed MP4 box header at byte offset {offset}."),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!(
                    "Truncated MP4 box '{}' at byte offset {offset}.",
                    fourcc_to_string(box_type)
                ),
                codec: None,
            });
        }

        match &box_type {
            b"ftyp" => {
                found_ftyp = true;
                if payload.len() < 4 {
                    manifest.diagnostics.push(VideoDiagnostic {
                        code: VideoDiagnosticCode::MalformedContainer,
                        message: "Truncated MP4 ftyp box (missing major brand).".to_owned(),
                        codec: None,
                    });
                }
            }
            b"moov" => {
                parse_mp4_moov(
                    payload,
                    &mut manifest,
                    &mut movie_timescale,
                    &mut elements_seen,
                    1,
                );
            }
            b"pssh" => {
                record_drm_diagnostic(
                    &mut manifest,
                    "Detected top-level MP4 pssh DRM protection box.",
                    None,
                );
            }
            b"moof" => {
                scan_mp4_for_pssh(payload, &mut manifest, &mut elements_seen, 1);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }

    if !found_ftyp && manifest.video_tracks.is_empty() && manifest.audio_tracks.is_empty() {
        manifest.diagnostics.push(VideoDiagnostic {
            code: VideoDiagnosticCode::MalformedContainer,
            message: "MP4 container is missing an ftyp header box.".to_owned(),
            codec: None,
        });
    }

    // Populate top-level manifest dimensions from first video track if available.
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

fn read_mp4_box(data: &[u8], offset: usize) -> Option<([u8; 4], &[u8], usize, bool)> {
    let slice = data.get(offset..)?;
    if slice.len() < 8 {
        return None;
    }
    let size32 = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    let box_type = [slice[4], slice[5], slice[6], slice[7]];

    let (header_len, total_size) = if size32 == 0 {
        (8usize, slice.len())
    } else if size32 == 1 {
        if slice.len() < 16 {
            return None;
        }
        let size64 = u64::from_be_bytes([
            slice[8], slice[9], slice[10], slice[11], slice[12], slice[13], slice[14], slice[15],
        ]);
        let size_usize = usize::try_from(size64).ok()?;
        if size_usize < 16 {
            return None;
        }
        (16usize, size_usize)
    } else {
        let size_usize = size32 as usize;
        if size_usize < 8 {
            return None;
        }
        (8usize, size_usize)
    };

    let truncated = total_size > slice.len();
    let clamped_total = total_size.min(slice.len());
    let payload = &slice[header_len..clamped_total];
    let next_offset = offset.saturating_add(clamped_total);
    Some((box_type, payload, next_offset, truncated))
}

fn parse_mp4_moov(
    data: &[u8],
    manifest: &mut VideoManifest,
    movie_timescale: &mut Option<u32>,
    elements_seen: &mut usize,
    depth: usize,
) {
    if depth > MAX_CONTAINER_DEPTH {
        return;
    }
    let mut offset = 0usize;
    while offset < data.len() && *elements_seen < MAX_CONTAINER_ELEMENTS {
        *elements_seen += 1;
        let Some((box_type, payload, next_offset, truncated)) = read_mp4_box(data, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: "Malformed child box inside MP4 moov.".to_owned(),
                codec: None,
            });
            break;
        };
        if truncated {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: format!(
                    "Truncated MP4 box '{}' inside moov.",
                    fourcc_to_string(box_type)
                ),
                codec: None,
            });
        }

        match &box_type {
            b"mvhd" => {
                if let Some((ts, dur)) = parse_mp4_mvhd(payload) {
                    *movie_timescale = Some(ts);
                    if ts > 0 {
                        manifest.duration_secs = Some(dur as f64 / f64::from(ts));
                    }
                }
            }
            b"pssh" => {
                record_drm_diagnostic(
                    manifest,
                    "Detected MP4 pssh DRM protection box inside moov.",
                    None,
                );
            }
            b"trak" => {
                let mut acc = Mp4TrackAccumulator::default();
                parse_mp4_trak(payload, &mut acc, manifest, elements_seen, depth + 1);
                finalize_mp4_track(acc, *movie_timescale, manifest);
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn scan_mp4_for_pssh(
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
        let Some((box_type, payload, next_offset, _)) = read_mp4_box(data, offset) else {
            break;
        };
        if &box_type == b"pssh" {
            record_drm_diagnostic(
                manifest,
                "Detected MP4 pssh DRM protection box inside moof.",
                None,
            );
        } else if &box_type == b"traf" {
            scan_mp4_for_pssh(payload, manifest, elements_seen, depth + 1);
        }
        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_mp4_mvhd(payload: &[u8]) -> Option<(u32, u64)> {
    let version = *payload.first()?;
    if version == 0 {
        if payload.len() < 20 {
            return None;
        }
        let timescale = read_be_u32(payload, 12)?;
        let duration = u64::from(read_be_u32(payload, 16)?);
        Some((timescale, duration))
    } else if version == 1 {
        if payload.len() < 32 {
            return None;
        }
        let timescale = read_be_u32(payload, 20)?;
        let duration = read_be_u64(payload, 24)?;
        Some((timescale, duration))
    } else {
        None
    }
}

fn parse_mp4_trak(
    data: &[u8],
    acc: &mut Mp4TrackAccumulator,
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
        let Some((box_type, payload, next_offset, _)) = read_mp4_box(data, offset) else {
            manifest.diagnostics.push(VideoDiagnostic {
                code: VideoDiagnosticCode::MalformedContainer,
                message: "Malformed box inside MP4 trak.".to_owned(),
                codec: None,
            });
            break;
        };

        match &box_type {
            b"tkhd" => parse_mp4_tkhd(payload, acc),
            b"mdia" | b"minf" | b"stbl" => {
                parse_mp4_trak(payload, acc, manifest, elements_seen, depth + 1);
            }
            b"mdhd" => parse_mp4_mdhd(payload, acc),
            b"hdlr" => {
                if let Some(handler) = payload.get(8..12) {
                    acc.handler_type = Some([handler[0], handler[1], handler[2], handler[3]]);
                }
            }
            b"stsd" => parse_mp4_stsd(payload, acc, manifest, elements_seen),
            b"pssh" => {
                record_drm_diagnostic(
                    manifest,
                    "Detected MP4 pssh DRM protection box inside trak.",
                    None,
                );
            }
            _ => {}
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn parse_mp4_tkhd(payload: &[u8], acc: &mut Mp4TrackAccumulator) {
    let Some(&version) = payload.first() else {
        return;
    };
    if version == 0 {
        if let Some(id) = read_be_u32(payload, 12) {
            acc.track_id = Some(id);
        }
        if let Some(dur) = read_be_u32(payload, 20) {
            acc.tkhd_duration = Some(u64::from(dur));
        }
        if let (Some(w), Some(h)) = (read_be_u32(payload, 76), read_be_u32(payload, 80)) {
            let width = w >> 16;
            let height = h >> 16;
            if width > 0 {
                acc.width = Some(width);
            }
            if height > 0 {
                acc.height = Some(height);
            }
        }
    } else if version == 1 {
        if let Some(id) = read_be_u32(payload, 20) {
            acc.track_id = Some(id);
        }
        if let Some(dur) = read_be_u64(payload, 28) {
            acc.tkhd_duration = Some(dur);
        }
        if let (Some(w), Some(h)) = (read_be_u32(payload, 88), read_be_u32(payload, 92)) {
            let width = w >> 16;
            let height = h >> 16;
            if width > 0 {
                acc.width = Some(width);
            }
            if height > 0 {
                acc.height = Some(height);
            }
        }
    }
}

fn parse_mp4_mdhd(payload: &[u8], acc: &mut Mp4TrackAccumulator) {
    let Some(&version) = payload.first() else {
        return;
    };
    let lang_offset = if version == 0 {
        if let Some(ts) = read_be_u32(payload, 12) {
            acc.mdhd_timescale = Some(ts);
        }
        if let Some(dur) = read_be_u32(payload, 16) {
            acc.mdhd_duration = Some(u64::from(dur));
        }
        20usize
    } else if version == 1 {
        if let Some(ts) = read_be_u32(payload, 20) {
            acc.mdhd_timescale = Some(ts);
        }
        if let Some(dur) = read_be_u64(payload, 24) {
            acc.mdhd_duration = Some(dur);
        }
        32usize
    } else {
        return;
    };

    if let Some(packed) = read_be_u16(payload, lang_offset)
        && let Some(lang) = decode_iso639_packed(packed)
    {
        acc.language = Some(lang);
    }
}

fn parse_mp4_stsd(
    payload: &[u8],
    acc: &mut Mp4TrackAccumulator,
    manifest: &mut VideoManifest,
    elements_seen: &mut usize,
) {
    // FullBox: 4 bytes version/flags + 4 bytes entry_count
    let Some(entry_count) = read_be_u32(payload, 4) else {
        return;
    };
    let entries_data = match payload.get(8..) {
        Some(slice) => slice,
        None => return,
    };

    let mut offset = 0usize;
    let max_entries = (entry_count as usize).min(32);
    for _ in 0..max_entries {
        if offset >= entries_data.len() || *elements_seen >= MAX_CONTAINER_ELEMENTS {
            break;
        }
        *elements_seen += 1;
        let Some((fourcc, entry_payload, next_offset, _)) = read_mp4_box(entries_data, offset)
        else {
            break;
        };

        let codec_str = fourcc_to_string(fourcc);
        if matches!(&fourcc, b"encv" | b"enca" | b"encs" | b"drmi") {
            record_drm_diagnostic(
                manifest,
                &format!("Detected encrypted MP4 sample entry '{codec_str}' (DRM protected)."),
                Some(codec_str.clone()),
            );
        }

        if acc.codec.is_none() {
            acc.codec = Some(codec_str);
        }

        // VisualSampleEntry fallback width/height (offset 24..28 in entry payload).
        if matches!(acc.handler_type.as_ref(), Some(b"vide"))
            || matches!(
                &fourcc,
                b"avc1" | b"avc3" | b"hev1" | b"hvc1" | b"av01" | b"vp08" | b"vp09" | b"encv"
            )
        {
            if acc.width.is_none()
                && let Some(w) = read_be_u16(entry_payload, 24).filter(|&v| v > 0)
            {
                acc.width = Some(u32::from(w));
            }
            if acc.height.is_none()
                && let Some(h) = read_be_u16(entry_payload, 26).filter(|&v| v > 0)
            {
                acc.height = Some(u32::from(h));
            }
        }

        // AudioSampleEntry channels (offset 16..18) and sample rate 16.16 fixed-point (24..28).
        if matches!(acc.handler_type.as_ref(), Some(b"soun"))
            || matches!(
                &fourcc,
                b"mp4a" | b"Opus" | b"fLaC" | b"ac-3" | b"ec-3" | b"enca"
            )
        {
            if acc.channels.is_none()
                && let Some(ch) = read_be_u16(entry_payload, 16).filter(|&v| v > 0)
            {
                acc.channels = Some(ch);
            }
            if acc.sample_rate_hz.is_none()
                && let Some(sr_fp) = read_be_u32(entry_payload, 24)
            {
                let sr = sr_fp >> 16;
                if sr > 0 {
                    acc.sample_rate_hz = Some(sr);
                }
            }
        }

        if next_offset <= offset {
            break;
        }
        offset = next_offset;
    }
}

fn finalize_mp4_track(
    acc: Mp4TrackAccumulator,
    movie_timescale: Option<u32>,
    manifest: &mut VideoManifest,
) {
    let duration_secs = match (acc.mdhd_duration, acc.mdhd_timescale) {
        (Some(dur), Some(ts)) if ts > 0 => Some(dur as f64 / f64::from(ts)),
        _ => match (acc.tkhd_duration, movie_timescale) {
            (Some(dur), Some(ts)) if ts > 0 => Some(dur as f64 / f64::from(ts)),
            _ => None,
        },
    };

    let track_id = acc
        .track_id
        .unwrap_or_else(|| (manifest.video_tracks.len() + manifest.audio_tracks.len() + 1) as u32);

    match acc.handler_type.as_ref() {
        Some(b"vide") => {
            manifest.video_tracks.push(VideoTrackInfo {
                track_id,
                codec: acc.codec,
                width: acc.width,
                height: acc.height,
                duration_secs,
                language: acc.language,
            });
        }
        Some(b"soun") => {
            let symphonia_handoff_ready = !matches!(acc.codec.as_deref(), Some("enca"));
            manifest.audio_tracks.push(VideoAudioTrackInfo {
                track_id,
                codec: acc.codec,
                sample_rate_hz: acc.sample_rate_hz,
                channels: acc.channels,
                duration_secs,
                language: acc.language,
                symphonia_handoff_ready,
            });
        }
        Some(b"subt" | b"text" | b"sbtl") => {
            manifest.captions.push(VideoCaptionTrack {
                kind: "subtitles".to_owned(),
                srclang: acc.language,
                label: acc.codec,
                src: None,
                extracted_text: None,
                untrusted_source: true,
            });
        }
        _ => {
            // Infer from codec FourCC if handler box was omitted.
            if let Some(codec) = acc.codec.as_deref() {
                if matches!(
                    codec,
                    "avc1" | "avc3" | "hev1" | "hvc1" | "av01" | "vp08" | "vp09" | "encv"
                ) {
                    manifest.video_tracks.push(VideoTrackInfo {
                        track_id,
                        codec: acc.codec,
                        width: acc.width,
                        height: acc.height,
                        duration_secs,
                        language: acc.language,
                    });
                } else if matches!(codec, "mp4a" | "Opus" | "fLaC" | "ac-3" | "ec-3" | "enca") {
                    let symphonia_handoff_ready = codec != "enca";
                    manifest.audio_tracks.push(VideoAudioTrackInfo {
                        track_id,
                        codec: acc.codec,
                        sample_rate_hz: acc.sample_rate_hz,
                        channels: acc.channels,
                        duration_secs,
                        language: acc.language,
                        symphonia_handoff_ready,
                    });
                }
            }
        }
    }
}

fn decode_iso639_packed(packed: u16) -> Option<String> {
    let c1 = ((packed >> 10) & 0x1F) as u8;
    let c2 = ((packed >> 5) & 0x1F) as u8;
    let c3 = (packed & 0x1F) as u8;
    if c1 == 0 || c2 == 0 || c3 == 0 {
        return None;
    }
    let bytes = [
        c1.saturating_add(0x60),
        c2.saturating_add(0x60),
        c3.saturating_add(0x60),
    ];
    if bytes.iter().all(|b| b.is_ascii_lowercase()) {
        String::from_utf8(bytes.to_vec()).ok()
    } else {
        None
    }
}
