use super::*;
use crate::normalizer::NormalizerError;
use crate::search::{Bm25ChunkIndex, slice_markdown_into_chunks};
use crate::slicer::Bm25Slicer;

// ------------------------------------------------------------------------
// Synthetic MP4 Builder Helpers
// ------------------------------------------------------------------------

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_ftyp(major: &[u8; 4]) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(major);
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(b"isommp42");
    mp4_box(b"ftyp", &payload)
}

fn mp4_mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 100];
    payload[12..16].copy_from_slice(&timescale.to_be_bytes());
    payload[16..20].copy_from_slice(&duration.to_be_bytes());
    mp4_box(b"mvhd", &payload)
}

fn mp4_tkhd_v0(track_id: u32, duration: u32, width: u32, height: u32) -> Vec<u8> {
    let mut payload = vec![0u8; 84];
    payload[12..16].copy_from_slice(&track_id.to_be_bytes());
    payload[20..24].copy_from_slice(&duration.to_be_bytes());
    payload[76..80].copy_from_slice(&(width << 16).to_be_bytes());
    payload[80..84].copy_from_slice(&(height << 16).to_be_bytes());
    mp4_box(b"tkhd", &payload)
}

fn mp4_mdhd_v0(timescale: u32, duration: u32, lang: [u8; 3]) -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    payload[12..16].copy_from_slice(&timescale.to_be_bytes());
    payload[16..20].copy_from_slice(&duration.to_be_bytes());
    let packed: u16 = (u16::from(lang[0] - 0x60) << 10)
        | (u16::from(lang[1] - 0x60) << 5)
        | u16::from(lang[2] - 0x60);
    payload[20..22].copy_from_slice(&packed.to_be_bytes());
    mp4_box(b"mdhd", &payload)
}

fn mp4_hdlr(handler: &[u8; 4]) -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    payload[8..12].copy_from_slice(handler);
    mp4_box(b"hdlr", &payload)
}

fn mp4_stsd_video(codec: &[u8; 4], width: u16, height: u16) -> Vec<u8> {
    let mut entry = vec![0u8; 32];
    entry[24..26].copy_from_slice(&width.to_be_bytes());
    entry[26..28].copy_from_slice(&height.to_be_bytes());
    let sample_box = mp4_box(codec, &entry);

    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes()); // version/flags
    payload.extend_from_slice(&1u32.to_be_bytes()); // entry_count
    payload.extend_from_slice(&sample_box);
    mp4_box(b"stsd", &payload)
}

fn mp4_stsd_audio(codec: &[u8; 4], channels: u16, sample_rate: u32) -> Vec<u8> {
    let mut entry = vec![0u8; 28];
    entry[16..18].copy_from_slice(&channels.to_be_bytes());
    entry[24..28].copy_from_slice(&(sample_rate << 16).to_be_bytes());
    let sample_box = mp4_box(codec, &entry);

    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&sample_box);
    mp4_box(b"stsd", &payload)
}

fn build_synthetic_mp4(include_drm: bool) -> Vec<u8> {
    let video_codec = if include_drm { b"encv" } else { b"avc1" };
    let stbl_video = mp4_box(b"stbl", &mp4_stsd_video(video_codec, 1920, 1080));
    let minf_video = mp4_box(b"minf", &stbl_video);
    let mut mdia_video_body = Vec::new();
    mdia_video_body.extend_from_slice(&mp4_mdhd_v0(90_000, 900_000, *b"eng"));
    mdia_video_body.extend_from_slice(&mp4_hdlr(b"vide"));
    mdia_video_body.extend_from_slice(&minf_video);
    let mdia_video = mp4_box(b"mdia", &mdia_video_body);
    let mut trak_video_body = Vec::new();
    trak_video_body.extend_from_slice(&mp4_tkhd_v0(1, 10_000, 1920, 1080));
    trak_video_body.extend_from_slice(&mdia_video);
    let trak_video = mp4_box(b"trak", &trak_video_body);

    let stbl_audio = mp4_box(b"stbl", &mp4_stsd_audio(b"mp4a", 2, 48_000));
    let minf_audio = mp4_box(b"minf", &stbl_audio);
    let mut mdia_audio_body = Vec::new();
    mdia_audio_body.extend_from_slice(&mp4_mdhd_v0(48_000, 480_000, *b"eng"));
    mdia_audio_body.extend_from_slice(&mp4_hdlr(b"soun"));
    mdia_audio_body.extend_from_slice(&minf_audio);
    let mdia_audio = mp4_box(b"mdia", &mdia_audio_body);
    let mut trak_audio_body = Vec::new();
    trak_audio_body.extend_from_slice(&mp4_tkhd_v0(2, 10_000, 0, 0));
    trak_audio_body.extend_from_slice(&mdia_audio);
    let trak_audio = mp4_box(b"trak", &trak_audio_body);

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mp4_mvhd_v0(1000, 10_000));
    moov_body.extend_from_slice(&trak_video);
    moov_body.extend_from_slice(&trak_audio);
    if include_drm {
        // Widevine PSSH box inside moov.
        moov_body.extend_from_slice(&mp4_box(b"pssh", &[0u8; 24]));
    }

    let mut file = Vec::new();
    file.extend_from_slice(&mp4_ftyp(b"isom"));
    file.extend_from_slice(&mp4_box(b"moov", &moov_body));
    file
}

// ------------------------------------------------------------------------
// Synthetic EBML (WebM / Matroska) Builder Helpers
// ------------------------------------------------------------------------

fn ebml_vint_size(len: usize) -> Vec<u8> {
    if len < 0x7F {
        vec![0x80 | (len as u8)]
    } else if len < 0x3FFF {
        let v = 0x4000u16 | (len as u16);
        v.to_be_bytes().to_vec()
    } else {
        let v = 0x20_0000u32 | (len as u32);
        v.to_be_bytes()[1..].to_vec()
    }
}

fn ebml_elem(id_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(id_bytes);
    out.extend_from_slice(&ebml_vint_size(payload.len()));
    out.extend_from_slice(payload);
    out
}

fn build_synthetic_ebml(doctype: &str, encrypted: bool) -> Vec<u8> {
    let ebml_header = ebml_elem(
        &[0x1A, 0x45, 0xDF, 0xA3],
        &ebml_elem(&[0x42, 0x82], doctype.as_bytes()),
    );

    let mut info_body = Vec::new();
    info_body.extend_from_slice(&ebml_elem(&[0x2A, 0xD7, 0xB1], &1_000_000u32.to_be_bytes()));
    info_body.extend_from_slice(&ebml_elem(&[0x44, 0x89], &12_500.0f64.to_be_bytes()));
    let info = ebml_elem(&[0x15, 0x49, 0xA9, 0x66], &info_body);

    let mut video_settings = Vec::new();
    video_settings.extend_from_slice(&ebml_elem(&[0xB0], &1280u16.to_be_bytes()));
    video_settings.extend_from_slice(&ebml_elem(&[0xBA], &720u16.to_be_bytes()));

    let mut video_track_body = Vec::new();
    video_track_body.extend_from_slice(&ebml_elem(&[0xD7], &[1]));
    video_track_body.extend_from_slice(&ebml_elem(&[0x83], &[1])); // video
    video_track_body.extend_from_slice(&ebml_elem(&[0x86], b"V_VP9"));
    video_track_body.extend_from_slice(&ebml_elem(&[0x22, 0xB5, 0x9C], b"eng"));
    video_track_body.extend_from_slice(&ebml_elem(&[0xE0], &video_settings));
    if encrypted {
        let enc = ebml_elem(&[0x50, 0x35], &[0x05]);
        let encoding = ebml_elem(&[0x62, 0x40], &enc);
        video_track_body.extend_from_slice(&ebml_elem(&[0x6D, 0x80], &encoding));
    }
    let video_track = ebml_elem(&[0xAE], &video_track_body);

    let mut audio_settings = Vec::new();
    audio_settings.extend_from_slice(&ebml_elem(&[0xB5], &48_000.0f32.to_be_bytes()));
    audio_settings.extend_from_slice(&ebml_elem(&[0x9F], &[2]));

    let mut audio_track_body = Vec::new();
    audio_track_body.extend_from_slice(&ebml_elem(&[0xD7], &[2]));
    audio_track_body.extend_from_slice(&ebml_elem(&[0x83], &[2])); // audio
    audio_track_body.extend_from_slice(&ebml_elem(&[0x86], b"A_OPUS"));
    audio_track_body.extend_from_slice(&ebml_elem(&[0xE1], &audio_settings));
    let audio_track = ebml_elem(&[0xAE], &audio_track_body);

    let mut tracks_body = Vec::new();
    tracks_body.extend_from_slice(&video_track);
    tracks_body.extend_from_slice(&audio_track);
    let tracks = ebml_elem(&[0x16, 0x54, 0xAE, 0x6B], &tracks_body);

    let mut segment_body = Vec::new();
    segment_body.extend_from_slice(&info);
    segment_body.extend_from_slice(&tracks);
    let segment = ebml_elem(&[0x18, 0x53, 0x80, 0x67], &segment_body);

    let mut out = Vec::new();
    out.extend_from_slice(&ebml_header);
    out.extend_from_slice(&segment);
    out
}

// ------------------------------------------------------------------------
// Unit Tests
// ------------------------------------------------------------------------

#[test]
fn extracts_html_video_with_poster_sources_and_tracks() {
    let html = r#"<html><body>
        <h1>Architecture Walkthrough</h1>
        <video poster="https://cdn.example.org/poster.jpg" width="1280" height="720">
          <source src="https://cdn.example.org/walkthrough.webm" type="video/webm" />
          <source src="https://cdn.example.org/walkthrough.mp4" type="video/mp4" />
          <track kind="captions" srclang="en" label="English CC" src="https://cdn.example.org/en.vtt" />
          <track kind="subtitles" srclang="fr" label="French" src="https://cdn.example.org/fr.vtt" />
        </video>
    </body></html>"#;

    let normalizer = VideoNormalizer::new();
    let manifests = normalizer
        .normalize_html("https://docs.example.org/video", html)
        .expect("html video extraction should succeed");

    assert_eq!(manifests.len(), 1);
    let manifest = &manifests[0];
    assert_eq!(
        manifest.container_format,
        VideoContainerFormat::HtmlEmbedded
    );
    assert_eq!(
        manifest.source_uri,
        "https://cdn.example.org/walkthrough.webm"
    );
    assert_eq!(manifest.mime_type, "video/webm");
    assert_eq!(manifest.width, Some(1280));
    assert_eq!(manifest.height, Some(720));
    assert_eq!(
        manifest.poster_uri.as_deref(),
        Some("https://cdn.example.org/poster.jpg")
    );
    assert_eq!(manifest.sources.len(), 2);
    assert_eq!(
        manifest.sources[1].src,
        "https://cdn.example.org/walkthrough.mp4"
    );
    assert_eq!(manifest.captions.len(), 2);
    assert_eq!(manifest.captions[0].kind, "captions");
    assert_eq!(manifest.captions[0].srclang.as_deref(), Some("en"));
    assert_eq!(manifest.captions[0].label.as_deref(), Some("English CC"));
    assert!(manifest.captions[0].untrusted_source);
    assert!(manifest.untrusted_source);
    assert_eq!(manifest.provenance, UNTRUSTED_VIDEO_PROVENANCE);

    // MetadataOnlyKeyframeExtractor preserves poster and emits RawFrameDecodingDisabled.
    assert_eq!(manifest.keyframes.len(), 1);
    assert!(manifest.keyframes[0].is_poster);
    assert_eq!(
        manifest.keyframes[0].path.as_deref(),
        Some("https://cdn.example.org/poster.jpg")
    );
    assert!(
        manifest
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
    );
}

#[test]
fn parses_synthetic_mp4_header_and_drm_pssh_encv_diagnostics() {
    let normalizer = VideoNormalizer::new();

    // 1. Clean MP4 with H.264 video + AAC audio.
    let clean_mp4 = build_synthetic_mp4(false);
    let manifest = normalizer
        .normalize_container_bytes("file:///demo.mp4", Some("video/mp4"), &clean_mp4)
        .expect("synthetic MP4 should parse");

    assert_eq!(manifest.container_format, VideoContainerFormat::Mp4);
    assert_eq!(manifest.width, Some(1920));
    assert_eq!(manifest.height, Some(1080));
    assert!((manifest.duration_secs.unwrap() - 10.0).abs() < 1e-6);
    assert_eq!(manifest.video_tracks.len(), 1);
    assert_eq!(manifest.video_tracks[0].codec.as_deref(), Some("avc1"));
    assert_eq!(manifest.video_tracks[0].language.as_deref(), Some("eng"));
    assert_eq!(manifest.audio_tracks.len(), 1);
    assert_eq!(manifest.audio_tracks[0].codec.as_deref(), Some("mp4a"));
    assert_eq!(manifest.audio_tracks[0].channels, Some(2));
    assert_eq!(manifest.audio_tracks[0].sample_rate_hz, Some(48_000));
    assert!(manifest.audio_tracks[0].symphonia_handoff_ready);
    assert!(!manifest.is_drm_protected());
    assert!(manifest.untrusted_source);

    // 2. DRM-protected MP4 with encv sample entry + pssh box.
    let drm_mp4 = build_synthetic_mp4(true);
    let drm_manifest = normalizer
        .normalize_container_bytes("file:///drm.mp4", Some("video/mp4"), &drm_mp4)
        .expect("DRM MP4 should produce structured manifest without panicking");

    assert!(drm_manifest.is_drm_protected());
    let drm_diags: Vec<_> = drm_manifest
        .diagnostics
        .iter()
        .filter(|d| d.code == VideoDiagnosticCode::DrmProtected)
        .collect();
    assert!(
        drm_diags.len() >= 2,
        "expected both encv and pssh DRM diagnostics, got: {drm_diags:?}"
    );
    assert!(
        drm_manifest
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
    );
}

#[test]
fn parses_synthetic_webm_and_matroska_ebml_headers() {
    let normalizer = VideoNormalizer::new();

    let webm_bytes = build_synthetic_ebml("webm", false);
    let webm = normalizer
        .normalize_container_bytes("file:///clip.webm", None, &webm_bytes)
        .expect("synthetic WebM should parse");

    assert_eq!(webm.container_format, VideoContainerFormat::WebM);
    assert_eq!(webm.mime_type, "video/webm");
    assert_eq!(webm.width, Some(1280));
    assert_eq!(webm.height, Some(720));
    assert!((webm.duration_secs.unwrap() - 12.5).abs() < 1e-6);
    assert_eq!(webm.video_tracks.len(), 1);
    assert_eq!(webm.video_tracks[0].codec.as_deref(), Some("V_VP9"));
    assert_eq!(webm.video_tracks[0].language.as_deref(), Some("eng"));
    assert_eq!(webm.audio_tracks.len(), 1);
    assert_eq!(webm.audio_tracks[0].codec.as_deref(), Some("A_OPUS"));
    assert_eq!(webm.audio_tracks[0].sample_rate_hz, Some(48_000));
    assert_eq!(webm.audio_tracks[0].channels, Some(2));
    assert!(webm.audio_tracks[0].symphonia_handoff_ready);
    assert!(!webm.is_drm_protected());

    let mkv_bytes = build_synthetic_ebml("matroska", true);
    let mkv = normalizer
        .normalize_container_bytes("file:///movie.mkv", None, &mkv_bytes)
        .expect("synthetic Matroska should parse");

    assert_eq!(mkv.container_format, VideoContainerFormat::Matroska);
    assert_eq!(mkv.mime_type, "video/x-matroska");
    assert!(mkv.is_drm_protected());
}

#[test]
fn handles_malformed_truncated_and_oversized_inputs_without_panicking() {
    let limits = VideoExtractionLimits::new().with_max_file_bytes(64);
    let normalizer = VideoNormalizer::new().with_limits(limits);

    // 1. Empty input.
    let empty = normalizer
        .normalize_container_bytes("file:///empty.mp4", Some("video/mp4"), &[])
        .expect("empty input must not error or panic");
    assert!(
        empty
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
    );

    // 2. Truncated MP4 with impossible box size (size = 4 < 8) and truncated header.
    let bad_mp4 = [0x00, 0x00, 0x00, 0x04, b'f', b't', b'y', b'p'];
    let parsed_bad = normalizer
        .normalize_container_bytes("file:///bad.mp4", Some("video/mp4"), &bad_mp4)
        .expect("malformed MP4 must not panic");
    assert!(
        parsed_bad
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
    );

    // 3. Truncated EBML header with invalid zero-byte VINT.
    let bad_ebml = [0x1A, 0x45, 0xDF, 0xA3, 0x00, 0xFF, 0xFF];
    let parsed_ebml = normalizer
        .normalize_container_bytes("file:///bad.webm", Some("video/webm"), &bad_ebml)
        .expect("malformed EBML must not panic");
    assert!(
        parsed_ebml
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::MalformedContainer)
    );

    // 4. Oversized container triggers SizeLimitExceeded.
    let oversized = vec![0u8; 128];
    let over = normalizer
        .normalize_container_bytes("file:///huge.mp4", Some("video/mp4"), &oversized)
        .expect("oversized container must return structured diagnostic");
    assert!(
        over.diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::SizeLimitExceeded)
    );
}

#[test]
fn extracts_webvtt_and_srt_captions_for_bm25_indexing() {
    let webvtt = "\u{FEFF}WEBVTT - Pure Rust Browser Demo\nKind: captions\n\n\
        NOTE This comment block must be skipped.\n\n\
        intro-cue\n\
        00:00:01.000 --> 00:00:04.500 align:start\n\
        <v Alice>Welcome to the <b>Pure-Rust</b> taint firewall demo &amp; walkthrough.</v>\n\n\
        00:00:05.000 --> 00:00:08.000\n\
        Zero C++ dependencies <00:00:06.000>verified with cargo-deny.\n";

    let vtt_text = extract_caption_text(webvtt);
    assert_eq!(
        vtt_text,
        "Welcome to the Pure-Rust taint firewall demo & walkthrough.\nZero C++ dependencies verified with cargo-deny."
    );

    let srt = "1\r\n00:00:01,200 --> 00:00:03,800\r\n<i>First subtitle line</i>\r\n\r\n\
        2\r\n00:00:04,000 --> 00:00:07,500\r\n{\\an8}Merkle semantic diffing reduces tokens.\r\n";

    let srt_text = extract_caption_text(srt);
    assert_eq!(
        srt_text,
        "First subtitle line\nMerkle semantic diffing reduces tokens."
    );

    // Verify caption text integrates cleanly with VideoNormalizer + Bm25ChunkIndex + Bm25Slicer.
    let normalizer = VideoNormalizer::new()
        .with_limits(VideoExtractionLimits::new().with_max_caption_bytes(1024));
    let mut track = VideoCaptionTrack {
        kind: "captions".to_owned(),
        srclang: Some("en".to_owned()),
        label: Some("English".to_owned()),
        src: Some("https://cdn.example.org/demo.vtt".to_owned()),
        extracted_text: None,
        untrusted_source: true,
    };
    let diags = normalizer.parse_caption_track(&mut track, webvtt);
    assert!(diags.is_empty());
    assert!(
        track
            .extracted_text
            .as_deref()
            .unwrap()
            .contains("taint firewall")
    );

    let mut manifest = VideoManifest::new(
        "https://cdn.example.org/demo.mp4",
        VideoContainerFormat::Mp4,
        "video/mp4",
    );
    manifest.captions.push(track);
    let searchable = manifest.searchable_text();

    let chunks = slice_markdown_into_chunks(&manifest.source_uri, &searchable, 64);
    let mut index = Bm25ChunkIndex::new().expect("bm25 index should initialize");
    index
        .index_chunks(&chunks)
        .expect("caption chunks should index");
    let hits = index
        .search("taint firewall", 3)
        .expect("bm25 search should succeed");
    assert!(!hits.is_empty());
    assert!(hits[0].content.contains("taint firewall"));

    let sliced = Bm25Slicer::new().slice(&searchable, "cargo deny", 512);
    assert!(!sliced.is_empty());
    assert!(sliced[0].content.contains("cargo-deny"));
}

#[test]
fn custom_mock_keyframe_extractor_plugin_integrates_cleanly() {
    struct MockKeyframeExtractor;

    impl VideoKeyframeExtractor for MockKeyframeExtractor {
        fn extract_keyframes(
            &self,
            input: &[u8],
            manifest: &VideoManifest,
        ) -> Result<(Vec<VideoKeyframe>, Vec<VideoDiagnostic>), NormalizerError> {
            let dur = manifest.duration_secs.unwrap_or(10.0);
            let frames = vec![
                VideoKeyframe {
                    timestamp_secs: 0.0,
                    path: Some("video/frame_0001.png".to_owned()),
                    mime_type: "image/png".to_owned(),
                    width: manifest.width,
                    height: manifest.height,
                    description: Some(format!("sampled from {} bytes", input.len())),
                    is_poster: false,
                },
                VideoKeyframe {
                    timestamp_secs: dur / 2.0,
                    path: Some("video/frame_0002.png".to_owned()),
                    mime_type: "image/png".to_owned(),
                    width: manifest.width,
                    height: manifest.height,
                    description: Some("midpoint keyframe".to_owned()),
                    is_poster: false,
                },
            ];
            Ok((frames, Vec::new()))
        }
    }

    let normalizer =
        VideoNormalizer::new().with_keyframe_extractor(Box::new(MockKeyframeExtractor));
    let mp4 = build_synthetic_mp4(false);
    let manifest = normalizer
        .normalize_container_bytes("file:///plugin_demo.mp4", Some("video/mp4"), &mp4)
        .expect("mock plugin should succeed");

    assert_eq!(manifest.keyframes.len(), 2);
    assert_eq!(
        manifest.keyframes[0].path.as_deref(),
        Some("video/frame_0001.png")
    );
    assert!((manifest.keyframes[1].timestamp_secs - 5.0).abs() < 1e-6);
    assert!(
        !manifest
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::RawFrameDecodingDisabled)
    );

    // Verify JSON serialization round-trip and Layer 1 entry conversion.
    let json = serde_json::to_string_pretty(&manifest).expect("manifest should serialize");
    let parsed: VideoManifest = serde_json::from_str(&json).expect("manifest should deserialize");
    assert_eq!(parsed, manifest);

    let entry = manifest.to_manifest_entry("vid_1");
    assert_eq!(entry.keyframes.len(), 2);
    assert_eq!(entry.keyframes[0], "video/frame_0001.png");
}
