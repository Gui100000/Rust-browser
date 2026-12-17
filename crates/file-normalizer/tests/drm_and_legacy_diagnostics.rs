//! Integration tests verifying DRM, encrypted PDF, legacy OLE2, and document conversion
//! diagnostic propagation across `UniversalNormalizer`, `YolowPdfNormalizer`,
//! `VideoManifestEntry`, and `FileMetadataInspector` under both default features and
//! `--no-default-features`.

use browser_core::TrustLevel;
use file_normalizer::diagnostics::OLE2_MAGIC;
use file_normalizer::{
    FileMetadataInspector, NormalizerError, UniversalNormalizer, VideoDiagnosticCode,
    VideoManifestEntry,
};

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = (8 + payload.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_ftyp() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(b"isom");
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(b"isommp42");
    mp4_box(b"ftyp", &payload)
}

fn mp4_stsd_video(codec: &[u8; 4], width: u16, height: u16) -> Vec<u8> {
    let mut entry = vec![0u8; 32];
    entry[24..26].copy_from_slice(&width.to_be_bytes());
    entry[26..28].copy_from_slice(&height.to_be_bytes());
    let sample_box = mp4_box(codec, &entry);

    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_be_bytes());
    payload.extend_from_slice(&1u32.to_be_bytes());
    payload.extend_from_slice(&sample_box);
    mp4_box(b"stsd", &payload)
}

fn mp4_hdlr(handler: &[u8; 4]) -> Vec<u8> {
    let mut payload = vec![0u8; 24];
    payload[8..12].copy_from_slice(handler);
    mp4_box(b"hdlr", &payload)
}

fn build_drm_mp4(include_pssh: bool, use_encv: bool) -> Vec<u8> {
    let codec = if use_encv { b"encv" } else { b"avc1" };
    let stbl = mp4_box(b"stbl", &mp4_stsd_video(codec, 1280, 720));
    let minf = mp4_box(b"minf", &stbl);
    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mp4_hdlr(b"vide"));
    mdia_body.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_body);
    let trak = mp4_box(b"trak", &mdia);

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&trak);
    if include_pssh {
        moov_body.extend_from_slice(&mp4_box(b"pssh", &[0u8; 24]));
    }
    let moov = mp4_box(b"moov", &moov_body);

    let mut out = Vec::new();
    out.extend_from_slice(&mp4_ftyp());
    out.extend_from_slice(&moov);
    out
}

#[cfg(feature = "documents")]
#[test]
fn universal_normalizer_propagates_corrupt_docx_conversion_failure() {
    let corrupt_docx = b"PK\x03\x04corrupt-not-a-valid-docx-archive";
    let err = UniversalNormalizer::default()
        .normalize_bytes(
            "https://example.org/damaged.docx",
            Some("damaged.docx"),
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            corrupt_docx,
        )
        .expect_err("corrupt DOCX must fail with ConversionFailed");

    match err {
        NormalizerError::ConversionFailed(msg) => {
            assert!(
                msg.contains("yolowdoc"),
                "expected underlying yolowdoc error message, got: {msg}"
            );
        }
        other => panic!("expected ConversionFailed, got {other:?}"),
    }
}

#[test]
fn universal_normalizer_reports_legacy_ole2_doc_format() {
    let mut ole2_doc = OLE2_MAGIC.to_vec();
    ole2_doc.extend_from_slice(&[0u8; 64]);

    let err = UniversalNormalizer::default()
        .normalize_bytes(
            "https://example.org/legacy.doc",
            Some("legacy.doc"),
            "application/msword",
            &ole2_doc,
        )
        .expect_err("OLE2 binary .doc must return LegacyFormatUnsupported");

    match err {
        NormalizerError::LegacyFormatUnsupported { format, detail } => {
            assert_eq!(format, "doc");
            assert!(
                detail.contains("OLE2"),
                "expected OLE2 explanation in detail, got: {detail}"
            );
        }
        other => panic!("expected LegacyFormatUnsupported, got {other:?}"),
    }
}

#[test]
fn universal_normalizer_reports_encrypted_pdf_drm_error() {
    let encrypted_pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Size 2 /Encrypt 5 0 R >>\n%%EOF";

    let err = UniversalNormalizer::default()
        .normalize_bytes(
            "https://example.org/protected.pdf",
            Some("protected.pdf"),
            "application/pdf",
            encrypted_pdf,
        )
        .expect_err("encrypted PDF must return DrmOrEncryptedContent");

    match err {
        NormalizerError::DrmOrEncryptedContent { format, detail } => {
            assert_eq!(format, "pdf");
            assert!(
                detail.contains("/Encrypt"),
                "expected /Encrypt detail, got: {detail}"
            );
        }
        other => panic!("expected DrmOrEncryptedContent, got {other:?}"),
    }
}

#[cfg(feature = "pdf")]
#[test]
fn yolow_pdf_normalizer_reports_encrypted_pdf_drm_error() {
    let encrypted_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << /Encrypt 3 0 R >>\n%%EOF";
    let err = file_normalizer::YolowPdfNormalizer
        .normalize_bytes("https://example.org/secret.pdf", encrypted_pdf)
        .expect_err("YolowPdfNormalizer must reject encrypted PDFs");

    assert!(matches!(
        err,
        NormalizerError::DrmOrEncryptedContent { ref format, .. } if format == "pdf"
    ));
}

#[test]
fn universal_normalizer_preserves_video_drm_diagnostics_in_manifest_and_markdown() {
    let drm_mp4 = build_drm_mp4(true, true);
    let fc = UniversalNormalizer::default()
        .normalize_bytes(
            "https://example.org/protected.mp4",
            Some("protected.mp4"),
            "video/mp4",
            &drm_mp4,
        )
        .expect("DRM MP4 should normalize with explicit diagnostics");

    assert_eq!(fc.manifests.videos.len(), 1);
    let entry = &fc.manifests.videos[0];
    assert!(
        entry
            .diagnostics
            .iter()
            .any(|d| d.code == VideoDiagnosticCode::DrmProtected),
        "expected VideoDiagnosticCode::DrmProtected in manifest entry: {:?}",
        entry.diagnostics
    );
    assert!(
        fc.bundle.markdown.contains("## Diagnostics"),
        "expected ## Diagnostics section in markdown:\n{}",
        fc.bundle.markdown
    );
    assert!(
        fc.bundle.markdown.contains("drm_protected"),
        "expected drm_protected diagnostic in markdown:\n{}",
        fc.bundle.markdown
    );

    // Non-empty diagnostics must serialize into video_manifest.json.
    let json = serde_json::to_value(entry).expect("VideoManifestEntry should serialize");
    assert!(json.get("diagnostics").is_some());
}

#[test]
fn file_metadata_inspector_records_warnings_for_drm_video_and_encrypted_pdf() {
    let inspector = FileMetadataInspector::new();

    let drm_mp4 = build_drm_mp4(true, true);
    let video_report = inspector.inspect(
        &drm_mp4,
        Some("drm_clip.mp4"),
        TrustLevel::UntrustedWebContent,
        "https://example.org/drm_clip.mp4",
    );
    assert!(
        video_report
            .warnings
            .iter()
            .any(|w| w.contains("drm_protected")),
        "expected drm_protected warning in metadata report, got: {:?}",
        video_report.warnings
    );

    let encrypted_pdf =
        b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj\ntrailer << /Encrypt 4 0 R >>\n%%EOF";
    let pdf_report = inspector.inspect(
        encrypted_pdf,
        Some("locked.pdf"),
        TrustLevel::UntrustedWebContent,
        "https://example.org/locked.pdf",
    );
    assert!(
        pdf_report.warnings.iter().any(|w| w.contains("/Encrypt")),
        "expected /Encrypt warning in metadata report, got: {:?}",
        pdf_report.warnings
    );
}

#[test]
fn video_manifest_entry_omits_empty_diagnostics_for_json_backward_compatibility() {
    let entry = VideoManifestEntry {
        id: "vid_1".to_owned(),
        uri: "https://example.org/clip.mp4".to_owned(),
        local_path: None,
        mime_type: "video/mp4".to_owned(),
        poster: None,
        duration_secs: Some(12.5),
        keyframes: vec!["video/frame_0.png".to_owned()],
        diagnostics: Vec::new(),
    };

    let json_val = serde_json::to_value(&entry).expect("entry should serialize");
    let obj = json_val.as_object().expect("entry should be a JSON object");
    assert!(
        !obj.contains_key("diagnostics"),
        "empty diagnostics must be omitted from JSON: {json_val}"
    );

    // Deserializing a legacy JSON object without `diagnostics` must default to empty.
    let legacy_json = r#"{
        "id": "vid_1",
        "uri": "https://example.org/clip.mp4",
        "local_path": null,
        "mime_type": "video/mp4",
        "poster": null,
        "duration_secs": 12.5,
        "keyframes": ["video/frame_0.png"]
    }"#;
    let decoded: VideoManifestEntry = serde_json::from_str(legacy_json)
        .expect("legacy JSON without diagnostics must deserialize");
    assert_eq!(decoded, entry);
}
