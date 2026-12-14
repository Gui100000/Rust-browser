//! Integration tests for rights metadata propagation, `<head>` extraction, `noimageai`
//! image manifest redaction, optional `rights_manifest.json` sidecar output, and legacy JSON
//! deserialization compatibility in `file-normalizer`.

use std::fs;

use browser_core::{ControlMode, RightsDecision, RightsMetadata, RightsPolicyEvaluator};
use file_normalizer::{
    ChannelSelection, DocumentNormalizer, HtmlNormalizer, NormalizationHeaders, NormalizationInput,
    NormalizedBundle, PlainTextNormalizer, ProjectedNormalizedBundle,
};

#[test]
fn html_normalizer_extracts_head_meta_and_merges_http_headers() {
    let html = r#"<!doctype html>
    <html>
      <head>
        <title>Rights Protected Article</title>
        <meta name="robots" content="noindex, nofollow" />
        <meta name="tdm-reservation" content="1" />
        <meta name="tdm-policy" content="https://publisher.example/tdm-policy.json" />
        <meta name="copyright" content="Copyright 2026 Example Press" />
        <link rel="license" href="https://creativecommons.org/licenses/by-nc/4.0/" />
      </head>
      <body>
        <h1>Rights Protected Article</h1>
        <p>Body paragraph preserved verbatim.</p>
        <img src="https://publisher.example/hero.png" alt="Hero" width="640" height="360" />
      </body>
    </html>"#;

    let input = NormalizationInput {
        source_uri: "https://publisher.example/articles/1".to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    };

    let mut headers = NormalizationHeaders::new();
    headers.insert("X-Robots-Tag".to_owned(), "noai".to_owned());

    let four_channel = HtmlNormalizer
        .normalize_four_channel_with_headers(&input, &headers)
        .expect("HTML normalization with headers should succeed");

    // Body traversal is completely unaffected by the `<head>` pass.
    assert!(
        four_channel
            .bundle
            .markdown
            .contains("# Rights Protected Article")
    );
    assert!(
        four_channel
            .bundle
            .markdown
            .contains("Body paragraph preserved verbatim.")
    );
    assert_eq!(four_channel.bundle.images.len(), 1);
    assert_eq!(four_channel.manifests.images.len(), 1);

    let rights = four_channel
        .bundle
        .rights_metadata
        .as_ref()
        .expect("rights_metadata should be populated");
    assert!(rights.noai);
    assert!(!rights.noimageai);
    assert!(rights.noindex);
    assert!(rights.nofollow);
    assert_eq!(rights.tdm_reservation, Some(true));
    assert_eq!(
        rights.tdm_policy.as_deref(),
        Some("https://publisher.example/tdm-policy.json")
    );
    assert_eq!(
        rights.copyright.as_deref(),
        Some("Copyright 2026 Example Press")
    );
    assert_eq!(
        rights.license_url.as_deref(),
        Some("https://creativecommons.org/licenses/by-nc/4.0/")
    );

    // Policy evaluation blocks automated grounding while allowing HumanGui.
    assert!(
        RightsPolicyEvaluator::evaluate_metadata(ControlMode::HeadlessGrounding, rights)
            .is_blocked()
    );
    assert_eq!(
        RightsPolicyEvaluator::evaluate_metadata(ControlMode::HumanGui, rights),
        RightsDecision::Allow
    );

    // Projected bundles preserve rights_metadata even in llm_compact mode.
    let projected = four_channel.bundle.project(ChannelSelection::llm_compact());
    assert_eq!(projected.rights_metadata.as_ref(), Some(rights));
}

#[test]
fn noimageai_omits_image_manifests_in_both_bundle_and_four_channel_output() {
    let html = r#"<html>
      <head>
        <meta name="robots" content="noimageai" />
      </head>
      <body>
        <h1>Gallery</h1>
        <p>Text remains available.</p>
        <img src="https://example.org/photo1.jpg" alt="Photo 1" />
        <img src="https://example.org/photo2.png" alt="Photo 2" />
      </body>
    </html>"#;

    let input = NormalizationInput {
        source_uri: "https://example.org/gallery".to_owned(),
        mime_type: "text/html".to_owned(),
        content: html.to_owned(),
    };

    let bundle = HtmlNormalizer
        .normalize(&input)
        .expect("normalize should succeed");
    assert!(
        bundle.images.is_empty(),
        "bundle.images must be omitted under noimageai"
    );
    assert!(bundle.rights_metadata.as_ref().is_some_and(|r| r.noimageai));

    let four_channel = HtmlNormalizer
        .normalize_four_channel(&input)
        .expect("normalize_four_channel should succeed");
    assert!(four_channel.bundle.images.is_empty());
    assert!(
        four_channel.manifests.images.is_empty(),
        "manifests.images must be omitted under noimageai"
    );

    // Also verify `X-Robots-Tag: noimageai` header triggers image redaction without meta tag.
    let no_meta_html =
        r#"<html><body><img src="https://example.org/x.png" alt="X" /></body></html>"#;
    let no_meta_input = NormalizationInput {
        source_uri: "https://example.org/header-gallery".to_owned(),
        mime_type: "text/html".to_owned(),
        content: no_meta_html.to_owned(),
    };
    let mut headers = NormalizationHeaders::new();
    headers.insert("X-Robots-Tag".to_owned(), "noimageai".to_owned());
    let header_four_channel = HtmlNormalizer
        .normalize_four_channel_with_headers(&no_meta_input, &headers)
        .expect("normalize_four_channel_with_headers should succeed");
    assert!(header_four_channel.bundle.images.is_empty());
    assert!(header_four_channel.manifests.images.is_empty());
}

#[test]
fn write_to_dir_writes_optional_rights_manifest_sidecar_and_preserves_canonical_four_channels() {
    let base = std::env::temp_dir().join(format!(
        "rust_browser_rights_sidecar_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);

    // 1. Without rights metadata: exact 4 canonical files, NO rights_manifest.json sidecar.
    let plain_dir = base.join("without_rights");
    let plain_input = NormalizationInput {
        source_uri: "https://example.org/plain".to_owned(),
        mime_type: "text/html".to_owned(),
        content: "<html><body><h1>Open</h1></body></html>".to_owned(),
    };
    let plain_bundle = HtmlNormalizer
        .normalize_four_channel(&plain_input)
        .expect("plain HTML should normalize");
    assert!(plain_bundle.bundle.rights_metadata.is_none());
    let plain_out = plain_bundle
        .write_to_dir(&plain_dir)
        .expect("write_to_dir should succeed");
    assert!(plain_out.content_md_path.is_file());
    assert!(plain_out.images_manifest_path.is_file());
    assert!(plain_out.video_manifest_path.is_file());
    assert!(plain_out.audio_manifest_path.is_file());
    assert!(plain_out.rights_manifest_path.is_none());
    assert!(!plain_dir.join("rights_manifest.json").exists());

    // 2. With rights metadata: 4 canonical files unchanged + rights_manifest.json sidecar written.
    let rights_dir = base.join("with_rights");
    let rights_input = NormalizationInput {
        source_uri: "https://example.org/protected".to_owned(),
        mime_type: "text/html".to_owned(),
        content: r#"<html><head><meta name="tdm-reservation" content="1" /><link rel="license" href="https://example.org/license" /></head><body><h1>Protected</h1></body></html>"#.to_owned(),
    };
    let rights_bundle = HtmlNormalizer
        .normalize_four_channel(&rights_input)
        .expect("protected HTML should normalize");
    let rights_out = rights_bundle
        .write_to_dir(&rights_dir)
        .expect("write_to_dir with rights should succeed");
    assert!(rights_out.content_md_path.is_file());
    assert!(rights_out.images_manifest_path.is_file());
    assert!(rights_out.video_manifest_path.is_file());
    assert!(rights_out.audio_manifest_path.is_file());
    let sidecar_path = rights_out
        .rights_manifest_path
        .expect("rights_manifest.json path should be returned");
    assert!(sidecar_path.is_file());

    let parsed_sidecar: RightsMetadata = serde_json::from_str(
        &fs::read_to_string(&sidecar_path).expect("read rights_manifest.json"),
    )
    .expect("rights_manifest.json should deserialize");
    assert_eq!(parsed_sidecar.tdm_reservation, Some(true));
    assert_eq!(
        parsed_sidecar.license_url.as_deref(),
        Some("https://example.org/license")
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn legacy_bundle_json_without_rights_metadata_deserializes_cleanly() {
    let input = NormalizationInput {
        source_uri: "https://example.org/legacy.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "# Legacy\n".to_owned(),
    };
    let bundle = PlainTextNormalizer
        .normalize(&input)
        .expect("markdown should normalize");
    let mut value = serde_json::to_value(&bundle).expect("serialize bundle");
    let obj = value.as_object_mut().expect("JSON object");
    assert!(
        !obj.contains_key("rights_metadata"),
        "None rights_metadata must be omitted from JSON"
    );

    let round_trip: NormalizedBundle =
        serde_json::from_value(value).expect("legacy NormalizedBundle JSON must deserialize");
    assert_eq!(round_trip.rights_metadata, None);

    let projected = bundle.project(ChannelSelection::llm_compact());
    let proj_val = serde_json::to_value(&projected).expect("serialize projected");
    assert!(
        !proj_val
            .as_object()
            .unwrap()
            .contains_key("rights_metadata")
    );
    let proj_round_trip: ProjectedNormalizedBundle = serde_json::from_value(proj_val)
        .expect("legacy ProjectedNormalizedBundle JSON must deserialize");
    assert_eq!(proj_round_trip.rights_metadata, None);
}
