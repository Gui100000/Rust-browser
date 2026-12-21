//! Wave 20Y integration tests for `UniversalNormalizer::normalize_projected`,
//! `normalize_projected_with_headers`, and projected `html_to_markdown` conversion.

use browser_core::TrustLevel;
use file_normalizer::{
    BidirectionalFormatConverter, ChannelSelection, ConversionRequest, DocumentNormalizer,
    MediaFormat, NormalizationHeaders, NormalizationInput, NormalizerError, UniversalNormalizer,
};

fn all_channel_selections() -> Vec<ChannelSelection> {
    let mut selections = Vec::with_capacity(32);
    for mask in 0u8..32 {
        selections.push(ChannelSelection {
            raw: (mask & 1) != 0,
            markdown: (mask & 2) != 0,
            semantic_graph: (mask & 4) != 0,
            code_blocks: (mask & 8) != 0,
            media_manifests: (mask & 16) != 0,
        });
    }
    selections
}

#[test]
fn universal_normalizer_projected_matches_full_project_across_all_channel_combinations() {
    let normalizer = UniversalNormalizer::default();

    let html_input = NormalizationInput {
        source_uri: "https://example.org/docs/guide".to_owned(),
        mime_type: "text/html".to_owned(),
        content: concat!(
            "<!DOCTYPE html><html><head>",
            "<meta name=\"robots\" content=\"noimageai\">",
            "</head><body>",
            "<h1>Projected Guide</h1>",
            "<p>Intro paragraph with <code>inline()</code>.</p>",
            "<pre><code class=\"language-rust\">fn main() {\n    println!(\"hi\");\n}</code></pre>",
            "<img src=\"https://example.org/pic.png\" alt=\"diagram\">",
            "<audio src=\"https://example.org/clip.wav\" title=\"clip\"></audio>",
            "</body></html>",
        )
        .to_owned(),
    };
    let md_input = NormalizationInput {
        source_uri: "https://example.org/docs/guide.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "# Guide\n\n```python\ndef add(a, b):\n    return a + b\n```\n".to_owned(),
    };

    let mut headers = NormalizationHeaders::new();
    headers.insert("TDM-Reservation".to_owned(), "0".to_owned());

    for input in [&html_input, &md_input] {
        let full = normalizer
            .normalize(input)
            .expect("full normalize should succeed");
        let full_with_headers = normalizer
            .normalize_with_headers(input, &headers)
            .expect("full normalize_with_headers should succeed");

        for selection in all_channel_selections() {
            let projected = normalizer
                .normalize_projected(input, selection)
                .expect("normalize_projected should succeed");
            assert_eq!(
                projected,
                full.project(selection),
                "normalize_projected mismatch for {} with {selection:?}",
                input.mime_type
            );
            assert_eq!(projected.trust, TrustLevel::UntrustedWebContent);
            assert_eq!(projected.provenance, input.source_uri);

            let projected_with_headers = normalizer
                .normalize_projected_with_headers(input, &headers, selection)
                .expect("normalize_projected_with_headers should succeed");
            assert_eq!(
                projected_with_headers,
                full_with_headers.project(selection),
                "normalize_projected_with_headers mismatch for {} with {selection:?}",
                input.mime_type
            );
            assert_eq!(
                projected_with_headers
                    .rights_metadata
                    .as_ref()
                    .and_then(|r| r.tdm_reservation),
                Some(false)
            );
        }
    }
}

#[test]
fn universal_normalizer_projected_enforces_uri_and_max_bytes() {
    let bounded = UniversalNormalizer::default().with_max_bytes(16);
    let oversized = NormalizationInput {
        source_uri: "https://example.org/big.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "0123456789abcdef_oversized".to_owned(),
    };
    assert!(matches!(
        bounded.normalize_projected(&oversized, ChannelSelection::llm_compact()),
        Err(NormalizerError::ConversionFailed(_))
    ));
    assert!(matches!(
        bounded.normalize_projected_with_headers(
            &oversized,
            &NormalizationHeaders::new(),
            ChannelSelection::llm_compact(),
        ),
        Err(NormalizerError::ConversionFailed(_))
    ));

    let normalizer = UniversalNormalizer::default();
    for bad_uri in [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<h1>x</h1>",
        "http://127.0.0.1/internal",
        "",
    ] {
        let bad_input = NormalizationInput {
            source_uri: bad_uri.to_owned(),
            mime_type: "text/html".to_owned(),
            content: "<p>hello</p>".to_owned(),
        };
        assert!(
            matches!(
                normalizer.normalize_projected(&bad_input, ChannelSelection::llm_compact()),
                Err(NormalizerError::InvalidSourceUri(_))
            ),
            "normalize_projected must reject {bad_uri}"
        );
        assert!(
            matches!(
                normalizer.normalize_projected_with_headers(
                    &bad_input,
                    &NormalizationHeaders::new(),
                    ChannelSelection::llm_compact(),
                ),
                Err(NormalizerError::InvalidSourceUri(_))
            ),
            "normalize_projected_with_headers must reject {bad_uri}"
        );
    }
}

#[test]
fn html_to_markdown_via_projected_extraction_preserves_indentation_and_sanitizes() {
    let converter = BidirectionalFormatConverter::new();
    let html = concat!(
        "<html><body>",
        "<h1>Indentation Test</h1>",
        "<script>alert('xss')</script>",
        "<pre><code class=\"language-python\">",
        "def nested(items):\n",
        "    for item in items:\n",
        "        if item > 0:\n",
        "            return item\n",
        "    return 0",
        "</code></pre>",
        "</body></html>",
    );

    let req = ConversionRequest::new(
        MediaFormat::Html,
        MediaFormat::Markdown,
        html.as_bytes().to_vec(),
    );
    let resp = converter
        .convert(&req)
        .expect("projected HTML -> Markdown conversion should succeed");
    let md = std::str::from_utf8(&resp.output_bytes).expect("output must be valid UTF-8");

    assert!(md.contains("# Indentation Test"));
    assert!(!md.contains("alert('xss')"));
    assert!(md.contains("```python\n"));
    assert!(md.contains("    for item in items:\n"));
    assert!(md.contains("        if item > 0:\n"));
    assert!(md.contains("            return item\n"));
}
