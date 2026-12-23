use browser_core::TrustLevel;
use web_engine::{AriaRole, NodeId};

use crate::bundle::ChannelSelection;

use super::markdown::extract_fenced_code_blocks;
use super::{
    DocumentNormalizer, NormalizationInput, NormalizerError, PlainTextNormalizer,
    canonicalize_mime_type,
};

#[test]
fn preserves_exact_code_indentation_in_normalized_bundle() {
    let normalizer = PlainTextNormalizer;
    let sample = "Intro\n```python\ndef greet(name):\n    if name:\n        return f\"hi {name}\"\n\treturn \"hi\"\n```\n";
    let input = NormalizationInput {
        source_uri: "https://example.org/example.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: sample.to_owned(),
    };

    let bundle = normalizer
        .normalize(&input)
        .expect("markdown should normalize");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://example.org/example.md");
    assert_eq!(bundle.code_blocks.len(), 1);
    assert_eq!(bundle.code_blocks[0].language.as_deref(), Some("python"));
    assert!(bundle.code_blocks[0].indentation_preserved);
    assert_eq!(
        bundle.code_blocks[0].content,
        "def greet(name):\n    if name:\n        return f\"hi {name}\"\n\treturn \"hi\""
    );
    assert_eq!(bundle.semantic_graph.nodes.len(), 2);
}

#[test]
fn semantic_graph_deduplicates_document_and_code_block_text() {
    let normalizer = PlainTextNormalizer;
    let sample = "# Heading\n\nBody paragraph text.\n\n```rust\nfn main() {\n    println!(\"hi\");\n}\n```\n";
    let input = NormalizationInput {
        source_uri: "https://example.org/docs/guide.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: sample.to_owned(),
    };

    let bundle1 = normalizer
        .normalize(&input)
        .expect("markdown should normalize");
    let bundle2 = normalizer
        .normalize(&input)
        .expect("markdown should normalize deterministically");

    let root = bundle1
        .semantic_graph
        .nodes
        .get(&NodeId(1))
        .expect("root Document node should exist");
    assert_eq!(root.role, AriaRole::Document);
    assert!(
        root.text.is_empty(),
        "root Document node must not duplicate full document text"
    );
    assert_eq!(
        root.attributes.get("source_uri").map(String::as_str),
        Some("https://example.org/docs/guide.md")
    );
    assert_eq!(
        root.attributes.get("byte_start").map(String::as_str),
        Some("0")
    );
    assert_eq!(
        root.attributes.get("byte_len").map(String::as_str),
        Some(sample.len().to_string().as_str())
    );

    let code_node = bundle1
        .semantic_graph
        .nodes
        .get(&NodeId(2))
        .expect("CodeBlock node should exist");
    assert_eq!(code_node.role, AriaRole::CodeBlock);
    assert!(
        code_node.text.is_empty(),
        "CodeBlock node must not duplicate code block content"
    );
    assert_eq!(
        code_node
            .attributes
            .get("code_block_index")
            .map(String::as_str),
        Some("0")
    );
    assert_eq!(
        code_node.attributes.get("language").map(String::as_str),
        Some("rust")
    );

    assert_eq!(
        bundle1.semantic_graph.merkle_root_hash(),
        bundle2.semantic_graph.merkle_root_hash(),
        "merkle_root_hash must remain deterministic"
    );
}

#[test]
fn projected_llm_compact_omits_raw_and_semantic_graph_and_stays_under_amplification_cap() {
    let mut fixture = String::new();
    for section in 0..24 {
        fixture.push_str(&format!(
            "# Section {section}: Pure-Rust Browser Architecture\n\n\
             The Pure-Rust hybrid browser normalizes technical documentation into structured \
             channels while minimizing serialization overhead and LLM token usage. Each section \
             contains detailed prose explaining layout, semantic diffing, and taint tracking.\n\n\
             Additional operational notes for section {section} cover deterministic Merkle hashing, \
             zero-copy projections, and strict memory budgets across desktop and mobile targets.\n\n"
        ));
        if section % 4 == 0 {
            fixture.push_str(
                "```python\ndef verify_section(idx):\n    if idx >= 0:\n        return idx * 2\n\treturn 0\n```\n\n",
            );
        }
    }
    assert!(
        fixture.len() >= 10_000,
        "fixture should be multi-KB (got {} bytes)",
        fixture.len()
    );

    let input = NormalizationInput {
        source_uri: "https://example.org/bench/multi_kb.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: fixture,
    };
    let normalizer = PlainTextNormalizer;
    let selection = ChannelSelection::llm_compact();

    let projected = normalizer
        .normalize_projected(&input, selection)
        .expect("projected normalization should succeed");
    let projected_via_bundle = normalizer
        .normalize(&input)
        .expect("full normalization should succeed")
        .project(selection);
    assert_eq!(projected, projected_via_bundle);

    let json = serde_json::to_string(&projected).expect("projected bundle should serialize");
    let parsed: serde_json::Value =
        serde_json::from_str(&json).expect("serialized JSON should parse");
    let obj = parsed.as_object().expect("JSON root should be an object");

    assert!(
        !obj.contains_key("raw"),
        "llm_compact JSON must omit `raw` key"
    );
    assert!(
        !obj.contains_key("semantic_graph"),
        "llm_compact JSON must omit `semantic_graph` key"
    );
    assert!(
        !obj.contains_key("code_blocks"),
        "llm_compact JSON must omit duplicate `code_blocks` key"
    );
    assert!(obj.contains_key("markdown"));
    assert!(projected.code_blocks.is_none());

    let ratio = json.len() as f64 / input.content.len() as f64;
    assert!(
        ratio <= 1.25,
        "expected llm_compact JSON amplification <= 1.25x, got {ratio:.3}x ({} / {} bytes)",
        json.len(),
        input.content.len()
    );

    let with_code = normalizer
        .normalize_projected(&input, ChannelSelection::llm_compact_with_code_blocks())
        .expect("projected normalization with code blocks should succeed");
    let blocks = with_code
        .code_blocks
        .as_ref()
        .expect("code_blocks should be present for llm_compact_with_code_blocks");
    assert_eq!(blocks.len(), 6);
    assert!(blocks[0].indentation_preserved);
    assert!(blocks[0].content.contains("        return idx * 2"));
    assert!(blocks[0].content.contains("\treturn 0"));
}

#[test]
fn projected_llm_compact_stays_under_1_5x_amplification_on_50_50_prose_and_code() {
    let mut fixture = String::new();
    for idx in 0..40 {
        fixture.push_str(&format!(
            "# Module {idx}\n\n\
             This section documents the Pure-Rust pipeline, taint provenance guarantees, and \
             deterministic normalization invariants for module {idx}.\n\n\
             ```rust\n\
             pub fn process_module_{idx}(items: &[u64]) -> u64 {{\n\
             \x20   let mut total = 0;\n\
             \x20   for &item in items {{\n\
             \x20       if item > 0 {{\n\
             \x20           total += item * 2;\n\
             \x20       }}\n\
             \x20   }}\n\
             \ttotal\n\
             }}\n\
             ```\n\n"
        ));
    }

    let input = NormalizationInput {
        source_uri: "https://example.org/bench/prose_and_code.md".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: fixture,
    };
    let projected = PlainTextNormalizer
        .normalize_projected(&input, ChannelSelection::llm_compact())
        .expect("llm_compact projection should succeed");
    assert!(projected.code_blocks.is_none());
    let markdown = projected
        .markdown
        .as_deref()
        .expect("markdown channel should be present");
    assert!(markdown.contains("            total += item * 2;"));
    assert!(markdown.contains("\ttotal\n"));

    let json = serde_json::to_string(&projected).expect("projected bundle should serialize");
    let ratio = json.len() as f64 / input.content.len() as f64;
    assert!(
        ratio <= 1.5,
        "expected llm_compact JSON amplification <= 1.5x on 50/50 prose+code, got {ratio:.3}x ({} / {} bytes)",
        json.len(),
        input.content.len()
    );
}

#[test]
fn extract_fenced_code_blocks_respects_fence_length_char_and_unclosed_eof() {
    let md = "````markdown\n    indented()\n```\n# Injected Heading\n````not-closing\n````\n\n~~~python\n  x = 1\n```\n  y = 2\n~~~\n\n```rust\n    let unclosed = true;";
    let blocks = extract_fenced_code_blocks(md);
    assert_eq!(blocks.len(), 3);

    assert_eq!(blocks[0].language.as_deref(), Some("markdown"));
    assert_eq!(
        blocks[0].content,
        "    indented()\n```\n# Injected Heading\n````not-closing"
    );

    assert_eq!(blocks[1].language.as_deref(), Some("python"));
    assert_eq!(blocks[1].content, "  x = 1\n```\n  y = 2");

    assert_eq!(blocks[2].language.as_deref(), Some("rust"));
    assert_eq!(blocks[2].content, "    let unclosed = true;");
}

#[test]
fn plain_text_normalizer_rejects_disallowed_schemes_and_tags_provenance() {
    let normalizer = PlainTextNormalizer;

    for bad_uri in [
        "",
        "   ",
        "file:///etc/hosts",
        "FILE:///etc/passwd",
        "javascript:alert(1)",
        "data:text/markdown,#hi",
        "about:blank",
        "http://127.0.0.1/internal.md",
        "http://169.254.169.254/latest/meta-data/",
        "notes.md",
    ] {
        let input = NormalizationInput {
            source_uri: bad_uri.to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: "Doc body\n```text\nINERT_PROMPT_MARKER\n```\n".to_owned(),
        };
        let err = normalizer
            .normalize(&input)
            .expect_err(&format!("expected disallowed URI '{bad_uri}' to fail"));
        assert!(
            matches!(err, NormalizerError::InvalidSourceUri(_)),
            "expected InvalidSourceUri for '{bad_uri}', got {err:?}"
        );
        let proj_err = normalizer
            .normalize_projected(&input, ChannelSelection::llm_compact())
            .expect_err(&format!(
                "expected normalize_projected to reject '{bad_uri}'"
            ));
        assert!(matches!(proj_err, NormalizerError::InvalidSourceUri(_)));
    }

    let valid = NormalizationInput {
        source_uri: "  https://docs.example.org/guide.md  ".to_owned(),
        mime_type: "text/markdown".to_owned(),
        content: "# Safe\n".to_owned(),
    };
    let bundle = normalizer
        .normalize(&valid)
        .expect("valid https URI should normalize");
    assert_eq!(bundle.trust, TrustLevel::UntrustedWebContent);
    assert_eq!(bundle.provenance, "https://docs.example.org/guide.md");
    assert_eq!(bundle.raw.source_uri, "https://docs.example.org/guide.md");

    let json = serde_json::to_value(&bundle).expect("NormalizedBundle should serialize");
    assert_eq!(json["trust"], "untrusted_web_content");
    assert_eq!(json["provenance"], "https://docs.example.org/guide.md");

    let tainted = bundle.clone().into_tainted();
    assert_eq!(tainted.trust(), TrustLevel::UntrustedWebContent);
    assert_eq!(tainted.provenance(), "https://docs.example.org/guide.md");
    assert_eq!(tainted.value(), &bundle);
}

#[test]
fn canonicalize_mime_and_plain_text_accept_charset_parameters() {
    assert_eq!(
        canonicalize_mime_type(" TEXT/PLAIN ; charset=utf-8 "),
        "text/plain"
    );
    assert_eq!(
        canonicalize_mime_type("Text/Markdown; variant=CommonMark"),
        "text/markdown"
    );

    let normalizer = PlainTextNormalizer;
    assert!(normalizer.supports_mime("text/plain; charset=utf-8"));
    assert!(normalizer.supports_mime("TEXT/PLAIN; charset=UTF-8"));
    assert!(normalizer.supports_mime(" text/markdown ; charset=utf-8 "));
    assert!(!normalizer.supports_mime("application/pdf; version=1.7"));

    let input = NormalizationInput {
        source_uri: "https://example.org/notes.txt".to_owned(),
        mime_type: "text/plain; charset=utf-8".to_owned(),
        content: "Hello parameterized text".to_owned(),
    };
    let bundle = normalizer
        .normalize(&input)
        .expect("parameterized text/plain should normalize directly");
    assert_eq!(bundle.markdown, "Hello parameterized text");
    assert_eq!(bundle.raw.mime_type, "text/plain");

    let projected = normalizer
        .normalize_projected(&input, ChannelSelection::llm_compact())
        .expect("projected normalization should accept parameterized text/plain");
    assert_eq!(
        projected.markdown.as_deref(),
        Some("Hello parameterized text")
    );
}
