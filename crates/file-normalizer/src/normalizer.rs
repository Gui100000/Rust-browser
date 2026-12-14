use std::collections::BTreeMap;

use thiserror::Error;
use web_engine::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use crate::bundle::{
    ChannelSelection, CodeBlock, CodeSourceStyle, NormalizedBundle, ProjectedNormalizedBundle,
    RawChannel,
};

/// Errors returned during document normalization.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NormalizerError {
    #[error("unsupported MIME type: {0}")]
    UnsupportedMimeType(String),

    #[error("document conversion failed: {0}")]
    ConversionFailed(String),

    #[error("BM25 search index error: {0}")]
    SearchError(String),
}

/// Input payload passed to a [`DocumentNormalizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizationInput {
    pub source_uri: String,
    pub mime_type: String,
    pub content: String,
}

/// Trait boundary for Pure-Rust document normalizers (`yolowdoc`, `yolowpdf`, `ocrs` in Phase 2+).
pub trait DocumentNormalizer: Send + Sync {
    /// Returns `true` if this normalizer handles the given MIME type.
    fn supports_mime(&self, mime_type: &str) -> bool;

    /// Normalizes the input into a 4-channel [`NormalizedBundle`].
    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError>;

    /// Normalizes the input and returns only the channels requested by `selection`.
    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        Ok(self.normalize(input)?.project(selection))
    }
}

/// Pure-Rust plain-text & Markdown normalizer preserving 100% indentation in fenced code blocks.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainTextNormalizer;

impl DocumentNormalizer for PlainTextNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        matches!(mime_type, "text/plain" | "text/markdown")
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        if !self.supports_mime(&input.mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(
                input.mime_type.clone(),
            ));
        }

        let code_blocks = extract_fenced_code_blocks(&input.content);
        let graph = build_deduplicated_semantic_graph(input, &code_blocks);

        Ok(NormalizedBundle {
            raw: RawChannel {
                source_uri: input.source_uri.clone(),
                mime_type: input.mime_type.clone(),
                content: input.content.clone(),
            },
            markdown: input.content.clone(),
            semantic_graph: graph,
            code_blocks,
            images: Vec::new(),
            videos: Vec::new(),
            audios: Vec::new(),
        })
    }

    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        if !self.supports_mime(&input.mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(
                input.mime_type.clone(),
            ));
        }

        let extracted_code_blocks = if selection.code_blocks || selection.semantic_graph {
            Some(extract_fenced_code_blocks(&input.content))
        } else {
            None
        };

        let semantic_graph = if selection.semantic_graph {
            let blocks = extracted_code_blocks.as_deref().unwrap_or(&[]);
            Some(build_deduplicated_semantic_graph(input, blocks))
        } else {
            None
        };

        let raw = selection.raw.then(|| RawChannel {
            source_uri: input.source_uri.clone(),
            mime_type: input.mime_type.clone(),
            content: input.content.clone(),
        });
        let markdown = selection.markdown.then(|| input.content.clone());
        let code_blocks = if selection.code_blocks {
            extracted_code_blocks
        } else {
            None
        };

        Ok(ProjectedNormalizedBundle {
            raw,
            markdown,
            semantic_graph,
            code_blocks,
            images: selection.media_manifests.then(Vec::new),
            videos: selection.media_manifests.then(Vec::new),
            audios: selection.media_manifests.then(Vec::new),
        })
    }
}

fn build_deduplicated_semantic_graph(
    input: &NormalizationInput,
    code_blocks: &[CodeBlock],
) -> SemanticGraph {
    let mut graph = SemanticGraph::new(&input.source_uri, &input.source_uri);

    let mut doc_attrs = BTreeMap::new();
    doc_attrs.insert("source_uri".to_owned(), input.source_uri.clone());
    doc_attrs.insert("mime_type".to_owned(), input.mime_type.clone());
    doc_attrs.insert("byte_start".to_owned(), "0".to_owned());
    doc_attrs.insert("byte_len".to_owned(), input.content.len().to_string());

    graph.upsert_node(SemanticNode {
        id: NodeId(1),
        role: AriaRole::Document,
        text: String::new(),
        attributes: doc_attrs,
        children: (0..code_blocks.len())
            .map(|i| NodeId((i + 2) as u64))
            .collect(),
        bounds: None,
    });

    for (idx, block) in code_blocks.iter().enumerate() {
        let mut attrs = BTreeMap::new();
        attrs.insert("code_block_index".to_owned(), idx.to_string());
        attrs.insert("byte_len".to_owned(), block.content.len().to_string());
        if let Some(lang) = &block.language {
            attrs.insert("language".to_owned(), lang.clone());
        }
        graph.upsert_node(SemanticNode {
            id: NodeId((idx + 2) as u64),
            role: AriaRole::CodeBlock,
            text: String::new(),
            attributes: attrs,
            children: Vec::new(),
            bounds: None,
        });
    }

    graph
}

fn extract_fenced_code_blocks(content: &str) -> Vec<CodeBlock> {
    let mut blocks = Vec::new();
    let mut in_fence = false;
    let mut language: Option<String> = None;
    let mut lines: Vec<&str> = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("```") {
            if in_fence {
                blocks.push(CodeBlock {
                    language: language.take(),
                    content: lines.join("\n"),
                    indentation_preserved: true,
                    source_style: CodeSourceStyle::FencedMarkdown,
                });
                lines.clear();
                in_fence = false;
            } else {
                let lang = rest.trim();
                language = if lang.is_empty() {
                    None
                } else {
                    Some(lang.to_owned())
                };
                in_fence = true;
            }
        } else if in_fence {
            // Preserve exact leading spaces and tabs without trimming.
            lines.push(line);
        }
    }

    blocks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_exact_code_indentation_in_normalized_bundle() {
        let normalizer = PlainTextNormalizer;
        let sample = "Intro\n```python\ndef greet(name):\n    if name:\n        return f\"hi {name}\"\n\treturn \"hi\"\n```\n";
        let input = NormalizationInput {
            source_uri: "file:///example.md".to_owned(),
            mime_type: "text/markdown".to_owned(),
            content: sample.to_owned(),
        };

        let bundle = normalizer
            .normalize(&input)
            .expect("markdown should normalize");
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
            source_uri: "file:///docs/guide.md".to_owned(),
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
            Some("file:///docs/guide.md")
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
            source_uri: "file:///bench/multi_kb.md".to_owned(),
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
        assert!(obj.contains_key("markdown"));
        assert!(obj.contains_key("code_blocks"));

        let ratio = json.len() as f64 / input.content.len() as f64;
        assert!(
            ratio <= 1.25,
            "expected llm_compact JSON amplification <= 1.25x, got {ratio:.3}x ({} / {} bytes)",
            json.len(),
            input.content.len()
        );

        let blocks = projected
            .code_blocks
            .as_ref()
            .expect("code_blocks should be present");
        assert_eq!(blocks.len(), 6);
        assert!(blocks[0].indentation_preserved);
        assert!(blocks[0].content.contains("        return idx * 2"));
        assert!(blocks[0].content.contains("\treturn 0"));
    }
}
