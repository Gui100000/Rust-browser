use std::collections::BTreeMap;

use thiserror::Error;
use web_engine::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use crate::bundle::{CodeBlock, CodeSourceStyle, NormalizedBundle, RawChannel};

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
        let mut graph = SemanticGraph::new(&input.source_uri, &input.source_uri);
        graph.upsert_node(SemanticNode {
            id: NodeId(1),
            role: AriaRole::Document,
            text: input.content.clone(),
            attributes: BTreeMap::new(),
            children: (0..code_blocks.len())
                .map(|i| NodeId((i + 2) as u64))
                .collect(),
            bounds: None,
        });

        for (idx, block) in code_blocks.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            if let Some(lang) = &block.language {
                attrs.insert("language".to_owned(), lang.clone());
            }
            graph.upsert_node(SemanticNode {
                id: NodeId((idx + 2) as u64),
                role: AriaRole::CodeBlock,
                text: block.content.clone(),
                attributes: attrs,
                children: Vec::new(),
                bounds: None,
            });
        }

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
}
