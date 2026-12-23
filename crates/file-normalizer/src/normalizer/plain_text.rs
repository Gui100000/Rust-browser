//! Pure-Rust plain-text & Markdown normalizer and deduplicated semantic graph builder.

use std::collections::BTreeMap;

use browser_core::TrustLevel;
use web_engine::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use crate::bundle::{
    ChannelSelection, CodeBlock, NormalizedBundle, ProjectedNormalizedBundle, RawChannel,
};

use super::markdown::extract_fenced_code_blocks;
use super::{
    DocumentNormalizer, NormalizationInput, NormalizerError, canonicalize_mime_type,
    validate_source_uri,
};

/// Pure-Rust plain-text & Markdown normalizer preserving 100% indentation in fenced code blocks.
///
/// # Examples
///
/// ```
/// use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/example.md".to_owned(),
///     mime_type: "text/markdown".to_owned(),
///     content: "```python\ndef greet():\n    return \"hi\"\n```\n".to_owned(),
/// };
///
/// let bundle = PlainTextNormalizer
///     .normalize(&input)
///     .expect("markdown should normalize");
///
/// assert_eq!(bundle.code_blocks.len(), 1);
/// assert!(bundle.code_blocks[0].indentation_preserved);
/// assert_eq!(bundle.code_blocks[0].content, "def greet():\n    return \"hi\"");
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainTextNormalizer;

impl PlainTextNormalizer {
    pub(crate) fn normalize_with_provenance(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
    ) -> Result<NormalizedBundle, NormalizerError> {
        let clean_mime = canonicalize_mime_type(mime_type);
        if !matches!(clean_mime.as_str(), "text/plain" | "text/markdown") {
            return Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()));
        }

        let code_blocks = extract_fenced_code_blocks(content);
        let graph =
            build_deduplicated_semantic_graph(&provenance, &clean_mime, content, &code_blocks);

        Ok(NormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: provenance.clone(),
            raw: RawChannel {
                source_uri: provenance,
                mime_type: clean_mime,
                content: content.to_owned(),
            },
            markdown: content.to_owned(),
            semantic_graph: graph,
            code_blocks,
            images: Vec::new(),
            videos: Vec::new(),
            audios: Vec::new(),
            rights_metadata: None,
        })
    }
}

impl DocumentNormalizer for PlainTextNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        matches!(
            canonicalize_mime_type(mime_type).as_str(),
            "text/plain" | "text/markdown"
        )
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        self.normalize_with_provenance(validated_uri, &input.mime_type, &input.content)
    }

    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let clean_mime = canonicalize_mime_type(&input.mime_type);
        if !matches!(clean_mime.as_str(), "text/plain" | "text/markdown") {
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
            Some(build_deduplicated_semantic_graph(
                &validated_uri,
                &clean_mime,
                &input.content,
                blocks,
            ))
        } else {
            None
        };

        let raw = selection.raw.then(|| RawChannel {
            source_uri: validated_uri.clone(),
            mime_type: clean_mime,
            content: input.content.clone(),
        });
        let markdown = selection.markdown.then(|| input.content.clone());
        let code_blocks = if selection.code_blocks {
            extracted_code_blocks
        } else {
            None
        };

        Ok(ProjectedNormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: validated_uri,
            raw,
            markdown,
            semantic_graph,
            code_blocks,
            images: selection.media_manifests.then(Vec::new),
            videos: selection.media_manifests.then(Vec::new),
            audios: selection.media_manifests.then(Vec::new),
            rights_metadata: None,
        })
    }
}

fn build_deduplicated_semantic_graph(
    source_uri: &str,
    mime_type: &str,
    content: &str,
    code_blocks: &[CodeBlock],
) -> SemanticGraph {
    let mut graph = SemanticGraph::new(source_uri, source_uri);

    let mut doc_attrs = BTreeMap::new();
    doc_attrs.insert("source_uri".to_owned(), source_uri.to_owned());
    doc_attrs.insert("mime_type".to_owned(), mime_type.to_owned());
    doc_attrs.insert("byte_start".to_owned(), "0".to_owned());
    doc_attrs.insert("byte_len".to_owned(), content.len().to_string());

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
