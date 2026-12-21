//! Core document normalization trait, input/error types, and Pure-Rust plain-text/Markdown
//! normalizer.

use std::collections::BTreeMap;
use std::fmt;

use browser_core::{DEFAULT_RIGHTS_USER_AGENT, NavigationPolicy, RightsMetadata, TrustLevel};
use thiserror::Error;
use web_engine::{AriaRole, NodeId, SemanticGraph, SemanticNode};

use crate::bundle::{
    ChannelSelection, CodeBlock, CodeSourceStyle, NormalizedBundle, ProjectedNormalizedBundle,
    RawChannel,
};

/// Errors returned during document normalization.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum NormalizerError {
    /// The input source URI uses a disallowed scheme or failed URL validation.
    #[error("invalid source URI: {0}")]
    InvalidSourceUri(String),

    /// The input MIME type is not supported by this normalizer.
    #[error("unsupported MIME type: {0}")]
    UnsupportedMimeType(String),

    /// Document parsing, I/O, size-limit validation, or format conversion failed.
    #[error("document conversion failed: {0}")]
    ConversionFailed(String),

    /// Local BM25 indexing or query execution failed.
    #[error("BM25 search index error: {0}")]
    SearchError(String),

    /// Input media or document is DRM-protected or encrypted and cannot be normalized.
    #[error("DRM-protected or encrypted {format} content cannot be normalized: {detail}")]
    DrmOrEncryptedContent {
        /// Short format identifier (e.g. `"pdf"`, `"mp4"`).
        format: String,
        /// Plain-language explanation of the DRM or encryption condition.
        detail: String,
    },

    /// Input uses a legacy binary format that is not supported by the Pure-Rust pipeline.
    #[error("legacy {format} format is not supported: {detail}")]
    LegacyFormatUnsupported {
        /// Short legacy format identifier (e.g. `"doc"`, `"xls"`, `"ppt"`, `"ole2"`).
        format: String,
        /// Plain-language explanation and remediation guidance.
        detail: String,
    },
}

/// Canonicalizes a MIME type by stripping parameters after `;`, trimming surrounding
/// whitespace, and lowercasing ASCII characters.
pub(crate) fn canonicalize_mime_type(mime_type: &str) -> String {
    mime_type
        .split(';')
        .next()
        .unwrap_or(mime_type)
        .trim()
        .to_ascii_lowercase()
}

/// Validates an external document source URI against an explicit `http`/`https` allowlist,
/// rejecting `file://`, `javascript:`, `data:`, `about:blank`, empty/whitespace URIs, and
/// private/loopback SSRF targets.
pub(crate) fn validate_source_uri(raw: &str) -> Result<String, NormalizerError> {
    let policy = NavigationPolicy {
        allow_about_blank: false,
        ..NavigationPolicy::default()
    };
    policy
        .validate_url(raw)
        .map(browser_core::ValidatedUrl::into_inner)
        .map_err(|err| NormalizerError::InvalidSourceUri(err.to_string()))
}

/// HTTP response headers associated with a [`NormalizationInput`] payload.
///
/// Header names are matched case-insensitively during rights directive extraction
/// (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`).
pub type NormalizationHeaders = BTreeMap<String, String>;

/// Input payload passed to a [`DocumentNormalizer`].
///
/// The [`fmt::Debug`] implementation intentionally summarizes `content` by byte length
/// instead of dumping raw unbounded document payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizationInput {
    /// Source URI or `file://` path identifying the document origin.
    pub source_uri: String,
    /// Declared or inferred MIME type (e.g. `"text/markdown"`, `"text/html"`).
    pub mime_type: String,
    /// Raw UTF-8 document text to normalize.
    pub content: String,
}

impl fmt::Debug for NormalizationInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizationInput")
            .field("source_uri", &self.source_uri)
            .field("mime_type", &self.mime_type)
            .field("content_bytes", &self.content.len())
            .finish()
    }
}

/// Trait boundary for Pure-Rust document normalizers (`yolowdoc`, `yolowpdf`, `ocrs` in Phase 2+).
///
/// # Examples
///
/// ```
/// use file_normalizer::{DocumentNormalizer, NormalizationInput, PlainTextNormalizer};
///
/// fn normalize_any(
///     normalizer: &dyn DocumentNormalizer,
///     input: &NormalizationInput,
/// ) -> usize {
///     assert!(normalizer.supports_mime(&input.mime_type));
///     normalizer.normalize(input).expect("should normalize").code_blocks.len()
/// }
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/snippet.md".to_owned(),
///     mime_type: "text/markdown".to_owned(),
///     content: "```rust\nfn answer() -> u32 {\n    42\n}\n```\n".to_owned(),
/// };
///
/// assert_eq!(normalize_any(&PlainTextNormalizer, &input), 1);
/// ```
pub trait DocumentNormalizer: Send + Sync {
    /// Returns `true` if this normalizer handles the given MIME type.
    fn supports_mime(&self, mime_type: &str) -> bool;

    /// Normalizes the input into a 4-channel [`NormalizedBundle`].
    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError>;

    /// Normalizes the input along with captured HTTP response headers (such as `X-Robots-Tag`,
    /// `TDM-Reservation`, and `TDM-Policy`) into a 4-channel [`NormalizedBundle`].
    fn normalize_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<NormalizedBundle, NormalizerError> {
        let mut bundle = self.normalize(input)?;
        if !response_headers.is_empty() {
            let header_meta =
                RightsMetadata::from_http_headers(response_headers, DEFAULT_RIGHTS_USER_AGENT);
            if !header_meta.is_empty() {
                match &mut bundle.rights_metadata {
                    Some(existing) => existing.merge_from(&header_meta),
                    None => bundle.rights_metadata = Some(header_meta),
                }
            }
        }
        Ok(bundle)
    }

    /// Normalizes the input and returns only the channels requested by `selection`.
    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        Ok(self.normalize(input)?.project(selection))
    }

    /// Normalizes the input with HTTP response headers and returns only the channels requested by
    /// `selection`.
    fn normalize_projected_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        Ok(self
            .normalize_with_headers(input, response_headers)?
            .project(selection))
    }
}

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

/// Opening CommonMark code-fence delimiter (`>= 3` backticks or tildes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FenceDelimiter {
    pub ch: char,
    pub len: usize,
}

/// Computes a backtick fence strictly longer than any contiguous backtick run in `content`
/// (minimum 3 backticks).
pub(crate) fn compute_backtick_fence(content: &str) -> String {
    let mut max_run = 0usize;
    let mut current_run = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current_run += 1;
            if current_run > max_run {
                max_run = current_run;
            }
        } else {
            current_run = 0;
        }
    }
    "`".repeat(max_run.max(2) + 1)
}

/// Sanitizes a fenced code block language/info tag by stripping control characters
/// (including newlines and carriage returns) and backticks.
pub(crate) fn sanitize_fence_lang(lang: &str) -> String {
    lang.chars()
        .filter(|&c| !c.is_control() && c != '`')
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Escapes untrusted text for use inside Markdown link/image labels (`[label]`),
/// replacing control characters and newlines with spaces and escaping backslashes
/// and square brackets.
pub(crate) fn escape_markdown_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            c if c.is_control() => out.push(' '),
            '\\' | '[' | ']' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Sanitizes a Markdown link/image destination (`(destination)`) by trimming surrounding
/// whitespace, stripping control characters and newlines, and percent-encoding spaces,
/// parentheses, angle brackets, and backslashes while preserving bare syntax for benign URLs.
pub(crate) fn escape_markdown_destination(dest: &str) -> String {
    let trimmed = dest.trim();
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            c if c.is_control() => {}
            ' ' => out.push_str("%20"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            '\\' => out.push_str("%5C"),
            _ => out.push(ch),
        }
    }
    out
}

/// Formats an inline Markdown code span using a backtick delimiter strictly longer than any
/// backtick run inside `code`.
pub(crate) fn format_inline_code_span(code: &str) -> String {
    let mut max_run = 0usize;
    let mut current_run = 0usize;
    for ch in code.chars() {
        if ch == '`' {
            current_run += 1;
            if current_run > max_run {
                max_run = current_run;
            }
        } else {
            current_run = 0;
        }
    }
    let delim = "`".repeat(max_run + 1);
    let needs_pad = code.starts_with('`')
        || code.ends_with('`')
        || (!code.is_empty()
            && code.starts_with(' ')
            && code.ends_with(' ')
            && code.chars().any(|c| c != ' '));
    if needs_pad {
        format!("{delim} {code} {delim}")
    } else {
        format!("{delim}{code}{delim}")
    }
}

/// Parses a CommonMark opening code fence (`>= 3` backticks or tildes), returning the
/// delimiter and trimmed info string.
pub(crate) fn parse_opening_fence(line: &str) -> Option<(FenceDelimiter, &str)> {
    let trimmed = line.trim_start();
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let run = trimmed.chars().take_while(|&c| c == first).count();
    if run < 3 {
        return None;
    }
    let rest = &trimmed[run..];
    // CommonMark: backtick fence info strings cannot contain backticks.
    if first == '`' && rest.contains('`') {
        return None;
    }
    Some((
        FenceDelimiter {
            ch: first,
            len: run,
        },
        rest.trim(),
    ))
}

/// Returns `true` when `line` is a valid CommonMark closing fence for `open`:
/// same fence character, length `>= open.len`, and no trailing info text.
pub(crate) fn is_closing_fence(line: &str, open: FenceDelimiter) -> bool {
    let trimmed = line.trim_start();
    let run = trimmed.chars().take_while(|&c| c == open.ch).count();
    run >= open.len && trimmed[run..].trim().is_empty()
}

fn extract_fenced_code_blocks(content: &str) -> Vec<CodeBlock> {
    let mut blocks = Vec::new();
    let mut open_fence: Option<FenceDelimiter> = None;
    let mut language: Option<String> = None;
    let mut lines: Vec<&str> = Vec::new();

    for line in content.lines() {
        if let Some(fence) = open_fence {
            if is_closing_fence(line, fence) {
                blocks.push(CodeBlock {
                    language: language.take(),
                    content: lines.join("\n"),
                    indentation_preserved: true,
                    source_style: CodeSourceStyle::FencedMarkdown,
                });
                lines.clear();
                open_fence = None;
            } else {
                // Preserve exact leading spaces and tabs without trimming.
                lines.push(line);
            }
        } else if let Some((fence, info)) = parse_opening_fence(line) {
            let lang = sanitize_fence_lang(info);
            language = if lang.is_empty() { None } else { Some(lang) };
            open_fence = Some(fence);
        }
    }

    // Unclosed fences at EOF stay in code state until EOF per CommonMark.
    if open_fence.is_some() {
        blocks.push(CodeBlock {
            language: language.take(),
            content: lines.join("\n"),
            indentation_preserved: true,
            source_style: CodeSourceStyle::FencedMarkdown,
        });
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
}
