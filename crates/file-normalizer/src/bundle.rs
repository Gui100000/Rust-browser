use serde::{Deserialize, Serialize};
use web_engine::SemanticGraph;

/// Origin style used to detect and preserve code indentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeSourceStyle {
    PreTag,
    CodeTag,
    CssWhiteSpacePre,
    MonospaceEditor,
    FencedMarkdown,
}

/// Extracted code block guaranteeing 100% indentation and whitespace preservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeBlock {
    pub language: Option<String>,
    pub content: String,
    pub indentation_preserved: bool,
    pub source_style: CodeSourceStyle,
}

/// Raw channel retaining original URI, MIME type, and unmodified source text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawChannel {
    pub source_uri: String,
    pub mime_type: String,
    pub content: String,
}

/// Placeholder manifest entry for associated image/video/audio media channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaManifestEntry {
    pub uri: String,
    pub mime_type: String,
    pub alt_text: Option<String>,
}

/// 4-channel normalized document bundle (`raw`, `markdown`, `semantic_graph`, `code_blocks`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedBundle {
    pub raw: RawChannel,
    pub markdown: String,
    pub semantic_graph: SemanticGraph,
    pub code_blocks: Vec<CodeBlock>,
    pub images: Vec<MediaManifestEntry>,
    pub videos: Vec<MediaManifestEntry>,
    pub audios: Vec<MediaManifestEntry>,
}
