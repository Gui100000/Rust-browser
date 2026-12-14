//! Exact copy/selection extraction with 100% whitespace & indentation preservation,
//! deterministic non-rendering/invisible character markers, and automatic lossless
//! artifact export for AI agents when content exceeds [`MAX_INLINE_AGENT_COPY_CHARS`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use web_engine::{DomDocument, DomNodeId};

use crate::normalizer::NormalizerError;

/// Maximum character count returned inline to an AI agent before automatically exporting
/// the full untruncated content to an on-disk artifact.
pub const MAX_INLINE_AGENT_COPY_CHARS: usize = 10_000;

/// Default maximum character count included in the preview of an [`ExportedCopyArtifact`].
pub const DEFAULT_EXPORT_PREVIEW_CHARS: usize = 512;

/// Scope describing how exact-copy text was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExactCopyScope {
    /// Explicit user or agent text/DOM selection.
    #[default]
    Selection,
    /// Dedicated code block or monospace editor copy.
    CodeBlock,
    /// Full-page select-all extraction.
    FullPageSelectAll,
}

/// Classification of non-rendering, control, or invisible characters detected in copied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonRenderingCharKind {
    /// Horizontal tab (`\t`, U+0009).
    Tab,
    /// Carriage return (`\r`, U+000D).
    CarriageReturn,
    /// Line feed (`\n`, U+000A).
    LineFeed,
    /// Non-breaking space (U+00A0).
    NonBreakingSpace,
    /// Zero-width space (U+200B).
    ZeroWidthSpace,
    /// Zero-width non-joiner (U+200C).
    ZeroWidthNonJoiner,
    /// Zero-width joiner (U+200D).
    ZeroWidthJoiner,
    /// Word joiner (U+2060).
    WordJoiner,
    /// Byte order mark / zero-width no-break space (U+FEFF).
    ByteOrderMark,
    /// Soft hyphen (U+00AD).
    SoftHyphen,
    /// Bidirectional control/override/isolate character (U+061C, U+200E..=U+200F,
    /// U+202A..=U+202E, U+2066..=U+2069).
    BidiControl,
    /// ASCII control character (`\u{0000}`..=`\u{001F}` excluding `\t`/`\r`/`\n`, or `\u{007F}`).
    AsciiControl,
    /// Other Unicode invisible/special whitespace or line/paragraph separator.
    UnicodeInvisibleSpace,
}

/// Deterministic summary and per-marker counts of non-rendering and invisible characters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NonRenderingCharSummary {
    /// Total number of non-rendering/invisible characters encountered.
    pub total_count: usize,
    /// Number of horizontal tab (`\t`) characters.
    pub tab_count: usize,
    /// Number of carriage return (`\r`) characters.
    pub cr_count: usize,
    /// Number of line feed (`\n`) characters.
    pub lf_count: usize,
    /// Number of non-breaking space (U+00A0) characters.
    pub nbsp_count: usize,
    /// Number of zero-width characters (ZWSP, ZWNJ, ZWJ, WJ).
    pub zero_width_count: usize,
    /// Number of bidirectional control/override/isolate characters.
    pub bidi_control_count: usize,
    /// Number of byte order mark (U+FEFF) characters.
    pub bom_count: usize,
    /// Number of ASCII control characters (excluding `\t`, `\r`, `\n`).
    pub ascii_control_count: usize,
    /// Number of other invisible/special Unicode space or soft-hyphen characters.
    pub other_invisible_count: usize,
    /// Deterministic count breakdown keyed by rendered marker token (e.g. `"[TAB]"`, `"[BIDI:RLO:U+202E]"`).
    pub counts_by_marker: BTreeMap<String, usize>,
}

impl NonRenderingCharSummary {
    /// Returns `true` when any security-sensitive hidden characters (zero-width, bidi controls,
    /// BOM, or non-whitespace ASCII control chars) were detected.
    #[must_use]
    pub const fn has_hidden_security_chars(&self) -> bool {
        self.zero_width_count > 0
            || self.bidi_control_count > 0
            || self.bom_count > 0
            || self.ascii_control_count > 0
    }
}

/// Deterministic size and integrity statistics for an exact-copy payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactCopyStats {
    /// UTF-8 byte length of the exact raw text.
    pub byte_len: usize,
    /// Unicode scalar value (`char`) count of the exact raw text.
    pub char_count: usize,
    /// Number of lines in the exact raw text (`0` for empty input).
    pub line_count: usize,
    /// Lowercase 64-hex-character SHA-256 digest of the exact raw UTF-8 bytes.
    pub sha256: String,
}

/// Exact lossless copy document pairing untouched raw text with deterministic non-rendering
/// character markers and counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactCopyDocument {
    /// Optional source URI where the copied content originated.
    pub source_uri: Option<String>,
    /// Capture scope ([`ExactCopyScope::Selection`], [`ExactCopyScope::CodeBlock`], or
    /// [`ExactCopyScope::FullPageSelectAll`]).
    pub scope: ExactCopyScope,
    /// 100% lossless, untouched raw text with exact indentation, tabs, spaces, and line endings.
    pub raw_text: String,
    /// Deterministic marker-annotated rendering with explicit tokens for non-rendering/invisible
    /// characters.
    pub marked_text: String,
    /// Byte, character, line, and SHA-256 digest statistics of `raw_text`.
    pub stats: ExactCopyStats,
    /// Structured counts of all detected non-rendering and invisible characters.
    pub non_rendering_summary: NonRenderingCharSummary,
}

/// Configuration controlling inline vs. auto-exported agent copy payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactCopyExportConfig {
    /// Maximum Unicode character count returned inline before auto-exporting (defaults to
    /// [`MAX_INLINE_AGENT_COPY_CHARS`], i.e. `10_000`).
    pub max_inline_chars: usize,
    /// Maximum Unicode character count included in [`ExportedCopyArtifact::preview_raw`]
    /// (defaults to [`DEFAULT_EXPORT_PREVIEW_CHARS`], i.e. `512`).
    pub preview_chars: usize,
    /// When `true` (default), also writes the full untruncated marker-annotated view alongside
    /// the exact raw text artifact.
    pub include_marked_artifact: bool,
    /// Safe filename prefix for exported artifacts (sanitized to ASCII alphanumeric/`_`/`-`).
    pub artifact_prefix: String,
}

impl Default for ExactCopyExportConfig {
    fn default() -> Self {
        Self {
            max_inline_chars: MAX_INLINE_AGENT_COPY_CHARS,
            preview_chars: DEFAULT_EXPORT_PREVIEW_CHARS,
            include_marked_artifact: true,
            artifact_prefix: "exact_copy".to_owned(),
        }
    }
}

/// Metadata and file references returned when an agent copy payload exceeds
/// [`ExactCopyExportConfig::max_inline_chars`] and is automatically exported untruncated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedCopyArtifact {
    /// Optional source URI where the copied content originated.
    pub source_uri: Option<String>,
    /// Capture scope of the exported content.
    pub scope: ExactCopyScope,
    /// Filesystem path to the full, untruncated exact raw text file.
    pub raw_artifact_path: PathBuf,
    /// Optional filesystem path to the full, untruncated marker-annotated text file.
    pub marked_artifact_path: Option<PathBuf>,
    /// Filesystem path to the JSON metadata sidecar describing this export.
    pub metadata_artifact_path: PathBuf,
    /// Lowercase 64-hex-character SHA-256 digest of the full raw UTF-8 bytes.
    pub sha256: String,
    /// Byte, character, line, and SHA-256 statistics of the full exported text.
    pub stats: ExactCopyStats,
    /// Structured summary of all non-rendering and invisible characters across the full text.
    pub non_rendering_summary: NonRenderingCharSummary,
    /// Short UTF-8 char-safe preview of the beginning of the raw text.
    pub preview_raw: String,
    /// Marker-annotated rendering of `preview_raw`.
    pub preview_marked: String,
    /// Always `false` — confirms the exported artifact on disk contains 100% of the content
    /// without truncation.
    pub truncated: bool,
}

/// Payload returned to an AI agent for copied/selected/full-page text.
///
/// Content with `<= max_inline_chars` (default `10_000`) is returned inline; larger content is
/// automatically exported untruncated to disk as [`Self::ExportedArtifact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "delivery", content = "payload", rename_all = "snake_case")]
pub enum AgentCopyPayload {
    /// Returned directly inline (`char_count <= max_inline_chars`).
    Inline(ExactCopyDocument),
    /// Automatically exported untruncated to disk (`char_count > max_inline_chars`).
    ExportedArtifact(ExportedCopyArtifact),
}

/// Classifies a character if it is a non-rendering, control, or invisible character, returning
/// its [`NonRenderingCharKind`] and deterministic explicit marker string.
#[must_use]
pub fn classify_non_rendering_char(ch: char) -> Option<(NonRenderingCharKind, String)> {
    match ch {
        '\t' => Some((NonRenderingCharKind::Tab, "[TAB]".to_owned())),
        '\r' => Some((NonRenderingCharKind::CarriageReturn, "[CR]".to_owned())),
        '\n' => Some((NonRenderingCharKind::LineFeed, "[LF]".to_owned())),
        '\u{00A0}' => Some((NonRenderingCharKind::NonBreakingSpace, "[NBSP]".to_owned())),
        '\u{200B}' => Some((NonRenderingCharKind::ZeroWidthSpace, "[ZWSP]".to_owned())),
        '\u{200C}' => Some((
            NonRenderingCharKind::ZeroWidthNonJoiner,
            "[ZWNJ]".to_owned(),
        )),
        '\u{200D}' => Some((NonRenderingCharKind::ZeroWidthJoiner, "[ZWJ]".to_owned())),
        '\u{2060}' => Some((NonRenderingCharKind::WordJoiner, "[WJ]".to_owned())),
        '\u{FEFF}' => Some((NonRenderingCharKind::ByteOrderMark, "[BOM]".to_owned())),
        '\u{00AD}' => Some((NonRenderingCharKind::SoftHyphen, "[SHY]".to_owned())),
        '\u{061C}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:ALM:U+061C]".to_owned(),
        )),
        '\u{200E}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:LRM:U+200E]".to_owned(),
        )),
        '\u{200F}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:RLM:U+200F]".to_owned(),
        )),
        '\u{202A}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:LRE:U+202A]".to_owned(),
        )),
        '\u{202B}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:RLE:U+202B]".to_owned(),
        )),
        '\u{202C}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:PDF:U+202C]".to_owned(),
        )),
        '\u{202D}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:LRO:U+202D]".to_owned(),
        )),
        '\u{202E}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:RLO:U+202E]".to_owned(),
        )),
        '\u{2066}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:LRI:U+2066]".to_owned(),
        )),
        '\u{2067}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:RLI:U+2067]".to_owned(),
        )),
        '\u{2068}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:FSI:U+2068]".to_owned(),
        )),
        '\u{2069}' => Some((
            NonRenderingCharKind::BidiControl,
            "[BIDI:PDI:U+2069]".to_owned(),
        )),
        '\u{0000}'..='\u{001F}' | '\u{007F}' => {
            let code = ch as u32;
            let name = ascii_control_name(code);
            Some((
                NonRenderingCharKind::AsciiControl,
                format!("[CTRL:{name}:U+{code:04X}]"),
            ))
        }
        '\u{2000}'..='\u{200A}'
        | '\u{2028}'
        | '\u{2029}'
        | '\u{202F}'
        | '\u{205F}'
        | '\u{3000}' => {
            let code = ch as u32;
            Some((
                NonRenderingCharKind::UnicodeInvisibleSpace,
                format!("[INVIS:U+{code:04X}]"),
            ))
        }
        _ => None,
    }
}

/// Encodes all non-rendering and invisible characters in `input` as explicit markers while
/// preserving line structure (`[LF]\n`) and returning a deterministic [`NonRenderingCharSummary`].
#[must_use]
pub fn annotate_non_rendering_chars(input: &str) -> (String, NonRenderingCharSummary) {
    annotate_non_rendering_chars_with_options(input, true)
}

/// Encodes all non-rendering and invisible characters in `input` as explicit markers.
///
/// When `keep_actual_newlines` is `true`, `\n` is rendered as `[LF]\n` so multiline indentation
/// remains visually aligned while line endings remain explicit. When `false`, `\n` is rendered
/// strictly as `[LF]` on a single line.
#[must_use]
pub fn annotate_non_rendering_chars_with_options(
    input: &str,
    keep_actual_newlines: bool,
) -> (String, NonRenderingCharSummary) {
    let mut marked = String::with_capacity(input.len());
    let mut summary = NonRenderingCharSummary::default();

    for ch in input.chars() {
        if let Some((kind, token)) = classify_non_rendering_char(ch) {
            summary.total_count = summary.total_count.saturating_add(1);
            match kind {
                NonRenderingCharKind::Tab => summary.tab_count += 1,
                NonRenderingCharKind::CarriageReturn => summary.cr_count += 1,
                NonRenderingCharKind::LineFeed => summary.lf_count += 1,
                NonRenderingCharKind::NonBreakingSpace => summary.nbsp_count += 1,
                NonRenderingCharKind::ZeroWidthSpace
                | NonRenderingCharKind::ZeroWidthNonJoiner
                | NonRenderingCharKind::ZeroWidthJoiner
                | NonRenderingCharKind::WordJoiner => summary.zero_width_count += 1,
                NonRenderingCharKind::BidiControl => summary.bidi_control_count += 1,
                NonRenderingCharKind::ByteOrderMark => summary.bom_count += 1,
                NonRenderingCharKind::AsciiControl => summary.ascii_control_count += 1,
                NonRenderingCharKind::SoftHyphen | NonRenderingCharKind::UnicodeInvisibleSpace => {
                    summary.other_invisible_count += 1;
                }
            }
            marked.push_str(&token);
            if kind == NonRenderingCharKind::LineFeed && keep_actual_newlines {
                marked.push('\n');
            }
            *summary.counts_by_marker.entry(token).or_insert(0) += 1;
        } else {
            marked.push(ch);
        }
    }

    (marked, summary)
}

/// Builds an [`ExactCopyDocument`] from raw copied/selected text without altering any
/// whitespace, indentation, tabs, spaces, or line endings.
#[must_use]
pub fn build_exact_copy(
    raw_text: impl Into<String>,
    scope: ExactCopyScope,
    source_uri: Option<String>,
) -> ExactCopyDocument {
    let raw_text = raw_text.into();
    let (marked_text, non_rendering_summary) = annotate_non_rendering_chars(&raw_text);
    let stats = compute_exact_copy_stats(&raw_text);
    ExactCopyDocument {
        source_uri,
        scope,
        raw_text,
        marked_text,
        stats,
        non_rendering_summary,
    }
}

/// Extracts an [`ExactCopyDocument`] directly from a parsed [`DomDocument`].
///
/// - When `selection_node` is `Some(node_id)`, extracts that subtree verbatim (falling back to
///   empty text if `node_id` is out of bounds).
/// - When `selection_node` is `None`, extracts full-page select-all text via
///   [`DomDocument::select_all_exact_text`].
#[must_use]
pub fn extract_exact_copy_from_dom(
    doc: &DomDocument,
    scope: ExactCopyScope,
    selection_node: Option<DomNodeId>,
    source_uri: Option<String>,
) -> ExactCopyDocument {
    let raw = match selection_node {
        Some(node_id) => doc.select_subtree_exact_text(node_id).unwrap_or_default(),
        None => doc.select_all_exact_text(),
    };
    build_exact_copy(raw, scope, source_uri)
}

/// Parses `html` with `web_engine::DomDocument::parse_html` and extracts an [`ExactCopyDocument`]
/// preserving 100% exact whitespace, indentation, tabs, spaces, and line endings.
#[must_use]
pub fn extract_exact_copy_from_html(
    html: &str,
    scope: ExactCopyScope,
    source_uri: Option<String>,
) -> ExactCopyDocument {
    let doc = DomDocument::parse_html(html);
    extract_exact_copy_from_dom(&doc, scope, None, source_uri)
}

/// Prepares an [`AgentCopyPayload`] using the default [`ExactCopyExportConfig`]
/// (`MAX_INLINE_AGENT_COPY_CHARS = 10_000`).
///
/// # Errors
/// Returns [`NormalizerError::ConversionFailed`] if exporting to `export_dir` fails.
pub fn prepare_agent_copy_payload_default(
    doc: ExactCopyDocument,
    export_dir: &Path,
) -> Result<AgentCopyPayload, NormalizerError> {
    prepare_agent_copy_payload(doc, export_dir, &ExactCopyExportConfig::default())
}

/// Prepares an [`AgentCopyPayload`] for an AI agent:
///
/// - If `doc.stats.char_count <= config.max_inline_chars` (default `10_000`), returns
///   [`AgentCopyPayload::Inline`] directly without touching disk.
/// - If `doc.stats.char_count > config.max_inline_chars`, creates `export_dir` (if needed),
///   writes the full untruncated raw text, optional full untruncated marker-annotated text,
///   and a JSON metadata sidecar, and returns [`AgentCopyPayload::ExportedArtifact`] so
///   nothing is ever truncated.
///
/// # Errors
/// Returns [`NormalizerError::ConversionFailed`] if directory creation, JSON serialization,
/// or file writes fail.
pub fn prepare_agent_copy_payload(
    doc: ExactCopyDocument,
    export_dir: &Path,
    config: &ExactCopyExportConfig,
) -> Result<AgentCopyPayload, NormalizerError> {
    if doc.stats.char_count <= config.max_inline_chars {
        return Ok(AgentCopyPayload::Inline(doc));
    }

    if export_dir
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(NormalizerError::ConversionFailed(format!(
            "refusing to export exact-copy artifacts to path with parent traversal '{}'",
            export_dir.display()
        )));
    }

    reject_symlink_path(export_dir)?;
    fs::create_dir_all(export_dir).map_err(|err| {
        NormalizerError::ConversionFailed(format!(
            "failed to create exact-copy export directory '{}': {err}",
            export_dir.display()
        ))
    })?;
    reject_symlink_path(export_dir)?;

    let safe_prefix = sanitize_artifact_prefix(&config.artifact_prefix);
    let short_hash = &doc.stats.sha256[..16.min(doc.stats.sha256.len())];
    let base_name = format!("{safe_prefix}_{short_hash}");

    let raw_artifact_path = export_dir.join(format!("{base_name}_raw.txt"));
    reject_symlink_path(&raw_artifact_path)?;
    fs::write(&raw_artifact_path, doc.raw_text.as_bytes()).map_err(|err| {
        NormalizerError::ConversionFailed(format!(
            "failed to write exact-copy raw artifact '{}': {err}",
            raw_artifact_path.display()
        ))
    })?;

    let marked_artifact_path = if config.include_marked_artifact {
        let path = export_dir.join(format!("{base_name}_marked.txt"));
        reject_symlink_path(&path)?;
        fs::write(&path, doc.marked_text.as_bytes()).map_err(|err| {
            NormalizerError::ConversionFailed(format!(
                "failed to write exact-copy marked artifact '{}': {err}",
                path.display()
            ))
        })?;
        Some(path)
    } else {
        None
    };

    let preview_raw: String = doc.raw_text.chars().take(config.preview_chars).collect();
    let (preview_marked, _) = annotate_non_rendering_chars(&preview_raw);

    let metadata_artifact_path = export_dir.join(format!("{base_name}_meta.json"));
    let artifact = ExportedCopyArtifact {
        source_uri: doc.source_uri,
        scope: doc.scope,
        raw_artifact_path,
        marked_artifact_path,
        metadata_artifact_path: metadata_artifact_path.clone(),
        sha256: doc.stats.sha256.clone(),
        stats: doc.stats,
        non_rendering_summary: doc.non_rendering_summary,
        preview_raw,
        preview_marked,
        truncated: false,
    };

    let meta_json = serde_json::to_string_pretty(&artifact).map_err(|err| {
        NormalizerError::ConversionFailed(format!(
            "failed to serialize exact-copy metadata JSON: {err}"
        ))
    })?;
    reject_symlink_path(&metadata_artifact_path)?;
    fs::write(&metadata_artifact_path, meta_json.as_bytes()).map_err(|err| {
        NormalizerError::ConversionFailed(format!(
            "failed to write exact-copy metadata artifact '{}': {err}",
            metadata_artifact_path.display()
        ))
    })?;

    Ok(AgentCopyPayload::ExportedArtifact(artifact))
}

fn reject_symlink_path(path: &Path) -> Result<(), NormalizerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(NormalizerError::ConversionFailed(format!(
                "refusing to write exact-copy artifact through symlink '{}'",
                path.display()
            )))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(NormalizerError::ConversionFailed(format!(
            "failed to inspect exact-copy path '{}': {err}",
            path.display()
        ))),
    }
}

fn compute_exact_copy_stats(raw: &str) -> ExactCopyStats {
    ExactCopyStats {
        byte_len: raw.len(),
        char_count: raw.chars().count(),
        line_count: if raw.is_empty() {
            0
        } else {
            raw.lines().count()
        },
        sha256: sha256_hex(raw.as_bytes()),
    }
}

fn sanitize_artifact_prefix(prefix: &str) -> String {
    let cleaned: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "exact_copy".to_owned()
    } else {
        cleaned
    }
}

const fn ascii_control_name(code: u32) -> &'static str {
    match code {
        0x00 => "NUL",
        0x01 => "SOH",
        0x02 => "STX",
        0x03 => "ETX",
        0x04 => "EOT",
        0x05 => "ENQ",
        0x06 => "ACK",
        0x07 => "BEL",
        0x08 => "BS",
        0x0B => "VT",
        0x0C => "FF",
        0x0E => "SO",
        0x0F => "SI",
        0x10 => "DLE",
        0x11 => "DC1",
        0x12 => "DC2",
        0x13 => "DC3",
        0x14 => "DC4",
        0x15 => "NAK",
        0x16 => "SYN",
        0x17 => "ETB",
        0x18 => "CAN",
        0x19 => "EM",
        0x1A => "SUB",
        0x1B => "ESC",
        0x1C => "FS",
        0x1D => "GS",
        0x1E => "RS",
        0x1F => "US",
        0x7F => "DEL",
        _ => "CTL",
    }
}

/// Zero-dependency Pure-Rust SHA-256 (FIPS 180-4) returning a lowercase 64-char hex digest.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word_bytes) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word_bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "rust_browser_exact_copy_{label}_{}_{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn preserves_exact_indentation_across_python_yaml_rust_and_tabs_spaces() {
        let python = "def compute(x):\n    if x > 0:\n        return x * 2\n    return 0\n";
        let yaml = "services:\n  api:\n    env:\n      - KEY=VAL\n";
        let rust_tabs = "fn main() {\r\n\tlet x = 1;\r\n\t    let y = 2;\r\n}\r\n";

        for (sample, expected_tabs, expected_cr) in
            [(python, 0, 0), (yaml, 0, 0), (rust_tabs, 2, 4)]
        {
            let doc = build_exact_copy(sample, ExactCopyScope::CodeBlock, None);
            assert_eq!(doc.raw_text, sample);
            assert_eq!(doc.non_rendering_summary.tab_count, expected_tabs);
            assert_eq!(doc.non_rendering_summary.cr_count, expected_cr);
        }

        let rust_doc = build_exact_copy(rust_tabs, ExactCopyScope::CodeBlock, None);
        assert!(rust_doc.marked_text.contains("[CR][LF]\n[TAB]let x = 1;"));
        assert!(rust_doc.marked_text.contains("[TAB]    let y = 2;"));
    }

    #[test]
    fn annotates_all_invisible_bidi_zero_width_bom_nbsp_and_ascii_controls() {
        let payload = concat!(
            "\u{FEFF}",
            "a\tb\rc\n",
            "d\u{00A0}e",
            "\u{200B}\u{200C}\u{200D}\u{2060}",
            "\u{200E}\u{200F}\u{202E}\u{2066}\u{2069}",
            "\u{0000}\u{001B}\u{007F}",
            "\u{00AD}\u{2003}"
        );

        let (marked, summary) = annotate_non_rendering_chars(payload);
        assert!(marked.contains("[BOM]"));
        assert!(marked.contains("[TAB]"));
        assert!(marked.contains("[CR]"));
        assert!(marked.contains("[LF]\n"));
        assert!(marked.contains("[NBSP]"));
        assert!(marked.contains("[ZWSP]"));
        assert!(marked.contains("[ZWNJ]"));
        assert!(marked.contains("[ZWJ]"));
        assert!(marked.contains("[WJ]"));
        assert!(marked.contains("[BIDI:LRM:U+200E]"));
        assert!(marked.contains("[BIDI:RLM:U+200F]"));
        assert!(marked.contains("[BIDI:RLO:U+202E]"));
        assert!(marked.contains("[BIDI:LRI:U+2066]"));
        assert!(marked.contains("[BIDI:PDI:U+2069]"));
        assert!(marked.contains("[CTRL:NUL:U+0000]"));
        assert!(marked.contains("[CTRL:ESC:U+001B]"));
        assert!(marked.contains("[CTRL:DEL:U+007F]"));
        assert!(marked.contains("[SHY]"));
        assert!(marked.contains("[INVIS:U+2003]"));

        assert_eq!(summary.bom_count, 1);
        assert_eq!(summary.tab_count, 1);
        assert_eq!(summary.cr_count, 1);
        assert_eq!(summary.lf_count, 1);
        assert_eq!(summary.nbsp_count, 1);
        assert_eq!(summary.zero_width_count, 4);
        assert_eq!(summary.bidi_control_count, 5);
        assert_eq!(summary.ascii_control_count, 3);
        assert_eq!(summary.other_invisible_count, 2);
        assert_eq!(summary.total_count, 19);
        assert!(summary.has_hidden_security_chars());
    }

    #[test]
    fn boundary_10000_chars_inline_vs_10001_chars_auto_export_untruncated() {
        let dir = unique_temp_dir("boundary");

        // Exactly 10,000 characters -> Inline (no files written).
        let exact_10k = "a".repeat(MAX_INLINE_AGENT_COPY_CHARS);
        let doc_10k = build_exact_copy(
            exact_10k.clone(),
            ExactCopyScope::FullPageSelectAll,
            Some("https://example.org/10k".to_owned()),
        );
        let payload_10k =
            prepare_agent_copy_payload_default(doc_10k, &dir).expect("10k should succeed");
        match payload_10k {
            AgentCopyPayload::Inline(doc) => {
                assert_eq!(doc.stats.char_count, MAX_INLINE_AGENT_COPY_CHARS);
                assert_eq!(doc.raw_text, exact_10k);
            }
            AgentCopyPayload::ExportedArtifact(_) => {
                panic!("10,000 chars must stay inline");
            }
        }
        assert!(!dir.exists());

        // 10,001 characters (with tabs, newlines, and hidden ZWSP) -> ExportedArtifact, 0 truncation.
        let mut over_10k = format!(
            "\tline1\u{200B}\n{}",
            "b".repeat(MAX_INLINE_AGENT_COPY_CHARS - 7)
        );
        assert_eq!(over_10k.chars().count(), MAX_INLINE_AGENT_COPY_CHARS + 1);
        let doc_over = build_exact_copy(
            over_10k.clone(),
            ExactCopyScope::FullPageSelectAll,
            Some("https://example.org/over10k".to_owned()),
        );
        let expected_sha = doc_over.stats.sha256.clone();

        let payload_over =
            prepare_agent_copy_payload_default(doc_over, &dir).expect("10001 should export");
        match payload_over {
            AgentCopyPayload::ExportedArtifact(artifact) => {
                assert!(!artifact.truncated);
                assert_eq!(artifact.stats.char_count, MAX_INLINE_AGENT_COPY_CHARS + 1);
                assert_eq!(artifact.sha256, expected_sha);
                assert_eq!(artifact.non_rendering_summary.tab_count, 1);
                assert_eq!(artifact.non_rendering_summary.zero_width_count, 1);
                assert_eq!(
                    artifact.preview_raw.chars().count(),
                    DEFAULT_EXPORT_PREVIEW_CHARS
                );
                assert!(artifact.preview_marked.contains("[TAB]"));
                assert!(artifact.preview_marked.contains("[ZWSP]"));

                // Verify full untruncated round-trip from disk.
                let on_disk_raw =
                    fs::read_to_string(&artifact.raw_artifact_path).expect("read raw artifact");
                assert_eq!(on_disk_raw, over_10k);

                let marked_path = artifact
                    .marked_artifact_path
                    .as_ref()
                    .expect("marked artifact path");
                let on_disk_marked = fs::read_to_string(marked_path).expect("read marked artifact");
                assert!(on_disk_marked.starts_with("[TAB]line1[ZWSP][LF]\n"));

                let meta_json = fs::read_to_string(&artifact.metadata_artifact_path)
                    .expect("read metadata json");
                let parsed: ExportedCopyArtifact =
                    serde_json::from_str(&meta_json).expect("valid metadata json");
                assert_eq!(parsed.sha256, expected_sha);
                assert!(!parsed.truncated);
            }
            AgentCopyPayload::Inline(_) => {
                panic!("10,001 chars must auto-export");
            }
        }

        // Cleanup temp directory.
        over_10k.clear();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sha256_matches_standard_fips_test_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn artifact_prefix_sanitizes_path_traversal() {
        assert_eq!(sanitize_artifact_prefix("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize_artifact_prefix("///..."), "exact_copy");
    }
}
