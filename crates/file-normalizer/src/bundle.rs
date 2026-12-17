//! Two-layer 4-channel normalized document bundle types, channel projections, and on-disk
//! manifest serialization helpers.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use browser_core::{RightsMetadata, TaintedValue, TrustLevel};
use serde::{Deserialize, Serialize};
use web_engine::SemanticGraph;

use crate::video::VideoDiagnostic;

const fn default_untrusted_trust() -> TrustLevel {
    TrustLevel::UntrustedWebContent
}

/// Origin style used to detect and preserve code indentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeSourceStyle {
    /// Extracted from an HTML `<pre>` element.
    PreTag,
    /// Extracted from a multi-line HTML `<code>` element.
    CodeTag,
    /// Extracted from a container with CSS `white-space: pre`, `pre-wrap`, or `break-spaces`.
    CssWhiteSpacePre,
    /// Extracted from a monospace web code editor (GitHub, Monaco, CodeMirror, Colab, Jupyter).
    MonospaceEditor,
    /// Extracted from a CommonMark fenced Markdown code block.
    FencedMarkdown,
}

/// Extracted code block guaranteeing 100% indentation and whitespace preservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeBlock {
    /// Optional programming language or info-string identifier (e.g. `"rust"`, `"python"`).
    pub language: Option<String>,
    /// Verbatim code content with leading spaces, tabs, and line breaks preserved.
    pub content: String,
    /// Whether indentation and whitespace were preserved verbatim during extraction.
    pub indentation_preserved: bool,
    /// Structural or CSS origin style used to detect this code block.
    pub source_style: CodeSourceStyle,
}

/// Raw channel retaining original URI, MIME type, and unmodified source text.
///
/// The [`fmt::Debug`] implementation intentionally summarizes `content` by byte length
/// instead of dumping raw unbounded document payloads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawChannel {
    /// Canonical source URI or `file://` path of the normalized document.
    pub source_uri: String,
    /// Detected or declared MIME type of the original payload.
    pub mime_type: String,
    /// Unmodified raw source text.
    pub content: String,
}

impl fmt::Debug for RawChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawChannel")
            .field("source_uri", &self.source_uri)
            .field("mime_type", &self.mime_type)
            .field("content_bytes", &self.content.len())
            .finish()
    }
}

/// Lightweight in-memory manifest entry for associated image/video/audio media channels.
///
/// Maps to [`ImageManifestEntry`], [`VideoManifestEntry`], and [`AudioManifestEntry`] when
/// lifted into Layer 1 on-disk manifests via [`NormalizedBundle::default_manifests`].
/// See `docs/adr/0002-four-channel-bundle-contract.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaManifestEntry {
    /// Source URI or relative path referencing the media asset.
    pub uri: String,
    /// Declared or inferred MIME type of the media asset.
    pub mime_type: String,
    /// Optional alternative text, title, or poster description associated with the asset.
    pub alt_text: Option<String>,
}

/// Rich image manifest entry serialized into `images_manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageManifestEntry {
    /// Deterministic manifest identifier (e.g. `"img_1"`).
    pub id: String,
    /// Original URI of the image asset.
    pub uri: String,
    /// Optional local filesystem path where the image was persisted.
    pub local_path: Option<String>,
    /// Declared or inferred image MIME type (e.g. `"image/png"`).
    pub mime_type: String,
    /// Optional intrinsic image width in pixels.
    pub width: Option<u32>,
    /// Optional intrinsic image height in pixels.
    pub height: Option<u32>,
    /// Optional HTML `alt` text describing the image.
    pub alt_text: Option<String>,
    /// Optional OCR transcription extracted from the image.
    pub ocr_text: Option<String>,
}

/// Rich video manifest entry serialized into `video_manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VideoManifestEntry {
    /// Deterministic manifest identifier (e.g. `"vid_1"`).
    pub id: String,
    /// Original URI of the video asset.
    pub uri: String,
    /// Optional local filesystem path where the video was persisted.
    pub local_path: Option<String>,
    /// Declared or inferred video MIME type (e.g. `"video/mp4"`).
    pub mime_type: String,
    /// Optional poster image URI or local path.
    pub poster: Option<String>,
    /// Optional video duration in seconds.
    pub duration_secs: Option<f64>,
    /// Extracted keyframe or poster image paths associated with this video.
    pub keyframes: Vec<String>,
    /// Structured compatibility or safety diagnostics (e.g. DRM detection) for this video.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<VideoDiagnostic>,
}

/// Rich audio manifest entry serialized into `audio_manifest.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AudioManifestEntry {
    /// Deterministic manifest identifier (e.g. `"aud_1"`).
    pub id: String,
    /// Original URI of the audio asset.
    pub uri: String,
    /// Optional local filesystem path where the audio file was persisted.
    pub local_path: Option<String>,
    /// Declared or inferred audio MIME type (e.g. `"audio/mpeg"`).
    pub mime_type: String,
    /// Optional audio duration in seconds.
    pub duration_secs: Option<f64>,
    /// Optional human-readable track title or ARIA label.
    pub title: Option<String>,
}

/// Structured media manifests for the 4-channel bundle directory output.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct FourChannelManifests {
    /// Image entries written to `images_manifest.json`.
    pub images: Vec<ImageManifestEntry>,
    /// Video entries written to `video_manifest.json`.
    pub videos: Vec<VideoManifestEntry>,
    /// Audio entries written to `audio_manifest.json`.
    pub audios: Vec<AudioManifestEntry>,
}

/// Paths created when writing a normalized document to a 4-channel output directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FourChannelBundleDir {
    /// Root output directory containing all four channels.
    pub root_dir: PathBuf,
    /// Path to the persisted `content.md` file.
    pub content_md_path: PathBuf,
    /// Path to the persisted `images_manifest.json` file.
    pub images_manifest_path: PathBuf,
    /// Path to the `images/` media directory.
    pub images_dir: PathBuf,
    /// Path to the persisted `video_manifest.json` file.
    pub video_manifest_path: PathBuf,
    /// Path to the `video/` media directory.
    pub video_dir: PathBuf,
    /// Path to the persisted `audio_manifest.json` file.
    pub audio_manifest_path: PathBuf,
    /// Path to the `audio/` media directory.
    pub audio_dir: PathBuf,
    /// Path to the optional `rights_manifest.json` sidecar file, when rights metadata is present.
    pub rights_manifest_path: Option<PathBuf>,
}

/// Complete 4-channel bundle pairing the in-memory [`NormalizedBundle`] (Layer 2) with rich
/// on-disk media manifests ([`FourChannelManifests`], Layer 1).
///
/// See `docs/adr/0002-four-channel-bundle-contract.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FourChannelBundle {
    /// In-memory normalized bundle (Layer 2).
    pub bundle: NormalizedBundle,
    /// Rich on-disk media manifests (Layer 1).
    pub manifests: FourChannelManifests,
}

impl FourChannelBundle {
    /// Writes all 4 channels (`content.md`, `images_manifest.json` + `images/`,
    /// `video_manifest.json` + `video/`, `audio_manifest.json` + `audio/`) to `output_dir`.
    pub fn write_to_dir(&self, output_dir: &Path) -> io::Result<FourChannelBundleDir> {
        self.bundle
            .write_four_channel_dir_with_manifests(output_dir, &self.manifests)
    }
}

/// Selects which Layer 2 fields of a [`NormalizedBundle`] to include in a
/// [`ProjectedNormalizedBundle`].
///
/// See `docs/adr/0002-four-channel-bundle-contract.md`.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     ChannelSelection, DocumentNormalizer, NormalizationInput, PlainTextNormalizer,
/// };
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/guide.md".to_owned(),
///     mime_type: "text/markdown".to_owned(),
///     content: "# Guide\n\n```rust\nfn main() {}\n```\n".to_owned(),
/// };
///
/// let projected = PlainTextNormalizer
///     .normalize_projected(&input, ChannelSelection::llm_compact())
///     .expect("projection should succeed");
///
/// assert!(projected.raw.is_none());
/// assert!(projected.semantic_graph.is_none());
/// assert!(projected.markdown.is_some());
/// assert!(projected.code_blocks.is_none());
///
/// let with_code = PlainTextNormalizer
///     .normalize_projected(&input, ChannelSelection::llm_compact_with_code_blocks())
///     .expect("projection with code blocks should succeed");
/// assert_eq!(with_code.code_blocks.as_ref().map(Vec::len), Some(1));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSelection {
    /// Include the unmodified [`RawChannel`] payload.
    pub raw: bool,
    /// Include the normalized Markdown text channel.
    pub markdown: bool,
    /// Include the [`SemanticGraph`] channel.
    pub semantic_graph: bool,
    /// Include extracted [`CodeBlock`] entries.
    pub code_blocks: bool,
    /// Include lightweight image, video, and audio [`MediaManifestEntry`] lists.
    pub media_manifests: bool,
}

impl Default for ChannelSelection {
    fn default() -> Self {
        Self::all()
    }
}

impl ChannelSelection {
    /// Selects all channels (`raw`, `markdown`, `semantic_graph`, `code_blocks`, `media_manifests`).
    #[must_use]
    pub const fn all() -> Self {
        Self {
            raw: true,
            markdown: true,
            semantic_graph: true,
            code_blocks: true,
            media_manifests: true,
        }
    }

    /// Selects a compact LLM grounding projection (`markdown` only, omitting duplicate
    /// structured `code_blocks` because fenced code blocks remain preserved verbatim inside
    /// `markdown` with 100% indentation).
    #[must_use]
    pub const fn llm_compact() -> Self {
        Self {
            raw: false,
            markdown: true,
            semantic_graph: false,
            code_blocks: false,
            media_manifests: false,
        }
    }

    /// Selects a compact LLM grounding projection with both `markdown` and structured
    /// `code_blocks` for callers that explicitly need parsed [`CodeBlock`] entries.
    #[must_use]
    pub const fn llm_compact_with_code_blocks() -> Self {
        Self {
            raw: false,
            markdown: true,
            semantic_graph: false,
            code_blocks: true,
            media_manifests: false,
        }
    }
}

/// Projected view of a [`NormalizedBundle`] containing only requested channels.
///
/// Unselected channels are omitted from JSON serialization to eliminate payload amplification
/// and reduce LLM token consumption, while mandatory taint provenance (`trust` and `provenance`)
/// is always retained.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProjectedNormalizedBundle {
    /// Mandatory taint classification preserved from the source [`NormalizedBundle`].
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Validated source URI or local file provenance describing where this bundle originated.
    #[serde(default)]
    pub provenance: String,
    /// Unmodified raw source channel, when selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawChannel>,
    /// Normalized Markdown text channel, when selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub markdown: Option<String>,
    /// Semantic DOM/ARIA graph channel, when selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_graph: Option<SemanticGraph>,
    /// Extracted code blocks with preserved indentation, when selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_blocks: Option<Vec<CodeBlock>>,
    /// Lightweight image manifest entries, when `media_manifests` is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<MediaManifestEntry>>,
    /// Lightweight video manifest entries, when `media_manifests` is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub videos: Option<Vec<MediaManifestEntry>>,
    /// Lightweight audio manifest entries, when `media_manifests` is selected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audios: Option<Vec<MediaManifestEntry>>,
    /// Optional structured rights, crawler opt-out, TDM reservation, and licensing metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rights_metadata: Option<RightsMetadata>,
}

impl Default for ProjectedNormalizedBundle {
    fn default() -> Self {
        Self {
            trust: TrustLevel::UntrustedWebContent,
            provenance: String::new(),
            raw: None,
            markdown: None,
            semantic_graph: None,
            code_blocks: None,
            images: None,
            videos: None,
            audios: None,
            rights_metadata: None,
        }
    }
}

impl ProjectedNormalizedBundle {
    /// Wraps this projected bundle in an immutable [`TaintedValue`] carrying its
    /// [`TrustLevel`] and `provenance`.
    #[must_use]
    pub fn into_tainted(self) -> TaintedValue<Self> {
        let trust = self.trust;
        let provenance = self.provenance.clone();
        TaintedValue::new(self, trust, provenance)
    }
}

/// In-memory normalized document bundle (Layer 2 of the two-layer 4-channel bundle contract).
///
/// Combines the four Layer 1 persisted channels with three in-memory enrichment fields
/// (see `docs/adr/0002-four-channel-bundle-contract.md`):
///
/// - **Layer 1 (On-disk 4-channel directory layout):**
///   - `markdown` -> `content.md`
///   - `images` -> `images_manifest.json` + `images/`
///   - `videos` -> `video_manifest.json` + `video/`
///   - `audios` -> `audio_manifest.json` + `audio/`
/// - **Layer 2 (In-memory enrichment, omitted from the 4-channel directory):**
///   - `raw` ([`RawChannel`]): original URI, MIME type, and unmodified source text
///   - `semantic_graph` ([`SemanticGraph`]): DOM/ARIA structure for agentic grounding
///   - `code_blocks` (`Vec<CodeBlock>`): extracted code blocks with 100% indentation preservation
///
/// Use [`NormalizedBundle::project`] with [`ChannelSelection`] to construct a compact
/// [`ProjectedNormalizedBundle`] when sending subsets over IPC, MCP, or LLM grounding endpoints.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NormalizedBundle {
    /// Mandatory taint classification for this normalized document bundle.
    ///
    /// Always populated as [`TrustLevel::UntrustedWebContent`] by ingestion normalizers so
    /// downstream agent code can enforce [`browser_core::DefaultTaintFirewall`] boundaries.
    #[serde(default = "default_untrusted_trust")]
    pub trust: TrustLevel,
    /// Validated source URI or local file provenance describing where this bundle originated.
    #[serde(default)]
    pub provenance: String,
    /// Original URI, MIME type, and unmodified source text.
    pub raw: RawChannel,
    /// Normalized Markdown representation of the document.
    pub markdown: String,
    /// Semantic DOM/ARIA graph for agentic grounding.
    pub semantic_graph: SemanticGraph,
    /// Extracted code blocks guaranteeing 100% indentation preservation.
    pub code_blocks: Vec<CodeBlock>,
    /// Lightweight manifest entries for discovered images.
    pub images: Vec<MediaManifestEntry>,
    /// Lightweight manifest entries for discovered videos.
    pub videos: Vec<MediaManifestEntry>,
    /// Lightweight manifest entries for discovered audio elements.
    pub audios: Vec<MediaManifestEntry>,
    /// Optional structured rights, crawler opt-out, TDM reservation, and licensing metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rights_metadata: Option<RightsMetadata>,
}

impl NormalizedBundle {
    /// Wraps this normalized bundle in an immutable [`TaintedValue`] carrying its
    /// [`TrustLevel`] and `provenance`.
    #[must_use]
    pub fn into_tainted(self) -> TaintedValue<Self> {
        let trust = self.trust;
        let provenance = self.provenance.clone();
        TaintedValue::new(self, trust, provenance)
    }

    /// Projects this bundle into a [`ProjectedNormalizedBundle`] containing only selected channels.
    #[must_use]
    pub fn project(&self, selection: ChannelSelection) -> ProjectedNormalizedBundle {
        ProjectedNormalizedBundle {
            trust: self.trust,
            provenance: self.provenance.clone(),
            raw: selection.raw.then(|| self.raw.clone()),
            markdown: selection.markdown.then(|| self.markdown.clone()),
            semantic_graph: selection
                .semantic_graph
                .then(|| self.semantic_graph.clone()),
            code_blocks: selection.code_blocks.then(|| self.code_blocks.clone()),
            images: selection.media_manifests.then(|| self.images.clone()),
            videos: selection.media_manifests.then(|| self.videos.clone()),
            audios: selection.media_manifests.then(|| self.audios.clone()),
            rights_metadata: self.rights_metadata.clone(),
        }
    }

    /// Converts lightweight [`MediaManifestEntry`] lists into default [`FourChannelManifests`].
    #[must_use]
    pub fn default_manifests(&self) -> FourChannelManifests {
        FourChannelManifests {
            images: self
                .images
                .iter()
                .enumerate()
                .map(|(idx, m)| ImageManifestEntry {
                    id: format!("img_{}", idx + 1),
                    uri: m.uri.clone(),
                    local_path: None,
                    mime_type: m.mime_type.clone(),
                    width: None,
                    height: None,
                    alt_text: m.alt_text.clone(),
                    ocr_text: None,
                })
                .collect(),
            videos: self
                .videos
                .iter()
                .enumerate()
                .map(|(idx, m)| VideoManifestEntry {
                    id: format!("vid_{}", idx + 1),
                    uri: m.uri.clone(),
                    local_path: None,
                    mime_type: m.mime_type.clone(),
                    poster: None,
                    duration_secs: None,
                    keyframes: Vec::new(),
                    diagnostics: Vec::new(),
                })
                .collect(),
            audios: self
                .audios
                .iter()
                .enumerate()
                .map(|(idx, m)| AudioManifestEntry {
                    id: format!("aud_{}", idx + 1),
                    uri: m.uri.clone(),
                    local_path: None,
                    mime_type: m.mime_type.clone(),
                    duration_secs: None,
                    title: m.alt_text.clone(),
                })
                .collect(),
        }
    }

    /// Writes the 4-channel directory layout to `output_dir` using default manifests derived from `self`.
    pub fn write_four_channel_dir(&self, output_dir: &Path) -> io::Result<FourChannelBundleDir> {
        let manifests = self.default_manifests();
        self.write_four_channel_dir_with_manifests(output_dir, &manifests)
    }

    /// Writes the 4-channel directory layout (`content.md`, `images_manifest.json` + `images/`,
    /// `video_manifest.json` + `video/`, `audio_manifest.json` + `audio/`) to `output_dir`.
    pub fn write_four_channel_dir_with_manifests(
        &self,
        output_dir: &Path,
        manifests: &FourChannelManifests,
    ) -> io::Result<FourChannelBundleDir> {
        browser_core::validate_output_dir_path(output_dir, "bundle output directory")?;

        let images_dir = output_dir.join("images");
        let video_dir = output_dir.join("video");
        let audio_dir = output_dir.join("audio");

        let content_md_path = output_dir.join("content.md");
        let images_manifest_path = output_dir.join("images_manifest.json");
        let video_manifest_path = output_dir.join("video_manifest.json");
        let audio_manifest_path = output_dir.join("audio_manifest.json");
        let rights_target_path = self
            .rights_metadata
            .as_ref()
            .map(|_| output_dir.join("rights_manifest.json"));

        // Pre-validate all subdirectories and output files before creating any directory.
        browser_core::validate_output_dir_path(&images_dir, "bundle images directory")?;
        browser_core::validate_output_dir_path(&video_dir, "bundle video directory")?;
        browser_core::validate_output_dir_path(&audio_dir, "bundle audio directory")?;
        browser_core::validate_output_file_path(&content_md_path, "bundle content file")?;
        browser_core::validate_output_file_path(&images_manifest_path, "bundle images manifest")?;
        browser_core::validate_output_file_path(&video_manifest_path, "bundle video manifest")?;
        browser_core::validate_output_file_path(&audio_manifest_path, "bundle audio manifest")?;
        if let Some(path) = &rights_target_path {
            browser_core::validate_output_file_path(path, "bundle rights manifest")?;
        }

        browser_core::ensure_safe_output_dir(output_dir, "bundle output directory")?;
        browser_core::ensure_safe_output_dir(&images_dir, "bundle images directory")?;
        browser_core::ensure_safe_output_dir(&video_dir, "bundle video directory")?;
        browser_core::ensure_safe_output_dir(&audio_dir, "bundle audio directory")?;
        browser_core::validate_output_dir_path(output_dir, "bundle output directory")?;

        browser_core::write_safe_output_file(
            &content_md_path,
            self.markdown.as_bytes(),
            "bundle content file",
        )?;
        browser_core::write_safe_output_file(
            &images_manifest_path,
            serde_json::to_string_pretty(&manifests.images)
                .map_err(io::Error::other)?
                .as_bytes(),
            "bundle images manifest",
        )?;
        browser_core::write_safe_output_file(
            &video_manifest_path,
            serde_json::to_string_pretty(&manifests.videos)
                .map_err(io::Error::other)?
                .as_bytes(),
            "bundle video manifest",
        )?;
        browser_core::write_safe_output_file(
            &audio_manifest_path,
            serde_json::to_string_pretty(&manifests.audios)
                .map_err(io::Error::other)?
                .as_bytes(),
            "bundle audio manifest",
        )?;

        let rights_manifest_path = if let Some(rights) = &self.rights_metadata {
            let path = output_dir.join("rights_manifest.json");
            browser_core::write_safe_output_file(
                &path,
                serde_json::to_string_pretty(rights)
                    .map_err(io::Error::other)?
                    .as_bytes(),
                "bundle rights manifest",
            )?;
            Some(path)
        } else {
            None
        };

        Ok(FourChannelBundleDir {
            root_dir: output_dir.to_path_buf(),
            content_md_path,
            images_manifest_path,
            images_dir,
            video_manifest_path,
            video_dir,
            audio_manifest_path,
            audio_dir,
            rights_manifest_path,
        })
    }
}

/// Serializes rich [`crate::video::VideoManifest`] records into pretty-printed JSON suitable
/// for `video_manifest.json`.
pub fn serialize_video_manifests_json(
    manifests: &[crate::video::VideoManifest],
) -> serde_json::Result<String> {
    serde_json::to_string_pretty(manifests)
}

/// Writes rich [`crate::video::VideoManifest`] records to `<output_dir>/video_manifest.json`
/// and ensures `<output_dir>/video/` exists.
pub fn write_video_manifests_json(
    output_dir: &Path,
    manifests: &[crate::video::VideoManifest],
) -> io::Result<PathBuf> {
    browser_core::validate_output_dir_path(output_dir, "video manifest output directory")?;
    let video_dir = output_dir.join("video");
    let video_manifest_path = output_dir.join("video_manifest.json");

    browser_core::validate_output_dir_path(&video_dir, "video manifest subdirectory")?;
    browser_core::validate_output_file_path(&video_manifest_path, "video manifest file")?;

    browser_core::ensure_safe_output_dir(output_dir, "video manifest output directory")?;
    browser_core::ensure_safe_output_dir(&video_dir, "video manifest subdirectory")?;
    browser_core::validate_output_dir_path(output_dir, "video manifest output directory")?;

    let json = serialize_video_manifests_json(manifests).map_err(io::Error::other)?;
    browser_core::write_safe_output_file(
        &video_manifest_path,
        json.as_bytes(),
        "video manifest file",
    )?;
    Ok(video_manifest_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projected_bundle_omits_none_rights_metadata_and_deserializes_legacy_json() {
        let legacy_json = r##"{
            "trust": "untrusted_web_content",
            "provenance": "https://example.org/doc",
            "markdown": "# Hello"
        }"##;
        let parsed: ProjectedNormalizedBundle =
            serde_json::from_str(legacy_json).expect("legacy projected bundle should deserialize");
        assert_eq!(parsed.rights_metadata, None);

        let serialized = serde_json::to_string(&parsed).expect("should serialize");
        assert!(!serialized.contains("rights_metadata"));
    }

    #[test]
    fn normalized_bundle_project_preserves_rights_metadata() {
        let mut bundle = NormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: "https://example.org/doc".to_owned(),
            raw: RawChannel {
                source_uri: "https://example.org/doc".to_owned(),
                mime_type: "text/plain".to_owned(),
                content: "hello".to_owned(),
            },
            markdown: "hello".to_owned(),
            semantic_graph: SemanticGraph::new("https://example.org/doc", "doc"),
            code_blocks: Vec::new(),
            images: Vec::new(),
            videos: Vec::new(),
            audios: Vec::new(),
            rights_metadata: Some(RightsMetadata {
                tdm_reservation: Some(true),
                noai: true,
                ..RightsMetadata::default()
            }),
        };

        let projected = bundle.project(ChannelSelection::llm_compact());
        assert_eq!(projected.rights_metadata, bundle.rights_metadata);

        bundle.rights_metadata = None;
        let projected_none = bundle.project(ChannelSelection::llm_compact());
        assert_eq!(projected_none.rights_metadata, None);
    }

    fn sample_bundle() -> NormalizedBundle {
        NormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: "https://example.org/doc".to_owned(),
            raw: RawChannel {
                source_uri: "https://example.org/doc".to_owned(),
                mime_type: "text/plain".to_owned(),
                content: "hello".to_owned(),
            },
            markdown: "# Hello\n".to_owned(),
            semantic_graph: SemanticGraph::new("https://example.org/doc", "doc"),
            code_blocks: Vec::new(),
            images: Vec::new(),
            videos: Vec::new(),
            audios: Vec::new(),
            rights_metadata: None,
        }
    }

    #[test]
    fn bundle_writers_reject_empty_nul_and_traversal_paths() {
        let bundle = sample_bundle();
        let fc = FourChannelBundle {
            manifests: bundle.default_manifests(),
            bundle: bundle.clone(),
        };

        for bad in [
            Path::new(""),
            Path::new("bad\0dir"),
            Path::new("nested/../escape"),
            Path::new("../escape"),
        ] {
            assert!(
                bundle.write_four_channel_dir(bad).is_err(),
                "write_four_channel_dir must reject {:?}",
                bad
            );
            assert!(
                bundle
                    .write_four_channel_dir_with_manifests(bad, &fc.manifests)
                    .is_err(),
                "write_four_channel_dir_with_manifests must reject {:?}",
                bad
            );
            assert!(
                fc.write_to_dir(bad).is_err(),
                "FourChannelBundle::write_to_dir must reject {:?}",
                bad
            );
            assert!(
                write_video_manifests_json(bad, &[]).is_err(),
                "write_video_manifests_json must reject {:?}",
                bad
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bundle_writers_reject_symlinks_on_output_dir_subdirs_and_files() {
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "rust-browser-bundle-guard-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("create root");

        let bundle = sample_bundle();
        let fc = FourChannelBundle {
            manifests: bundle.default_manifests(),
            bundle: bundle.clone(),
        };

        // 1. Symlink output_dir and symlink parent dir
        let real_target = root.join("real_target");
        fs::create_dir_all(&real_target).expect("create real_target");
        let dir_link = root.join("dir_link");
        symlink(&real_target, &dir_link).expect("create dir_link");

        assert!(bundle.write_four_channel_dir(&dir_link).is_err());
        assert!(fc.write_to_dir(&dir_link.join("nested")).is_err());
        assert!(write_video_manifests_json(&dir_link, &[]).is_err());
        assert!(write_video_manifests_json(&dir_link.join("nested"), &[]).is_err());
        assert!(!real_target.join("content.md").exists());
        assert!(!real_target.join("video_manifest.json").exists());

        // 2. Symlink child subdirectory (`video`)
        let sub_case = root.join("sub_case");
        fs::create_dir_all(&sub_case).expect("create sub_case");
        let outside_dir = root.join("outside_dir");
        fs::create_dir_all(&outside_dir).expect("create outside_dir");
        symlink(&outside_dir, sub_case.join("video")).expect("create video subdir symlink");

        assert!(bundle.write_four_channel_dir(&sub_case).is_err());
        assert!(write_video_manifests_json(&sub_case, &[]).is_err());
        assert!(!sub_case.join("images").exists());
        assert!(!sub_case.join("content.md").exists());

        // 3. Symlink child target file (`content.md` and `video_manifest.json`)
        let file_case = root.join("file_case");
        fs::create_dir_all(&file_case).expect("create file_case");
        let decoy = root.join("decoy.txt");
        fs::write(&decoy, b"untouched").expect("write decoy");
        symlink(&decoy, file_case.join("content.md")).expect("create content.md symlink");

        assert!(fc.write_to_dir(&file_case).is_err());
        assert_eq!(
            fs::read(&decoy).expect("read decoy"),
            b"untouched",
            "symlinked content.md target must not be overwritten"
        );

        let video_file_case = root.join("video_file_case");
        fs::create_dir_all(&video_file_case).expect("create video_file_case");
        symlink(&decoy, video_file_case.join("video_manifest.json"))
            .expect("create video_manifest.json symlink");

        assert!(write_video_manifests_json(&video_file_case, &[]).is_err());
        assert_eq!(
            fs::read(&decoy).expect("read decoy"),
            b"untouched",
            "symlinked video_manifest.json target must not be overwritten"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
