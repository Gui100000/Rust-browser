//! Pure-Rust HTML-to-4-channel normalizer with 100% code indentation & whitespace preservation.
//!
//! Inspects not only `<pre>` and `<code>` tags, but also CSS computed styles (`white-space: pre`,
//! `pre-wrap`, `break-spaces`, monospace `font-family`) and modern code-editor DOM patterns
//! (GitHub code views, Monaco, CodeMirror, Google Colab / Jupyter) so code blocks never lose
//! leading/trailing spaces, tabs, or line breaks.

#![forbid(unsafe_code)]

use browser_core::{DEFAULT_RIGHTS_USER_AGENT, RightsMetadata, TrustLevel};
use web_engine::{DomDocument, compute_layout, extract_semantic_graph_from_dom};

use crate::bundle::{
    ChannelSelection, FourChannelBundle, FourChannelManifests, NormalizedBundle,
    ProjectedNormalizedBundle, RawChannel,
};
use crate::normalizer::{
    DocumentNormalizer, NormalizationHeaders, NormalizationInput, NormalizerError,
    canonicalize_mime_type, validate_source_uri,
};

mod extract;
mod media;
mod rights;
#[cfg(test)]
mod tests;
mod walk;

use extract::normalize_markdown_spacing_in_place;
use rights::extract_head_rights_metadata;
use walk::{ExtractContext, walk_dom};

/// Pure-Rust HTML document normalizer producing a 4-channel bundle and preserving 100%
/// code indentation across `<pre>`, `<code>`, CSS `white-space`, and modern web editors.
///
/// # Examples
///
/// ```
/// use file_normalizer::{
///     CodeSourceStyle, DocumentNormalizer, HtmlNormalizer, NormalizationInput,
/// };
///
/// let input = NormalizationInput {
///     source_uri: "https://example.org/docs".to_owned(),
///     mime_type: "text/html".to_owned(),
///     content: "<html><body><h1>Demo</h1><pre><code class=\"language-python\">def f():\n    return 1</code></pre></body></html>".to_owned(),
/// };
///
/// let bundle = HtmlNormalizer
///     .normalize(&input)
///     .expect("HTML should normalize");
///
/// assert!(bundle.markdown.contains("# Demo"));
/// assert_eq!(bundle.code_blocks.len(), 1);
/// assert_eq!(bundle.code_blocks[0].source_style, CodeSourceStyle::PreTag);
/// assert_eq!(bundle.code_blocks[0].content, "def f():\n    return 1");
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct HtmlNormalizer;

impl HtmlNormalizer {
    /// Normalizes an HTML [`NormalizationInput`] into a rich [`FourChannelBundle`].
    pub fn normalize_four_channel(
        &self,
        input: &NormalizationInput,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        self.normalize_four_channel_with_provenance(validated_uri, &input.mime_type, &input.content)
    }

    /// Normalizes an HTML [`NormalizationInput`] along with captured HTTP response headers
    /// (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`) into a rich [`FourChannelBundle`].
    pub fn normalize_four_channel_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, manifests) = self.normalize_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            true,
            Some(response_headers),
        )?;
        Ok(FourChannelBundle {
            bundle,
            manifests: manifests.unwrap_or_default(),
        })
    }

    pub(crate) fn normalize_four_channel_with_provenance(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
    ) -> Result<FourChannelBundle, NormalizerError> {
        let (bundle, manifests) =
            self.normalize_internal(provenance, mime_type, content, true, None)?;
        Ok(FourChannelBundle {
            bundle,
            manifests: manifests.unwrap_or_default(),
        })
    }

    /// Extracts rich [`crate::video::VideoManifest`] entries (including `src`, `<source>`,
    /// `poster`, and `<track>` subtitle metadata) from an HTML [`NormalizationInput`].
    pub fn extract_video_manifests(
        &self,
        input: &NormalizationInput,
    ) -> Result<Vec<crate::video::VideoManifest>, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        if !self.supports_mime(&input.mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(
                input.mime_type.clone(),
            ));
        }
        crate::video::VideoNormalizer::new().normalize_html(&validated_uri, &input.content)
    }

    fn normalize_internal(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
        include_manifests: bool,
        response_headers: Option<&NormalizationHeaders>,
    ) -> Result<(NormalizedBundle, Option<FourChannelManifests>), NormalizerError> {
        if !self.supports_mime(mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()));
        }

        let doc = DomDocument::parse_html(content);
        let bounds = compute_layout(&doc, 1280, 720);
        let semantic_graph = extract_semantic_graph_from_dom(&provenance, &doc, &bounds);

        // Extract `<head>` rights metadata before walking `<body>` without altering body traversal.
        let mut combined_rights = response_headers
            .map(|headers| RightsMetadata::from_http_headers(headers, DEFAULT_RIGHTS_USER_AGENT))
            .unwrap_or_default();
        let head_rights = extract_head_rights_metadata(&doc, DEFAULT_RIGHTS_USER_AGENT);
        combined_rights.merge_from(&head_rights);

        let mut ctx = ExtractContext::new(
            true,
            true,
            true,
            include_manifests.then(FourChannelManifests::default),
        );
        let root_id = doc.body_or_root();
        walk_dom(&doc, root_id, &mut ctx);

        normalize_markdown_spacing_in_place(&mut ctx.markdown);

        // Omit/redact image manifest entries when `noimageai` applies.
        if combined_rights.noimageai {
            ctx.images.clear();
            if let Some(manifests) = &mut ctx.manifests {
                manifests.images.clear();
            }
        }

        let rights_metadata = (!combined_rights.is_empty()).then_some(combined_rights);

        let bundle = NormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: provenance.clone(),
            raw: RawChannel {
                source_uri: provenance,
                mime_type: mime_type.to_owned(),
                content: content.to_owned(),
            },
            markdown: ctx.markdown,
            semantic_graph,
            code_blocks: ctx.code_blocks,
            images: ctx.images,
            videos: ctx.videos,
            audios: ctx.audios,
            rights_metadata,
        };

        Ok((bundle, ctx.manifests))
    }

    fn normalize_projected_internal(
        &self,
        provenance: String,
        mime_type: &str,
        content: &str,
        response_headers: Option<&NormalizationHeaders>,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        if !self.supports_mime(mime_type) {
            return Err(NormalizerError::UnsupportedMimeType(mime_type.to_owned()));
        }

        let doc = DomDocument::parse_html(content);

        // Extract `<head>` + HTTP rights metadata before skipping optional body/layout work.
        let mut combined_rights = response_headers
            .map(|headers| RightsMetadata::from_http_headers(headers, DEFAULT_RIGHTS_USER_AGENT))
            .unwrap_or_default();
        let head_rights = extract_head_rights_metadata(&doc, DEFAULT_RIGHTS_USER_AGENT);
        combined_rights.merge_from(&head_rights);

        let semantic_graph = if selection.semantic_graph {
            let bounds = compute_layout(&doc, 1280, 720);
            Some(extract_semantic_graph_from_dom(&provenance, &doc, &bounds))
        } else {
            None
        };

        let mut ctx = ExtractContext::new(
            selection.markdown,
            selection.code_blocks,
            selection.media_manifests,
            None,
        );
        if selection.markdown || selection.code_blocks || selection.media_manifests {
            let root_id = doc.body_or_root();
            walk_dom(&doc, root_id, &mut ctx);
            if selection.markdown {
                normalize_markdown_spacing_in_place(&mut ctx.markdown);
            }
            if selection.media_manifests && combined_rights.noimageai {
                ctx.images.clear();
            }
        }

        let rights_metadata = (!combined_rights.is_empty()).then_some(combined_rights);

        Ok(ProjectedNormalizedBundle {
            trust: TrustLevel::UntrustedWebContent,
            provenance: provenance.clone(),
            raw: selection.raw.then(|| RawChannel {
                source_uri: provenance,
                mime_type: mime_type.to_owned(),
                content: content.to_owned(),
            }),
            markdown: selection.markdown.then_some(ctx.markdown),
            semantic_graph,
            code_blocks: selection.code_blocks.then_some(ctx.code_blocks),
            images: selection.media_manifests.then_some(ctx.images),
            videos: selection.media_manifests.then_some(ctx.videos),
            audios: selection.media_manifests.then_some(ctx.audios),
            rights_metadata,
        })
    }
}

impl DocumentNormalizer for HtmlNormalizer {
    fn supports_mime(&self, mime_type: &str) -> bool {
        matches!(
            canonicalize_mime_type(mime_type).as_str(),
            "text/html" | "application/xhtml+xml"
        )
    }

    fn normalize(&self, input: &NormalizationInput) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, _) =
            self.normalize_internal(validated_uri, &input.mime_type, &input.content, false, None)?;
        Ok(bundle)
    }

    fn normalize_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
    ) -> Result<NormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        let (bundle, _) = self.normalize_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            false,
            Some(response_headers),
        )?;
        Ok(bundle)
    }

    fn normalize_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        self.normalize_projected_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            None,
            selection,
        )
    }

    fn normalize_projected_with_headers(
        &self,
        input: &NormalizationInput,
        response_headers: &NormalizationHeaders,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, NormalizerError> {
        let validated_uri = validate_source_uri(&input.source_uri)?;
        self.normalize_projected_internal(
            validated_uri,
            &input.mime_type,
            &input.content,
            Some(response_headers),
            selection,
        )
    }
}
