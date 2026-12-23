mod mapping;
mod render;
mod sanitize;

use browser_core::TrustLevel;

use self::mapping::{
    build_functional_map, build_primary_actions, build_visual_overview, sanitize_sections,
};
use self::render::{RenderContext, render_ai_agent, render_human, render_non_agentic_llm};
use super::{
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
};

pub use self::sanitize::{sanitize_multiline, sanitize_single_line, truncate_utf8_bytes};

/// Pure-Rust generator producing structured and audience-tailored visual +
/// functional descriptions of web pages.
///
/// All untrusted page strings are sanitized before inclusion in the report to
/// strip control characters, Unicode bidirectional overrides, and prompt
/// delimiter injection lines.
#[derive(Debug, Default, Clone, Copy)]
pub struct FunctionalVisualSiteDescriber;

impl FunctionalVisualSiteDescriber {
    /// Generates a [`SiteDescriptionReport`] from `input` using the specified `options`.
    #[must_use]
    pub fn describe(
        &self,
        input: &SiteDescriptionInput,
        options: &SiteDescriptionOptions,
    ) -> SiteDescriptionReport {
        let url = sanitize_single_line(&input.url);
        let raw_title = sanitize_single_line(&input.title);
        let title = if raw_title.is_empty() {
            "Untitled page".to_owned()
        } else {
            raw_title
        };
        let layout_summary = sanitize_multiline(&input.layout_summary);
        let active_modal = input
            .active_modal
            .as_deref()
            .map(sanitize_multiline)
            .filter(|s| !s.is_empty());

        let sanitized_sections = sanitize_sections(&input.sections);
        let functional_map = build_functional_map(
            input.viewport,
            &sanitized_sections,
            &input.features,
            options.include_offscreen,
        );

        let visual_overview = build_visual_overview(
            &title,
            input.viewport,
            &layout_summary,
            active_modal.as_deref(),
            &sanitized_sections,
            &functional_map,
        );

        let primary_actions = build_primary_actions(
            &input.features,
            &functional_map,
            active_modal.is_some(),
            options.include_offscreen,
        );

        let render_ctx = RenderContext {
            title: &title,
            url: &url,
            viewport: input.viewport,
            active_modal: active_modal.as_deref(),
            visual_overview: &visual_overview,
            primary_actions: &primary_actions,
            functional_map: &functional_map,
            include_coordinates: options.include_coordinates,
        };

        let full_rendered = match options.audience {
            SiteDescriptionAudience::Human => render_human(&render_ctx),
            SiteDescriptionAudience::AiAgent => render_ai_agent(&render_ctx),
            SiteDescriptionAudience::NonAgenticLlm => render_non_agentic_llm(&render_ctx),
        };

        let (rendered_text, truncated) =
            truncate_utf8_bytes(&full_rendered, options.max_output_bytes);

        SiteDescriptionReport {
            provenance: url.clone(),
            url,
            title,
            audience: options.audience,
            visual_overview,
            functional_map,
            primary_actions,
            rendered_text,
            truncated,
            trust: TrustLevel::UntrustedWebContent,
        }
    }

    /// Convenience helper calling [`Self::describe`] with
    /// [`SiteDescriptionOptions::for_audience`].
    #[must_use]
    pub fn describe_for_audience(
        &self,
        input: &SiteDescriptionInput,
        audience: SiteDescriptionAudience,
    ) -> SiteDescriptionReport {
        let options = SiteDescriptionOptions::for_audience(audience);
        self.describe(input, &options)
    }
}
