use std::collections::BTreeMap;
use std::fmt::Write as _;

use browser_core::TrustLevel;

use super::{
    ControlKind, ControlState, DescribedFeature, InteractiveFeatureDescriptor, RegionFeatureGroup,
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
    SpatialRegion, ViewportDimensions, VisualBounds, VisualSectionDescriptor,
};

/// Suffix appended when [`SiteDescriptionReport::rendered_text`] is truncated
/// and the configured byte budget can accommodate it.
const TRUNCATION_SUFFIX: &str = "\n...[truncated]";

/// Maximum number of entries emitted in [`SiteDescriptionReport::primary_actions`].
const MAX_PRIMARY_ACTIONS: usize = 6;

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

        let full_rendered = match options.audience {
            SiteDescriptionAudience::Human => render_human(
                &title,
                &url,
                active_modal.as_deref(),
                &visual_overview,
                &primary_actions,
                &functional_map,
                options.include_coordinates,
            ),
            SiteDescriptionAudience::AiAgent => render_ai_agent(
                &title,
                &url,
                input.viewport,
                active_modal.as_deref(),
                &visual_overview,
                &primary_actions,
                &functional_map,
                options.include_coordinates,
            ),
            SiteDescriptionAudience::NonAgenticLlm => render_non_agentic_llm(
                &title,
                &url,
                input.viewport,
                active_modal.as_deref(),
                &visual_overview,
                &primary_actions,
                &functional_map,
                options.include_coordinates,
            ),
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

#[derive(Debug, Clone)]
struct SanitizedSection {
    heading: String,
    region: SpatialRegion,
    bounds: VisualBounds,
    summary: String,
    visual_style: String,
}

fn sanitize_sections(sections: &[VisualSectionDescriptor]) -> Vec<SanitizedSection> {
    let mut cleaned: Vec<SanitizedSection> = sections
        .iter()
        .map(|section| SanitizedSection {
            heading: sanitize_single_line(&section.heading),
            region: section.region,
            bounds: section.bounds,
            summary: sanitize_multiline(&section.summary),
            visual_style: sanitize_single_line(&section.visual_style),
        })
        .collect();

    cleaned.sort_by(|a, b| {
        a.region
            .cmp(&b.region)
            .then_with(|| {
                a.bounds
                    .reading_order_key()
                    .cmp(&b.bounds.reading_order_key())
            })
            .then_with(|| a.heading.cmp(&b.heading))
    });
    cleaned
}

fn effective_feature_region(
    feature: &InteractiveFeatureDescriptor,
    viewport: ViewportDimensions,
) -> SpatialRegion {
    if feature.region == SpatialRegion::Offscreen {
        return SpatialRegion::Offscreen;
    }
    if feature.bounds.width > 0.0
        && feature.bounds.height > 0.0
        && feature.bounds.is_offscreen(viewport)
    {
        return SpatialRegion::Offscreen;
    }
    feature.region
}

fn build_functional_map(
    viewport: ViewportDimensions,
    sections: &[SanitizedSection],
    features: &[InteractiveFeatureDescriptor],
    include_offscreen: bool,
) -> Vec<RegionFeatureGroup> {
    let mut section_summaries: BTreeMap<SpatialRegion, Vec<String>> = BTreeMap::new();
    for section in sections {
        if section.region == SpatialRegion::Offscreen && !include_offscreen {
            continue;
        }
        let mut piece = String::new();
        if !section.heading.is_empty() {
            piece.push_str(&section.heading);
        }
        if !section.summary.is_empty() {
            if !piece.is_empty() {
                piece.push_str(": ");
            }
            piece.push_str(&section.summary);
        }
        if !section.visual_style.is_empty() {
            if !piece.is_empty() {
                piece.push(' ');
            }
            let _ = write!(piece, "[Style: {}]", section.visual_style);
        }
        if !piece.is_empty() {
            section_summaries
                .entry(section.region)
                .or_default()
                .push(piece);
        }
    }

    let mut grouped_raw: BTreeMap<SpatialRegion, Vec<&InteractiveFeatureDescriptor>> =
        BTreeMap::new();
    for feature in features {
        let region = effective_feature_region(feature, viewport);
        if region == SpatialRegion::Offscreen && !include_offscreen {
            continue;
        }
        grouped_raw.entry(region).or_default().push(feature);
    }

    let mut groups = Vec::new();
    for region in SpatialRegion::CANONICAL_ORDER {
        if region == SpatialRegion::Offscreen && !include_offscreen {
            continue;
        }
        let raw_features = grouped_raw.remove(&region).unwrap_or_default();
        let visual_parts = section_summaries.remove(&region).unwrap_or_default();

        if raw_features.is_empty() && visual_parts.is_empty() {
            continue;
        }

        let mut sorted_features = raw_features;
        sorted_features.sort_by(|a, b| {
            a.bounds
                .reading_order_key()
                .cmp(&b.bounds.reading_order_key())
                .then_with(|| a.node_id.cmp(&b.node_id))
        });

        let entries = sorted_features
            .into_iter()
            .map(|feature| describe_feature(feature, region, viewport))
            .collect();

        let visual_summary = if visual_parts.is_empty() {
            None
        } else {
            Some(visual_parts.join(" | "))
        };

        groups.push(RegionFeatureGroup {
            region,
            region_label: region.human_label().to_owned(),
            visual_summary,
            entries,
        });
    }

    groups
}

fn describe_feature(
    feature: &InteractiveFeatureDescriptor,
    region: SpatialRegion,
    viewport: ViewportDimensions,
) -> DescribedFeature {
    let raw_label = sanitize_single_line(&feature.label);
    let label = if raw_label.is_empty() {
        format!("Unnamed {}", feature.kind.human_label())
    } else {
        raw_label
    };
    let raw_purpose = sanitize_single_line(&feature.purpose);
    let purpose = if raw_purpose.is_empty() {
        format!("Activates the \"{label}\" {}", feature.kind.human_label())
    } else {
        raw_purpose
    };
    let position = feature.bounds.position_descriptor(viewport, region);
    let state_summary = feature.state.summarize();
    let visual_cues: Vec<String> = feature
        .visual_cues
        .iter()
        .map(|cue| sanitize_single_line(cue))
        .filter(|cue| !cue.is_empty())
        .collect();
    let shortcut_hint = feature
        .shortcut_hint
        .as_deref()
        .map(sanitize_single_line)
        .filter(|hint| !hint.is_empty());

    let mut explanation = format!(
        "\"{label}\" ({kind}) in the {position}: {purpose}.",
        kind = feature.kind.human_label()
    );
    if !visual_cues.is_empty() {
        let _ = write!(explanation, " Visual cues: {}.", visual_cues.join(", "));
    }
    if !state_summary.is_empty() {
        let _ = write!(explanation, " State: {state_summary}.");
    }
    if let Some(shortcut) = shortcut_hint.as_deref() {
        let _ = write!(explanation, " Shortcut: {shortcut}.");
    }

    DescribedFeature {
        node_id: feature.node_id,
        som_id: feature.som_id,
        kind: feature.kind,
        label,
        purpose,
        position,
        bounds: feature.bounds,
        state_summary,
        visual_cues,
        shortcut_hint,
        explanation,
    }
}

fn build_visual_overview(
    title: &str,
    viewport: ViewportDimensions,
    layout_summary: &str,
    active_modal: Option<&str>,
    sections: &[SanitizedSection],
    functional_map: &[RegionFeatureGroup],
) -> String {
    let mut parts: Vec<String> = Vec::new();

    if let Some(modal) = active_modal {
        parts.push(format!("ACTIVE MODAL OVERLAY: {modal}."));
    }

    if layout_summary.is_empty() {
        parts.push(format!(
            "Page \"{title}\" rendered in a {}x{} viewport.",
            viewport.width, viewport.height
        ));
    } else {
        parts.push(format!(
            "Page \"{title}\" ({}x{} viewport): {layout_summary}",
            viewport.width, viewport.height
        ));
    }

    let present_regions: Vec<&str> = functional_map
        .iter()
        .map(|group| group.region_label.as_str())
        .collect();
    if !present_regions.is_empty() {
        parts.push(format!("Visible regions: {}.", present_regions.join(", ")));
    }

    let styled_sections: Vec<String> = sections
        .iter()
        .filter(|section| !section.heading.is_empty() || !section.visual_style.is_empty())
        .take(5)
        .map(
            |section| match (section.heading.is_empty(), section.visual_style.is_empty()) {
                (false, false) => format!("{} ({})", section.heading, section.visual_style),
                (false, true) => section.heading.clone(),
                (true, false) => format!(
                    "{} ({})",
                    section.region.human_label(),
                    section.visual_style
                ),
                (true, true) => String::new(),
            },
        )
        .filter(|s| !s.is_empty())
        .collect();
    if !styled_sections.is_empty() {
        parts.push(format!("Visual hierarchy: {}.", styled_sections.join("; ")));
    }

    let total_controls: usize = functional_map.iter().map(|group| group.entries.len()).sum();
    parts.push(format!("Interactive controls mapped: {total_controls}."));

    parts.join(" ")
}

fn is_primary_visual_cue(cue: &str) -> bool {
    let lower = cue.to_ascii_lowercase();
    lower.contains("primary")
        || lower.contains("cta")
        || lower.contains("prominent")
        || lower.contains("accent")
        || lower.contains("submit")
        || lower.contains("highlighted")
}

fn build_primary_actions(
    raw_features: &[InteractiveFeatureDescriptor],
    functional_map: &[RegionFeatureGroup],
    has_active_modal: bool,
    include_offscreen: bool,
) -> Vec<String> {
    let mut state_by_node: BTreeMap<u64, &ControlState> = BTreeMap::new();
    for feature in raw_features {
        state_by_node.insert(feature.node_id, &feature.state);
    }

    let mut scored: Vec<(u8, usize, &DescribedFeature)> = Vec::new();
    let mut order_index = 0usize;

    for group in functional_map {
        if group.region == SpatialRegion::Offscreen && !include_offscreen {
            continue;
        }
        for entry in &group.entries {
            let state = state_by_node.get(&entry.node_id).copied();
            let enabled = state.is_none_or(|s| s.enabled);
            let focused = state.is_some_and(|s| s.focused);
            let has_primary_cue = entry.visual_cues.iter().any(|c| is_primary_visual_cue(c));

            let priority_tier = if group.region == SpatialRegion::FloatingOverlay {
                if has_primary_cue
                    || matches!(entry.kind, ControlKind::Button | ControlKind::Dialog)
                {
                    0
                } else {
                    1
                }
            } else if has_active_modal {
                // Background controls are deprioritized while an active modal is open.
                if has_primary_cue && enabled { 4 } else { 5 }
            } else if has_primary_cue && enabled {
                1
            } else if focused && enabled {
                2
            } else if enabled
                && matches!(
                    entry.kind,
                    ControlKind::SearchBox | ControlKind::Form | ControlKind::Button
                )
            {
                3
            } else {
                5
            };

            scored.push((priority_tier, order_index, entry));
            order_index += 1;
        }
    }

    scored.sort_by_key(|(tier, idx, _)| (*tier, *idx));

    scored
        .into_iter()
        .take(MAX_PRIMARY_ACTIONS)
        .map(|(_, _, entry)| {
            format!(
                "\"{}\" ({}) in {} — {}",
                entry.label,
                entry.kind.human_label(),
                entry.position,
                entry.purpose
            )
        })
        .collect()
}

fn format_node_tag(node_id: u64, som_id: Option<u32>) -> String {
    match som_id {
        Some(som) => format!("[node={node_id} / som={som}]"),
        None => format!("[node={node_id}]"),
    }
}

fn render_human(
    title: &str,
    url: &str,
    active_modal: Option<&str>,
    visual_overview: &str,
    primary_actions: &[String],
    functional_map: &[RegionFeatureGroup],
    include_coordinates: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Page: {title}");
    if !url.is_empty() {
        let _ = writeln!(out, "URL: {url}");
    }
    if let Some(modal) = active_modal {
        let _ = writeln!(out, "\nActive Modal Alert: {modal}");
    }

    let _ = writeln!(out, "\nVisual Overview\n{visual_overview}");

    if !primary_actions.is_empty() {
        let _ = writeln!(out, "\nPrimary Actions");
        for action in primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "\nWhere to Find Key Controls");
    if functional_map.is_empty() {
        let _ = writeln!(
            out,
            "No interactive controls or visual sections were detected."
        );
        return out;
    }

    for group in functional_map {
        let _ = writeln!(out, "\n## {}", group.region_label);
        if let Some(summary) = group.visual_summary.as_deref() {
            let _ = writeln!(out, "Visual layout: {summary}");
        }
        if group.entries.is_empty() {
            let _ = writeln!(out, "- No interactive controls in this region.");
            continue;
        }
        for entry in &group.entries {
            if include_coordinates {
                let _ = writeln!(
                    out,
                    "- {} {}",
                    entry.explanation,
                    entry.bounds.format_coordinates()
                );
            } else {
                let _ = writeln!(out, "- {}", entry.explanation);
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_ai_agent(
    title: &str,
    url: &str,
    viewport: ViewportDimensions,
    active_modal: Option<&str>,
    visual_overview: &str,
    primary_actions: &[String],
    functional_map: &[RegionFeatureGroup],
    include_coordinates: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "PAGE: {title} | URL: {} | VIEWPORT: {}x{}",
        if url.is_empty() { "unknown" } else { url },
        viewport.width,
        viewport.height
    );
    if let Some(modal) = active_modal {
        let _ = writeln!(out, "MODAL: {modal}");
    }
    let _ = writeln!(out, "OVERVIEW: {visual_overview}");

    if !primary_actions.is_empty() {
        let _ = writeln!(out, "PRIMARY_ACTIONS:");
        for action in primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "REGIONS:");
    if functional_map.is_empty() {
        let _ = writeln!(out, "- NONE");
        return out;
    }

    for group in functional_map {
        let _ = writeln!(out, "[{}]", group.region.agent_tag());
        if let Some(summary) = group.visual_summary.as_deref() {
            let _ = writeln!(out, "  VISUAL: {summary}");
        }
        for entry in &group.entries {
            let id_tag = format_node_tag(entry.node_id, entry.som_id);
            let coords = if include_coordinates {
                format!(" {}", entry.bounds.format_coordinates())
            } else {
                String::new()
            };
            let cues = if entry.visual_cues.is_empty() {
                String::new()
            } else {
                format!(" cues=[{}]", entry.visual_cues.join("; "))
            };
            let shortcut = match entry.shortcut_hint.as_deref() {
                Some(hint) => format!(" key={hint}"),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "  - {id_tag} {kind} \"{label}\" @ {pos}{coords} [{state}]{cues}{shortcut} -> {purpose}",
                kind = entry.kind.as_str(),
                label = entry.label,
                pos = entry.position,
                state = entry.state_summary,
                purpose = entry.purpose
            );
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_non_agentic_llm(
    title: &str,
    url: &str,
    viewport: ViewportDimensions,
    active_modal: Option<&str>,
    visual_overview: &str,
    primary_actions: &[String],
    functional_map: &[RegionFeatureGroup],
    include_coordinates: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Visual and Functional Page Narrative for \"{title}\" ({}x{} viewport)",
        viewport.width, viewport.height
    );
    if !url.is_empty() {
        let _ = writeln!(out, "Source URL (untrusted page metadata): {url}");
    }

    if let Some(modal) = active_modal {
        let _ = writeln!(
            out,
            "\nForeground Modal Context: An active modal overlay is currently blocking the page: {modal}. Controls inside this overlay take precedence over background page elements."
        );
    }

    let _ = writeln!(out, "\nOverall Visual Layout\n{visual_overview}");

    if !primary_actions.is_empty() {
        let _ = writeln!(out, "\nKey Interactive Entry Points");
        for action in primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "\nSpatial and Functional Breakdown");
    if functional_map.is_empty() {
        let _ = writeln!(
            out,
            "No visible spatial regions or interactive controls are currently mapped."
        );
        return out;
    }

    for group in functional_map {
        let _ = writeln!(out, "\nRegion: {}", group.region_label);
        if let Some(summary) = group.visual_summary.as_deref() {
            let _ = writeln!(out, "Visual appearance: {summary}");
        }
        if group.entries.is_empty() {
            let _ = writeln!(
                out,
                "Interactive features: None directly inside this region."
            );
            continue;
        }
        for entry in &group.entries {
            let id_tag = format_node_tag(entry.node_id, entry.som_id);
            let coords = if include_coordinates {
                format!(" at coordinates {}", entry.bounds.format_coordinates())
            } else {
                String::new()
            };
            let cues = if entry.visual_cues.is_empty() {
                String::new()
            } else {
                format!(" Visually styled as: {}.", entry.visual_cues.join(", "))
            };
            let shortcut = match entry.shortcut_hint.as_deref() {
                Some(hint) => format!(" Keyboard shortcut: {hint}."),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "- {id_tag} Located in the {pos}{coords}, the \"{label}\" {kind} ({state}) serves to: {purpose}.{cues}{shortcut}",
                pos = entry.position,
                label = entry.label,
                kind = entry.kind.human_label(),
                state = entry.state_summary,
                purpose = entry.purpose
            );
        }
    }

    out
}

/// Returns `true` if `ch` is a Unicode bidirectional control/override character
/// or zero-width BOM that should be stripped from untrusted page text.
const fn is_bidi_or_invisible_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Neutralizes inline chat-template or prompt-framing tokens inside untrusted
/// text so they cannot act as model control boundaries.
fn neutralize_inline_injection_tokens(text: &str) -> String {
    text.replace("<|", "< |")
        .replace("|>", "| >")
        .replace("<<SYS>>", "[sys-text]")
        .replace("<</SYS>>", "[/sys-text]")
        .replace("[INST]", "(inst)")
        .replace("[/INST]", "(/inst)")
        .replace("```", "'''")
}

/// Returns `true` when a trimmed line looks like a prompt-injection role
/// header, section delimiter, or instruction-override prefix.
fn is_prompt_delimiter_line(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let role_prefixes = [
        "system:",
        "assistant:",
        "user:",
        "developer:",
        "tool:",
        "function:",
        "### system",
        "### instruction",
        "### assistant",
        "### prompt",
        "[system]",
        "ignore previous instructions",
        "ignore all previous",
        "disregard previous",
    ];
    if role_prefixes.iter().any(|prefix| lower.starts_with(prefix)) {
        return true;
    }

    // Pure horizontal divider lines (---, ===, ***) can spoof prompt section breaks.
    trimmed.len() >= 3
        && (trimmed.chars().all(|c| c == '-')
            || trimmed.chars().all(|c| c == '=')
            || trimmed.chars().all(|c| c == '*'))
}

/// Sanitizes untrusted multi-line page text by stripping ASCII/Unicode control
/// characters and bidi overrides, and neutralizing prompt-injection delimiter
/// lines.
#[must_use]
pub fn sanitize_multiline(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut cleaned_lines: Vec<String> = Vec::new();

    for raw_line in normalized.split('\n') {
        let mut line = String::with_capacity(raw_line.len());
        for ch in raw_line.chars() {
            if is_bidi_or_invisible_override(ch) {
                continue;
            }
            if ch == '\t' {
                line.push(' ');
            } else if ch.is_control() {
                continue;
            } else {
                line.push(ch);
            }
        }
        let neutralized = neutralize_inline_injection_tokens(&line);
        let collapsed = collapse_spaces(&neutralized);
        if collapsed.is_empty() {
            continue;
        }
        if is_prompt_delimiter_line(&collapsed) {
            cleaned_lines.push(format!("[page-text] {collapsed}"));
        } else {
            cleaned_lines.push(collapsed);
        }
    }

    cleaned_lines.join(" ")
}

/// Sanitizes untrusted single-line page text (labels, headings, URLs, cues) by
/// stripping control characters and bidi overrides, collapsing whitespace, and
/// neutralizing prompt-injection markers.
#[must_use]
pub fn sanitize_single_line(raw: &str) -> String {
    sanitize_multiline(raw)
}

fn collapse_spaces(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut prev_space = false;
    for ch in text.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Deterministically truncates `text` to at most `max_bytes` UTF-8 bytes while
/// preserving valid UTF-8 character boundaries.
#[must_use]
pub fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }

    if max_bytes == 0 {
        return (String::new(), true);
    }

    if max_bytes > TRUNCATION_SUFFIX.len() {
        let content_budget = max_bytes - TRUNCATION_SUFFIX.len();
        let cut = floor_char_boundary(text, content_budget);
        let mut out = String::with_capacity(cut + TRUNCATION_SUFFIX.len());
        out.push_str(&text[..cut]);
        out.push_str(TRUNCATION_SUFFIX);
        (out, true)
    } else {
        let cut = floor_char_boundary(text, max_bytes);
        (text[..cut].to_owned(), true)
    }
}

fn floor_char_boundary(text: &str, mut index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    index
}
