use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::sanitize::{sanitize_multiline, sanitize_single_line};
use crate::site_description::{
    ControlKind, ControlState, DescribedFeature, InteractiveFeatureDescriptor, RegionFeatureGroup,
    SpatialRegion, ViewportDimensions, VisualBounds, VisualSectionDescriptor,
};

/// Maximum number of entries emitted in [`crate::site_description::SiteDescriptionReport::primary_actions`].
const MAX_PRIMARY_ACTIONS: usize = 6;

#[derive(Debug, Clone)]
pub(super) struct SanitizedSection {
    heading: String,
    region: SpatialRegion,
    bounds: VisualBounds,
    summary: String,
    visual_style: String,
}

pub(super) fn sanitize_sections(sections: &[VisualSectionDescriptor]) -> Vec<SanitizedSection> {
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

pub(super) fn build_functional_map(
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

pub(super) fn build_visual_overview(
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

pub(super) fn build_primary_actions(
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
