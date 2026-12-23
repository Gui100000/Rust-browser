use std::fmt::Write as _;

use crate::site_description::{RegionFeatureGroup, ViewportDimensions};

pub(super) struct RenderContext<'a> {
    pub title: &'a str,
    pub url: &'a str,
    pub viewport: ViewportDimensions,
    pub active_modal: Option<&'a str>,
    pub visual_overview: &'a str,
    pub primary_actions: &'a [String],
    pub functional_map: &'a [RegionFeatureGroup],
    pub include_coordinates: bool,
}

fn format_node_tag(node_id: u64, som_id: Option<u32>) -> String {
    match som_id {
        Some(som) => format!("[node={node_id} / som={som}]"),
        None => format!("[node={node_id}]"),
    }
}

pub(super) fn render_human(ctx: &RenderContext<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Page: {}", ctx.title);
    if !ctx.url.is_empty() {
        let _ = writeln!(out, "URL: {}", ctx.url);
    }
    if let Some(modal) = ctx.active_modal {
        let _ = writeln!(out, "\nActive Modal Alert: {modal}");
    }

    let _ = writeln!(out, "\nVisual Overview\n{}", ctx.visual_overview);

    if !ctx.primary_actions.is_empty() {
        let _ = writeln!(out, "\nPrimary Actions");
        for action in ctx.primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "\nWhere to Find Key Controls");
    if ctx.functional_map.is_empty() {
        let _ = writeln!(
            out,
            "No interactive controls or visual sections were detected."
        );
        return out;
    }

    for group in ctx.functional_map {
        let _ = writeln!(out, "\n## {}", group.region_label);
        if let Some(summary) = group.visual_summary.as_deref() {
            let _ = writeln!(out, "Visual layout: {summary}");
        }
        if group.entries.is_empty() {
            let _ = writeln!(out, "- No interactive controls in this region.");
            continue;
        }
        for entry in &group.entries {
            if ctx.include_coordinates {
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

pub(super) fn render_ai_agent(ctx: &RenderContext<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "PAGE: {} | URL: {} | VIEWPORT: {}x{}",
        ctx.title,
        if ctx.url.is_empty() {
            "unknown"
        } else {
            ctx.url
        },
        ctx.viewport.width,
        ctx.viewport.height
    );
    if let Some(modal) = ctx.active_modal {
        let _ = writeln!(out, "MODAL: {modal}");
    }
    let _ = writeln!(out, "OVERVIEW: {}", ctx.visual_overview);

    if !ctx.primary_actions.is_empty() {
        let _ = writeln!(out, "PRIMARY_ACTIONS:");
        for action in ctx.primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "REGIONS:");
    if ctx.functional_map.is_empty() {
        let _ = writeln!(out, "- NONE");
        return out;
    }

    for group in ctx.functional_map {
        let _ = writeln!(out, "[{}]", group.region.agent_tag());
        if let Some(summary) = group.visual_summary.as_deref() {
            let _ = writeln!(out, "  VISUAL: {summary}");
        }
        for entry in &group.entries {
            let id_tag = format_node_tag(entry.node_id, entry.som_id);
            let coords = if ctx.include_coordinates {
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

pub(super) fn render_non_agentic_llm(ctx: &RenderContext<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Visual and Functional Page Narrative for \"{}\" ({}x{} viewport)",
        ctx.title, ctx.viewport.width, ctx.viewport.height
    );
    if !ctx.url.is_empty() {
        let _ = writeln!(out, "Source URL (untrusted page metadata): {}", ctx.url);
    }

    if let Some(modal) = ctx.active_modal {
        let _ = writeln!(
            out,
            "\nForeground Modal Context: An active modal overlay is currently blocking the page: {modal}. Controls inside this overlay take precedence over background page elements."
        );
    }

    let _ = writeln!(out, "\nOverall Visual Layout\n{}", ctx.visual_overview);

    if !ctx.primary_actions.is_empty() {
        let _ = writeln!(out, "\nKey Interactive Entry Points");
        for action in ctx.primary_actions {
            let _ = writeln!(out, "- {action}");
        }
    }

    let _ = writeln!(out, "\nSpatial and Functional Breakdown");
    if ctx.functional_map.is_empty() {
        let _ = writeln!(
            out,
            "No visible spatial regions or interactive controls are currently mapped."
        );
        return out;
    }

    for group in ctx.functional_map {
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
            let coords = if ctx.include_coordinates {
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
