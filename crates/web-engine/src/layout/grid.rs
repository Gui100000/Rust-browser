//! Bounded Pure-Rust CSS Grid track-list and item-placement parsers for native `taffy::Display::Grid`.

use taffy::prelude::*;
use taffy::{
    GridAutoFlow, GridPlacement, GridTemplateComponent, GridTemplateRepetition, Line,
    MaxTrackSizingFunction, MinTrackSizingFunction, RepetitionCount, TrackSizingFunction,
};

use crate::dom::{CssGridAutoFlow, CssLength, parse_css_length_with_env};

use super::taffy_engine::CalcRegistry;

/// Maximum fixed repetition count allowed in `repeat(N, ...)` to prevent DoS memory exhaustion.
pub(crate) const MAX_GRID_REPEAT_COUNT: u16 = 64;

/// Maximum total number of explicit track components parsed from a `grid-template-*` value.
pub(crate) const MAX_GRID_TEMPLATE_TRACKS: usize = 128;

/// Maximum line index magnitude accepted in `grid-column` / `grid-row` / `grid-area`.
const MAX_GRID_LINE_INDEX: i16 = 1000;

/// Maximum `span N` count accepted in `grid-column` / `grid-row` / `grid-area`.
const MAX_GRID_SPAN_COUNT: u16 = 64;

/// Maximum pixel magnitude accepted for a grid track length.
const MAX_TRACK_PX: f32 = 1_000_000.0;

/// Native Taffy grid start/end placement line pair.
pub(crate) type GridPlacementLine = Line<GridPlacement<String>>;

/// Parsed result of a `grid-template-columns` or `grid-template-rows` declaration.
#[derive(Debug, Clone)]
pub(crate) struct ParsedGridTemplate {
    /// Native Taffy track components.
    pub(crate) components: Vec<GridTemplateComponent<String>>,
    /// Whether the template contains an `auto-fit` or `auto-fill` repetition.
    pub(crate) has_auto_repeat: bool,
    /// Total explicit column/row count if the template is a uniform flexible grid (`fr`/`auto`)
    /// eligible for narrow-phone responsive collapse.
    pub(crate) uniform_flex_count: Option<usize>,
}

/// Maps [`CssGridAutoFlow`] onto native `taffy::GridAutoFlow`.
#[must_use]
pub(crate) const fn map_grid_auto_flow(flow: Option<CssGridAutoFlow>) -> GridAutoFlow {
    match flow {
        None | Some(CssGridAutoFlow::Row) => GridAutoFlow::Row,
        Some(CssGridAutoFlow::Column) => GridAutoFlow::Column,
        Some(CssGridAutoFlow::RowDense) => GridAutoFlow::RowDense,
        Some(CssGridAutoFlow::ColumnDense) => GridAutoFlow::ColumnDense,
    }
}

/// Parses a CSS `grid-template-columns` or `grid-template-rows` declaration into native Taffy
/// track sizing components with DoS bounds and panic-free validation for `auto-fit`/`auto-fill`.
#[must_use]
pub(crate) fn parse_grid_template_tracks(
    spec: &str,
    font_size_px: f32,
    calc_registry: &mut CalcRegistry,
) -> ParsedGridTemplate {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return ParsedGridTemplate {
            components: Vec::new(),
            has_auto_repeat: false,
            uniform_flex_count: None,
        };
    }

    let tokens = split_track_tokens(trimmed);
    let mut components: Vec<GridTemplateComponent<String>> = Vec::new();
    let mut has_auto_repeat = false;
    let mut all_tracks_definite = true;
    let mut all_uniform_flex = true;
    let mut total_explicit_tracks = 0usize;

    for token in tokens {
        if components.len() >= MAX_GRID_TEMPLATE_TRACKS {
            break;
        }
        // Skip bracketed named-line lists like `[header-start]`.
        if token.starts_with('[') && token.ends_with(']') {
            continue;
        }
        if token
            .as_bytes()
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"repeat("))
            && token.ends_with(')')
        {
            let inner = &token[7..token.len() - 1];
            let Some((rep, rep_definite, rep_uniform_flex, rep_count)) =
                parse_repeat_component(inner, font_size_px, calc_registry)
            else {
                continue;
            };
            let is_auto = matches!(
                rep.count,
                RepetitionCount::AutoFit | RepetitionCount::AutoFill
            );
            if is_auto {
                if has_auto_repeat {
                    // CSS Grid allows at most one auto-repetition per track list.
                    return ParsedGridTemplate {
                        components: Vec::new(),
                        has_auto_repeat: false,
                        uniform_flex_count: None,
                    };
                }
                has_auto_repeat = true;
                all_uniform_flex = false;
            } else {
                total_explicit_tracks = total_explicit_tracks.saturating_add(rep_count);
                all_uniform_flex &= rep_uniform_flex;
            }
            all_tracks_definite &= rep_definite;
            components.push(GridTemplateComponent::Repeat(rep));
        } else if let Some((track, definite, is_flex)) =
            parse_track_sizing_function(token, font_size_px, calc_registry)
        {
            all_tracks_definite &= definite;
            all_uniform_flex &= is_flex;
            total_explicit_tracks = total_explicit_tracks.saturating_add(1);
            components.push(GridTemplateComponent::Single(track));
        }
    }

    // Taffy requires every track in a template containing `auto-fit` or `auto-fill` to have at
    // least one definite min or max sizing function; otherwise Taffy unwraps `None` during layout.
    if has_auto_repeat && !all_tracks_definite {
        return ParsedGridTemplate {
            components: Vec::new(),
            has_auto_repeat: false,
            uniform_flex_count: None,
        };
    }

    let uniform_flex_count = if !has_auto_repeat && all_uniform_flex && total_explicit_tracks >= 2 {
        Some(total_explicit_tracks)
    } else {
        None
    };

    ParsedGridTemplate {
        components,
        has_auto_repeat,
        uniform_flex_count,
    }
}

fn parse_repeat_component(
    inner: &str,
    font_size_px: f32,
    calc_registry: &mut CalcRegistry,
) -> Option<(GridTemplateRepetition<String>, bool, bool, usize)> {
    let (count_str, tracks_str) = split_top_level_comma(inner)?;
    let count_trimmed = count_str.trim();
    let count = if count_trimmed.eq_ignore_ascii_case("auto-fill") {
        RepetitionCount::AutoFill
    } else if count_trimmed.eq_ignore_ascii_case("auto-fit") {
        RepetitionCount::AutoFit
    } else {
        let parsed = count_trimmed.parse::<u32>().ok()?;
        if parsed == 0 {
            return None;
        }
        let clamped = parsed.min(u32::from(MAX_GRID_REPEAT_COUNT)) as u16;
        RepetitionCount::Count(clamped)
    };

    let mut tracks = Vec::new();
    let mut all_definite = true;
    let mut all_uniform_flex = true;
    for tok in split_track_tokens(tracks_str) {
        if tracks.len() >= MAX_GRID_TEMPLATE_TRACKS {
            break;
        }
        if tok.starts_with('[') && tok.ends_with(']') {
            continue;
        }
        let (track, definite, is_flex) =
            parse_track_sizing_function(tok, font_size_px, calc_registry)?;
        all_definite &= definite;
        all_uniform_flex &= is_flex;
        tracks.push(track);
    }
    if tracks.is_empty() {
        return None;
    }

    let explicit_count = match count {
        RepetitionCount::Count(n) => (n as usize).saturating_mul(tracks.len()),
        RepetitionCount::AutoFill | RepetitionCount::AutoFit => 0,
    };

    Some((
        GridTemplateRepetition {
            count,
            tracks,
            line_names: Vec::new(),
        },
        all_definite,
        all_uniform_flex,
        explicit_count,
    ))
}

/// Parses a single `<track-size>` (`px`, `%`, `fr`, `auto`, `min-content`, `max-content`,
/// `calc(...)`, or `minmax(min, max)`).
///
/// Returns `(track, has_definite_bound, is_uniform_unit_flex)`.
fn parse_track_sizing_function(
    token: &str,
    font_size_px: f32,
    calc_registry: &mut CalcRegistry,
) -> Option<(TrackSizingFunction, bool, bool)> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"minmax("))
        && trimmed.ends_with(')')
    {
        let inner = &trimmed[7..trimmed.len() - 1];
        let (min_str, max_str) = split_top_level_comma(inner)?;
        let (min_fn, min_def) = parse_min_track(min_str.trim(), font_size_px, calc_registry)?;
        let (max_fn, max_def) = parse_max_track(max_str.trim(), font_size_px, calc_registry)?;
        return Some((
            TrackSizingFunction {
                min: min_fn,
                max: max_fn,
            },
            min_def || max_def,
            false,
        ));
    }

    if trimmed.eq_ignore_ascii_case("auto") {
        return Some((auto(), false, false));
    }
    if trimmed.eq_ignore_ascii_case("min-content") {
        return Some((min_content(), false, false));
    }
    if trimmed.eq_ignore_ascii_case("max-content") {
        return Some((max_content(), false, false));
    }
    if let Some(fr_val) = parse_fr_value(trimmed) {
        let is_unit_fr = (fr_val - 1.0).abs() < 1e-4;
        return Some((fr(fr_val), false, is_unit_fr));
    }
    if let Some(len) = parse_css_length_with_env(trimmed, font_size_px, 16.0, None) {
        let track = length_to_track(len, calc_registry);
        return Some((track, true, false));
    }
    None
}

fn parse_min_track(
    token: &str,
    font_size_px: f32,
    calc_registry: &mut CalcRegistry,
) -> Option<(MinTrackSizingFunction, bool)> {
    if token.eq_ignore_ascii_case("auto") {
        return Some((MinTrackSizingFunction::auto(), false));
    }
    if token.eq_ignore_ascii_case("min-content") {
        return Some((MinTrackSizingFunction::min_content(), false));
    }
    if token.eq_ignore_ascii_case("max-content") {
        return Some((MinTrackSizingFunction::max_content(), false));
    }
    let len = parse_css_length_with_env(token, font_size_px, 16.0, None)?;
    let min_fn = match len {
        CssLength::Px(px) => MinTrackSizingFunction::length(px.clamp(0.0, MAX_TRACK_PX)),
        CssLength::Percent(pct) => MinTrackSizingFunction::percent((pct * 0.01).max(0.0)),
        CssLength::Calc(expr) => MinTrackSizingFunction::calc(calc_registry.register(expr, true)),
    };
    Some((min_fn, true))
}

fn parse_max_track(
    token: &str,
    font_size_px: f32,
    calc_registry: &mut CalcRegistry,
) -> Option<(MaxTrackSizingFunction, bool)> {
    if token.eq_ignore_ascii_case("auto") {
        return Some((MaxTrackSizingFunction::auto(), false));
    }
    if token.eq_ignore_ascii_case("min-content") {
        return Some((MaxTrackSizingFunction::min_content(), false));
    }
    if token.eq_ignore_ascii_case("max-content") {
        return Some((MaxTrackSizingFunction::max_content(), false));
    }
    if let Some(fr_val) = parse_fr_value(token) {
        return Some((MaxTrackSizingFunction::fr(fr_val), false));
    }
    let len = parse_css_length_with_env(token, font_size_px, 16.0, None)?;
    let max_fn = match len {
        CssLength::Px(px) => MaxTrackSizingFunction::length(px.clamp(0.0, MAX_TRACK_PX)),
        CssLength::Percent(pct) => MaxTrackSizingFunction::percent((pct * 0.01).max(0.0)),
        CssLength::Calc(expr) => MaxTrackSizingFunction::calc(calc_registry.register(expr, true)),
    };
    Some((max_fn, true))
}

fn length_to_track(len: CssLength, calc_registry: &mut CalcRegistry) -> TrackSizingFunction {
    match len {
        CssLength::Px(px) => length(px.clamp(0.0, MAX_TRACK_PX)),
        CssLength::Percent(pct) => percent((pct * 0.01).max(0.0)),
        CssLength::Calc(expr) => {
            let handle = calc_registry.register(expr, true);
            TrackSizingFunction {
                min: MinTrackSizingFunction::calc(handle),
                max: MaxTrackSizingFunction::calc(handle),
            }
        }
    }
}

fn parse_fr_value(token: &str) -> Option<f32> {
    let lower = token.trim().to_ascii_lowercase();
    let num = lower.strip_suffix("fr")?.trim().parse::<f32>().ok()?;
    (num.is_finite() && num >= 0.0).then_some(num.min(1000.0))
}

/// Parses a CSS `grid-column` or `grid-row` declaration (`<start>` or `<start> / <end>`).
#[must_use]
pub(crate) fn parse_grid_placement_line(spec: &str) -> GridPlacementLine {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Line {
            start: GridPlacement::Auto,
            end: GridPlacement::Auto,
        };
    }
    if let Some((start_str, end_str)) = trimmed.split_once('/') {
        Line {
            start: parse_single_placement(start_str),
            end: parse_single_placement(end_str),
        }
    } else {
        Line {
            start: parse_single_placement(trimmed),
            end: GridPlacement::Auto,
        }
    }
}

/// Parses a CSS `grid-area` shorthand (`row-start / col-start / row-end / col-end`).
#[must_use]
pub(crate) fn parse_grid_area(spec: &str) -> Option<(GridPlacementLine, GridPlacementLine)> {
    let parts: Vec<&str> = spec.split('/').map(str::trim).collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let row_start = parse_single_placement(parts[0]);
    let col_start = parts
        .get(1)
        .map_or(GridPlacement::Auto, |s| parse_single_placement(s));
    let row_end = parts
        .get(2)
        .map_or(GridPlacement::Auto, |s| parse_single_placement(s));
    let col_end = parts
        .get(3)
        .map_or(GridPlacement::Auto, |s| parse_single_placement(s));
    Some((
        Line {
            start: row_start,
            end: row_end,
        },
        Line {
            start: col_start,
            end: col_end,
        },
    ))
}

fn parse_single_placement(raw: &str) -> GridPlacement<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        return GridPlacement::Auto;
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(first) = parts.next() else {
        return GridPlacement::Auto;
    };
    if first.eq_ignore_ascii_case("span") {
        let count = parts
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(1)
            .min(u32::from(MAX_GRID_SPAN_COUNT)) as u16;
        return GridPlacement::Span(count);
    }
    if let Ok(line_idx) = first.parse::<i32>()
        && line_idx != 0
    {
        let clamped = line_idx.clamp(
            -i32::from(MAX_GRID_LINE_INDEX),
            i32::from(MAX_GRID_LINE_INDEX),
        ) as i16;
        return line(clamped);
    }
    GridPlacement::Auto
}

/// Splits top-level whitespace-separated track tokens without splitting inside `(...)` or `[...]`.
fn split_track_tokens(input: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut start: Option<usize> = None;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth += 1;
            }
            b')' => {
                if start.is_none() {
                    start = Some(i);
                }
                paren_depth = paren_depth.saturating_sub(1);
            }
            b'[' => {
                if start.is_none() {
                    start = Some(i);
                }
                bracket_depth += 1;
            }
            b']' => {
                if start.is_none() {
                    start = Some(i);
                }
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            b if b.is_ascii_whitespace() && paren_depth == 0 && bracket_depth == 0 => {
                if let Some(s) = start.take() {
                    tokens.push(&input[s..i]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(s) = start {
        tokens.push(&input[s..]);
    }
    tokens
}

/// Splits `input` at the first comma at parenthesis depth `0`.
fn split_top_level_comma(input: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (i, &b) in input.as_bytes().iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                return Some((&input[..i], &input[i + 1..]));
            }
            _ => {}
        }
    }
    None
}
