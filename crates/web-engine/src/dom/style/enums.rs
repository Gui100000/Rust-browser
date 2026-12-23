use serde::{Deserialize, Serialize};

/// CSS `white-space` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssWhiteSpace {
    /// Collapse whitespace sequences and wrap lines normally (`normal`).
    #[default]
    Normal,
    /// Collapse whitespace sequences without wrapping lines (`nowrap`).
    Nowrap,
    /// Preserve whitespace and line breaks literally without wrapping (`pre`).
    Pre,
    /// Preserve whitespace and line breaks while allowing line wrapping (`pre-wrap`).
    PreWrap,
    /// Collapse horizontal spaces while preserving explicit line breaks (`pre-line`).
    PreLine,
    /// Preserve all whitespace and allow line breaks after any space (`break-spaces`).
    BreakSpaces,
}

impl CssWhiteSpace {
    /// Returns `true` if this `white-space` mode preserves leading/trailing spaces and indentation.
    #[must_use]
    pub const fn preserves_indentation(self) -> bool {
        matches!(self, Self::Pre | Self::PreWrap | Self::BreakSpaces)
    }

    /// Parses a CSS `white-space` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "normal" => Some(Self::Normal),
            "nowrap" => Some(Self::Nowrap),
            "pre" => Some(Self::Pre),
            "pre-wrap" => Some(Self::PreWrap),
            "pre-line" => Some(Self::PreLine),
            "break-spaces" => Some(Self::BreakSpaces),
            _ => None,
        }
    }
}

/// CSS `display` computed value (subset relevant to layout & semantic visibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssDisplay {
    /// Block-level box (`block`, `list-item`, `table`, etc.).
    #[default]
    Block,
    /// Inline box (`inline`).
    Inline,
    /// Inline-level block container (`inline-block`).
    InlineBlock,
    /// Flexible box container (`flex`, `inline-flex`).
    Flex,
    /// CSS Grid container (`grid`, `inline-grid`).
    Grid,
    /// Element and subtree are omitted from layout and semantic trees (`none`).
    None,
}

impl CssDisplay {
    /// Parses a CSS `display` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "block" | "list-item" | "table" | "table-row" | "table-cell" => Some(Self::Block),
            "inline" => Some(Self::Inline),
            "inline-block" => Some(Self::InlineBlock),
            "flex" | "inline-flex" => Some(Self::Flex),
            "grid" | "inline-grid" => Some(Self::Grid),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// CSS `position` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssPosition {
    /// Normal document flow (`static`).
    #[default]
    Static,
    /// Positioned relative to normal flow (`relative`), establishing a containing block for
    /// absolutely positioned descendants.
    Relative,
    /// Removed from normal flow and positioned relative to nearest positioned ancestor (`absolute`).
    Absolute,
    /// Removed from normal flow and positioned relative to the viewport (`fixed`).
    Fixed,
    /// Hybrid relative/fixed positioning (`sticky`).
    Sticky,
}

impl CssPosition {
    /// Parses a CSS `position` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "static" => Some(Self::Static),
            "relative" => Some(Self::Relative),
            "absolute" => Some(Self::Absolute),
            "fixed" => Some(Self::Fixed),
            "sticky" => Some(Self::Sticky),
            _ => None,
        }
    }
}

/// CSS `text-align` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssTextAlign {
    /// Align inline content to the left/start edge (`left` or `start`).
    #[default]
    Left,
    /// Center inline content horizontally (`center`).
    Center,
    /// Align inline content to the right/end edge (`right` or `end`).
    Right,
}

impl CssTextAlign {
    /// Parses a CSS `text-align` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "left" | "start" => Some(Self::Left),
            "center" => Some(Self::Center),
            "right" | "end" => Some(Self::Right),
            _ => None,
        }
    }
}

/// CSS `grid-auto-flow` computed value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CssGridAutoFlow {
    /// Place items by filling each row in turn (`row`).
    #[default]
    Row,
    /// Place items by filling each column in turn (`column`).
    Column,
    /// Fill rows using dense packing (`row dense` or `dense`).
    RowDense,
    /// Fill columns using dense packing (`column dense`).
    ColumnDense,
}

impl CssGridAutoFlow {
    /// Parses a CSS `grid-auto-flow` property value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let mut is_column = false;
        let mut is_row = false;
        let mut is_dense = false;
        let mut count = 0usize;
        for token in value.split_ascii_whitespace() {
            count += 1;
            if token.eq_ignore_ascii_case("row") {
                if is_row || is_column {
                    return None;
                }
                is_row = true;
            } else if token.eq_ignore_ascii_case("column") {
                if is_row || is_column {
                    return None;
                }
                is_column = true;
            } else if token.eq_ignore_ascii_case("dense") {
                if is_dense {
                    return None;
                }
                is_dense = true;
            } else {
                return None;
            }
        }
        if count == 0 {
            return None;
        }
        Some(match (is_column, is_dense) {
            (false, false) => Self::Row,
            (true, false) => Self::Column,
            (false, true) => Self::RowDense,
            (true, true) => Self::ColumnDense,
        })
    }
}
