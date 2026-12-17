//! Automated bounding-box & visual overlap detector for DOM/layout nodes and desktop UI chrome.
//!
//! Programmatically inspects computed layout rectangles and `browser-ui` chrome widget rectangles
//! to detect unintended element-vs-element, chrome-vs-viewport, and chrome-vs-chrome overlaps,
//! reporting exact node/widget IDs, rectangles, intersection area, and viewport dimensions.

use std::collections::{BTreeMap, HashSet};

use web_engine::{AriaRole, SemanticGraph};

/// Minimum intersection area in square pixels before two boxes are flagged as overlapping.
pub const MIN_OVERLAP_AREA_PX2: f32 = 1.0;

/// Minimum fraction of the smaller box's area that must be intersected to flag an overlap.
pub const MIN_OVERLAP_RATIO: f32 = 0.01;

/// Kind of bounding-box overlap detected by the harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlapKind {
    /// Two non-ancestor, non-descendant DOM/layout elements intersect unexpectedly.
    ElementVsElement,
    /// A desktop chrome widget intersects the central web content viewport.
    ChromeVsViewport,
    /// Two distinct desktop chrome widgets intersect each other unexpectedly.
    ChromeVsChrome,
}

impl OverlapKind {
    /// Stable snake_case identifier for JSON diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElementVsElement => "element_vs_element",
            Self::ChromeVsViewport => "chrome_vs_viewport",
            Self::ChromeVsChrome => "chrome_vs_chrome",
        }
    }
}

/// Normalized bounding box for either a DOM semantic node or a desktop UI chrome widget.
#[derive(Debug, Clone, PartialEq)]
pub struct LayoutBox {
    /// Stable node or widget identifier.
    pub id: String,
    /// Human-readable text/label for diagnostic output.
    pub label: String,
    /// ARIA role or chrome widget category.
    pub role: String,
    /// Left X coordinate in pixels/points.
    pub x: f32,
    /// Top Y coordinate in pixels/points.
    pub y: f32,
    /// Width in pixels/points.
    pub width: f32,
    /// Height in pixels/points.
    pub height: f32,
    /// Optional parent node/widget ID so legitimate containment is excluded from overlap findings.
    pub parent_id: Option<String>,
    /// Whether this box represents an interactive control (button, link, input, etc.).
    pub is_interactive: bool,
}

impl LayoutBox {
    /// Constructs a [`LayoutBox`] with finite non-negative dimensions.
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        role: impl Into<String>,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            role: role.into(),
            x,
            y,
            width,
            height,
            parent_id: None,
            is_interactive: false,
        }
    }

    /// Attaches a parent ID for ancestor-descendant containment exclusion.
    pub fn with_parent(mut self, parent_id: Option<String>) -> Self {
        self.parent_id = parent_id;
        self
    }

    /// Marks whether this layout box is interactive.
    pub const fn with_interactive(mut self, interactive: bool) -> Self {
        self.is_interactive = interactive;
        self
    }

    /// Returns `[x, y, width, height]`.
    pub const fn rect(&self) -> [f32; 4] {
        [self.x, self.y, self.width, self.height]
    }

    /// Returns the area in square pixels/points.
    pub fn area(&self) -> f32 {
        if self.is_valid() {
            self.width * self.height
        } else {
            0.0
        }
    }

    /// Returns `true` when all coordinates are finite and width/height are strictly positive.
    pub fn is_valid(&self) -> bool {
        self.x.is_finite()
            && self.y.is_finite()
            && self.width.is_finite()
            && self.height.is_finite()
            && self.width > 0.0
            && self.height > 0.0
    }
}

/// Structured overlap finding emitted by the automated detector.
#[derive(Debug, Clone, PartialEq)]
pub struct OverlapFinding {
    /// Classification of the overlap.
    pub kind: OverlapKind,
    /// Identifier of the first colliding element or widget.
    pub a_id: String,
    /// Label of the first colliding element or widget.
    pub a_label: String,
    /// Identifier of the second colliding element or widget.
    pub b_id: String,
    /// Label of the second colliding element or widget.
    pub b_label: String,
    /// Bounding rectangle `[x, y, w, h]` of element A.
    pub a_rect: [f32; 4],
    /// Bounding rectangle `[x, y, w, h]` of element B.
    pub b_rect: [f32; 4],
    /// Intersection rectangle `[x, y, w, h]`.
    pub intersection_rect: [f32; 4],
    /// Intersection area in square pixels/points.
    pub intersection_area: f32,
    /// Area of the smaller of the two colliding rectangles.
    pub min_element_area: f32,
    /// Ratio `intersection_area / min_element_area`.
    pub overlap_ratio: f32,
    /// Viewport width under which the overlap was observed.
    pub viewport_width: u32,
    /// Viewport height under which the overlap was observed.
    pub viewport_height: u32,
}

/// Computes `[ix, iy, iw, ih]` and intersection area between two `[x, y, w, h]` rectangles.
pub fn rect_intersection(a: [f32; 4], b: [f32; 4]) -> Option<([f32; 4], f32)> {
    let x1 = a[0].max(b[0]);
    let y1 = a[1].max(b[1]);
    let x2 = (a[0] + a[2]).min(b[0] + b[2]);
    let y2 = (a[1] + a[3]).min(b[1] + b[3]);
    let iw = x2 - x1;
    let ih = y2 - y1;
    if iw.is_finite() && ih.is_finite() && iw > 0.0 && ih > 0.0 {
        let area = iw * ih;
        if area.is_finite() && area > 0.0 {
            return Some(([x1, y1, iw, ih], area));
        }
    }
    None
}

fn is_ancestor(
    candidate_ancestor: &str,
    node_id: &str,
    parents: &BTreeMap<String, String>,
) -> bool {
    let mut current = node_id;
    let mut visited = HashSet::new();
    while let Some(parent) = parents.get(current) {
        if parent == candidate_ancestor {
            return true;
        }
        if !visited.insert(parent.as_str()) {
            break;
        }
        current = parent.as_str();
    }
    false
}

/// Extracts all visible, positively sized [`LayoutBox`] entries from a [`SemanticGraph`] along
/// with their parent IDs so container-to-child containment is respected during overlap analysis.
pub fn extract_semantic_layout_boxes(graph: &SemanticGraph) -> Vec<LayoutBox> {
    let mut parent_map: BTreeMap<u64, u64> = BTreeMap::new();
    for node in graph.nodes.values() {
        for child in &node.children {
            parent_map.insert(child.0, node.id.0);
        }
    }

    let mut boxes = Vec::new();
    for node in graph.nodes.values() {
        if node.aria_states().hidden {
            continue;
        }
        let Some(bounds) = node.bounds else {
            continue;
        };
        if !bounds.x.is_finite()
            || !bounds.y.is_finite()
            || !bounds.width.is_finite()
            || !bounds.height.is_finite()
            || bounds.width <= 0.0
            || bounds.height <= 0.0
        {
            continue;
        }
        let interactive = matches!(
            node.role,
            AriaRole::Button
                | AriaRole::Link
                | AriaRole::TextBox
                | AriaRole::CheckBox
                | AriaRole::Radio
                | AriaRole::ComboBox
                | AriaRole::Tab
        );
        let parent_id = parent_map.get(&node.id.0).map(|pid| format!("node-{pid}"));
        let label = if node.text.trim().is_empty() {
            format!("{:?}#{}", node.role, node.id.0)
        } else {
            node.text.trim().chars().take(64).collect()
        };
        boxes.push(
            LayoutBox::new(
                format!("node-{}", node.id.0),
                label,
                format!("{:?}", node.role),
                bounds.x,
                bounds.y,
                bounds.width,
                bounds.height,
            )
            .with_parent(parent_id)
            .with_interactive(interactive),
        );
    }
    boxes
}

/// Detects unintended element-vs-element bounding-box overlaps among non-ancestor/non-descendant
/// [`LayoutBox`] entries.
pub fn detect_element_overlaps(
    boxes: &[LayoutBox],
    viewport_width: u32,
    viewport_height: u32,
) -> Vec<OverlapFinding> {
    let mut parents: BTreeMap<String, String> = BTreeMap::new();
    for item in boxes {
        if let Some(pid) = &item.parent_id {
            parents.insert(item.id.clone(), pid.clone());
        }
    }

    let mut findings = Vec::new();
    for i in 0..boxes.len() {
        let a = &boxes[i];
        if !a.is_valid() {
            continue;
        }
        for b in &boxes[(i + 1)..] {
            if !b.is_valid() {
                continue;
            }
            if a.id == b.id
                || is_ancestor(&a.id, &b.id, &parents)
                || is_ancestor(&b.id, &a.id, &parents)
            {
                continue;
            }
            let Some((intersection_rect, intersection_area)) =
                rect_intersection(a.rect(), b.rect())
            else {
                continue;
            };
            let min_element_area = a.area().min(b.area());
            if min_element_area <= 0.0 {
                continue;
            }
            let overlap_ratio = intersection_area / min_element_area;
            if intersection_area >= MIN_OVERLAP_AREA_PX2 && overlap_ratio >= MIN_OVERLAP_RATIO {
                findings.push(OverlapFinding {
                    kind: OverlapKind::ElementVsElement,
                    a_id: a.id.clone(),
                    a_label: a.label.clone(),
                    b_id: b.id.clone(),
                    b_label: b.label.clone(),
                    a_rect: a.rect(),
                    b_rect: b.rect(),
                    intersection_rect,
                    intersection_area,
                    min_element_area,
                    overlap_ratio,
                    viewport_width,
                    viewport_height,
                });
            }
        }
    }
    findings
}

/// Detects unintended overlaps between desktop chrome widgets and the central web viewport,
/// as well as between distinct sibling desktop chrome widgets.
#[allow(dead_code)]
pub fn detect_chrome_overlaps(
    chrome_widgets: &[LayoutBox],
    viewport_rect: [f32; 4],
    viewport_width: u32,
    viewport_height: u32,
) -> Vec<OverlapFinding> {
    let mut findings = Vec::new();
    let viewport_box = LayoutBox::new(
        "web_viewport",
        "Central Web Viewport",
        "Viewport",
        viewport_rect[0],
        viewport_rect[1],
        viewport_rect[2],
        viewport_rect[3],
    );

    if viewport_box.is_valid() {
        for widget in chrome_widgets {
            if !widget.is_valid() {
                continue;
            }
            if let Some((intersection_rect, intersection_area)) =
                rect_intersection(widget.rect(), viewport_box.rect())
            {
                let min_element_area = widget.area().min(viewport_box.area());
                let overlap_ratio = if min_element_area > 0.0 {
                    intersection_area / min_element_area
                } else {
                    0.0
                };
                if intersection_area >= MIN_OVERLAP_AREA_PX2 && overlap_ratio >= MIN_OVERLAP_RATIO {
                    findings.push(OverlapFinding {
                        kind: OverlapKind::ChromeVsViewport,
                        a_id: widget.id.clone(),
                        a_label: widget.label.clone(),
                        b_id: viewport_box.id.clone(),
                        b_label: viewport_box.label.clone(),
                        a_rect: widget.rect(),
                        b_rect: viewport_box.rect(),
                        intersection_rect,
                        intersection_area,
                        min_element_area,
                        overlap_ratio,
                        viewport_width,
                        viewport_height,
                    });
                }
            }
        }
    }

    for mut finding in detect_element_overlaps(chrome_widgets, viewport_width, viewport_height) {
        finding.kind = OverlapKind::ChromeVsChrome;
        findings.push(finding);
    }

    findings
}
