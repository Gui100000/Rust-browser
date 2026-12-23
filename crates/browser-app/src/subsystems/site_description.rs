//! Functional & Visual Site Description integration for [`BrowserApp`].

use browser_ui::UiShell;
use media_describer::site_description::{
    ControlKind, ControlState, FunctionalVisualSiteDescriber, InteractiveFeatureDescriptor,
    SiteDescriptionAudience, SiteDescriptionInput, SiteDescriptionOptions, SiteDescriptionReport,
    ViewportDimensions, VisualBounds, VisualSectionDescriptor,
};
use web_engine::{AriaRole, SemanticGraph, WebEngineBackend};

use crate::BrowserApp;

const fn map_aria_role_to_control_kind(role: &AriaRole) -> Option<ControlKind> {
    match role {
        AriaRole::Button => Some(ControlKind::Button),
        AriaRole::Link => Some(ControlKind::Link),
        AriaRole::TextBox => Some(ControlKind::TextInput),
        AriaRole::CheckBox => Some(ControlKind::Checkbox),
        AriaRole::Radio => Some(ControlKind::Radio),
        AriaRole::ComboBox => Some(ControlKind::Select),
        AriaRole::Tab => Some(ControlKind::Tab),
        AriaRole::Search => Some(ControlKind::SearchBox),
        AriaRole::Form => Some(ControlKind::Form),
        AriaRole::Navigation => Some(ControlKind::Navigation),
        AriaRole::Dialog | AriaRole::Alert => Some(ControlKind::Dialog),
        _ => None,
    }
}

fn project_semantic_graph_to_site_input(
    graph: &SemanticGraph,
    viewport: ViewportDimensions,
) -> SiteDescriptionInput {
    let mut features = Vec::new();
    let mut sections = Vec::new();
    let mut active_modal = None;

    for (&node_id, node) in &graph.nodes {
        let states = node.aria_states();
        if states.hidden {
            continue;
        }
        let bounds = node.bounds.map_or_else(
            || VisualBounds::new(0.0, 0.0, viewport.width as f32, 32.0),
            |b| VisualBounds::new(b.x, b.y, b.width, b.height),
        );
        let is_overlay = matches!(node.role, AriaRole::Dialog | AriaRole::Alert);
        let region = bounds.classify_region(viewport, is_overlay);

        if is_overlay && active_modal.is_none() && !node.text.trim().is_empty() {
            active_modal = Some(node.text.clone());
        }

        if matches!(
            node.role,
            AriaRole::Main
                | AriaRole::Banner
                | AriaRole::Navigation
                | AriaRole::Region
                | AriaRole::Article
                | AriaRole::ContentInfo
                | AriaRole::Dialog
        ) {
            sections.push(VisualSectionDescriptor {
                heading: if node.text.trim().is_empty() {
                    format!("{:?}", node.role)
                } else {
                    node.text.clone()
                },
                region,
                bounds,
                summary: node.text.clone(),
                visual_style: format!("{:?}", node.role),
                feature_node_ids: node.children.iter().map(|id| id.0).collect(),
            });
        }

        if let Some(kind) = map_aria_role_to_control_kind(&node.role) {
            let label = if node.text.trim().is_empty() {
                node.attributes
                    .get("aria-label")
                    .cloned()
                    .unwrap_or_else(|| kind.human_label().to_owned())
            } else {
                node.text.clone()
            };
            features.push(InteractiveFeatureDescriptor {
                node_id: node_id.0,
                som_id: None,
                kind,
                label: label.clone(),
                purpose: format!("Interact with {} ({label})", kind.human_label()),
                bounds,
                region,
                state: ControlState {
                    enabled: !states.disabled,
                    focused: graph.focused_id == Some(node_id),
                    checked: states.checked,
                    expanded: states.expanded,
                    required: node.attributes.contains_key("required"),
                    value_preview: states.value,
                },
                visual_cues: Vec::new(),
                shortcut_hint: node.attributes.get("accesskey").cloned(),
            });
        }
    }

    SiteDescriptionInput {
        url: graph.url.clone(),
        title: graph.title.clone(),
        viewport,
        layout_summary: format!(
            "{}x{} viewport with {} section(s) and {} interactive feature(s)",
            viewport.width,
            viewport.height,
            sections.len(),
            features.len()
        ),
        sections,
        features,
        active_modal,
    }
}

impl BrowserApp {
    /// Generates a prompt-injection-sanitized functional and visual site description from a
    /// caller-supplied [`SiteDescriptionInput`] and [`SiteDescriptionOptions`].
    #[must_use]
    pub fn describe_site(
        &self,
        input: &SiteDescriptionInput,
        options: SiteDescriptionOptions,
    ) -> SiteDescriptionReport {
        FunctionalVisualSiteDescriber.describe(input, &options)
    }

    /// Projects `graph` using the active UI viewport dimensions and generates a tailored
    /// [`SiteDescriptionReport`] via [`FunctionalVisualSiteDescriber`].
    #[must_use]
    pub fn describe_semantic_graph(
        &self,
        graph: &SemanticGraph,
        options: SiteDescriptionOptions,
    ) -> SiteDescriptionReport {
        let layout = self.ui.layout();
        let viewport = ViewportDimensions::new(layout.viewport.width, layout.viewport.height);
        let input = project_semantic_graph_to_site_input(graph, viewport);
        FunctionalVisualSiteDescriber.describe(&input, &options)
    }

    /// Extracts the active [`SemanticGraph`] from [`Self::web_engine`] and generates a
    /// prompt-injection-sanitized [`SiteDescriptionReport`] tailored for `audience` (`Human`,
    /// `AiAgent`, or `NonAgenticLlm`).
    #[must_use]
    pub fn describe_current_page(
        &self,
        audience: SiteDescriptionAudience,
    ) -> SiteDescriptionReport {
        let graph = self.orchestrator.engine().extract_semantic_graph();
        self.describe_semantic_graph(&graph, SiteDescriptionOptions::for_audience(audience))
    }
}
