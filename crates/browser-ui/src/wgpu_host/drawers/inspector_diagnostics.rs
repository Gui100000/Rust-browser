//! Diagnostic readouts and formatting helpers for the desktop Live AI Inspector drawer.

use crate::ai_inspector::{
    AgentActivityKind, CircuitBreakerTelemetry, InspectedParticipantSummary,
};
use crate::wgpu_host::theme::ChromePalette;

/// Returns a concise plain-language label for an [`AgentActivityKind`].
#[must_use]
pub(super) const fn activity_kind_label(kind: AgentActivityKind) -> &'static str {
    match kind {
        AgentActivityKind::Navigation => "Navigation",
        AgentActivityKind::DomMutation => "DOM Mutation",
        AgentActivityKind::ToolCall => "Tool Call",
        AgentActivityKind::MultiAgentBridgeMessage => "Bridge Message",
        AgentActivityKind::CheckpointCreated => "Checkpoint",
        AgentActivityKind::DirectiveInjected => "Directive",
        AgentActivityKind::RollbackExecuted => "Rollback",
        AgentActivityKind::PausedForHuman => "Paused",
    }
}

/// Renders the read-only anti-loop circuit-breaker telemetry badge for the active tab.
pub(super) fn render_circuit_breaker_telemetry(
    ui: &mut egui::Ui,
    telemetry: &CircuitBreakerTelemetry,
    palette: &ChromePalette,
) {
    let tab_suffix = telemetry
        .tab_id
        .map_or_else(String::new, |id| format!(" (Tab {id})"));
    let limit_suffix = if telemetry.max_repeats > 0 {
        format!(" • limit {}", telemetry.max_repeats)
    } else {
        String::new()
    };
    if telemetry.tripped {
        ui.colored_label(
            palette.error_text,
            egui::RichText::new(format!(
                "Circuit Breaker: Tripped{tab_suffix}{limit_suffix}"
            ))
            .strong(),
        );
    } else {
        ui.weak(format!(
            "Circuit Breaker: Closed{tab_suffix}{limit_suffix}"
        ));
    }
}

/// Renders the most recent [`InspectedParticipantSummary`] card in the Multi-Agent Chat Controls
/// section.
pub(super) fn render_inspected_participant_card(
    ui: &mut egui::Ui,
    summary: &InspectedParticipantSummary,
) {
    ui.add_space(4.0);
    ui.group(|ui| {
        ui.strong(format!("Inspected Participant: {}", summary.participant_id));
        let role_label = summary.role.as_deref().unwrap_or("Unregistered");
        ui.label(format!(
            "Role: {role_label} | Recent messages: {}",
            summary.recent_message_count
        ));
        ui.weak(format!(
            "Banned: {} | Terminated: {} | Silenced: {}",
            if summary.is_banned { "Yes" } else { "No" },
            if summary.is_terminated { "Yes" } else { "No" },
            if summary.is_silenced { "Yes" } else { "No" },
        ));
    });
}
