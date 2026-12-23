use browser_core::{
    ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};

use super::model::ActionLogViewerModel;

impl ActionLogViewerModel {
    /// Toggles visibility for `segment` and returns its new enabled state.
    pub fn toggle_segment(&mut self, segment: ActionActorSegment) -> bool {
        let target = match segment {
            ActionActorSegment::Human => &mut self.show_human,
            ActionActorSegment::AiAgent => &mut self.show_ai_agent,
            ActionActorSegment::NonAgenticLlm => &mut self.show_non_agentic_llm,
        };
        *target = !*target;
        *target
    }

    /// Explicitly sets visibility for `segment`.
    pub fn set_segment_enabled(&mut self, segment: ActionActorSegment, enabled: bool) {
        match segment {
            ActionActorSegment::Human => self.show_human = enabled,
            ActionActorSegment::AiAgent => self.show_ai_agent = enabled,
            ActionActorSegment::NonAgenticLlm => self.show_non_agentic_llm = enabled,
        }
    }

    /// Returns whether `segment` is currently enabled in the viewer filter.
    #[must_use]
    pub const fn is_segment_enabled(&self, segment: ActionActorSegment) -> bool {
        match segment {
            ActionActorSegment::Human => self.show_human,
            ActionActorSegment::AiAgent => self.show_ai_agent,
            ActionActorSegment::NonAgenticLlm => self.show_non_agentic_llm,
        }
    }

    /// Updates the case-insensitive search query.
    pub fn set_search_query(&mut self, query: impl Into<String>) {
        self.search_query = query.into();
    }

    /// Toggles `severity` inside [`Self::severity_filter`] and returns whether it is now selected.
    pub fn toggle_severity(&mut self, severity: ActionSeverity) -> bool {
        if let Some(pos) = self.severity_filter.iter().position(|&s| s == severity) {
            self.severity_filter.remove(pos);
            false
        } else {
            self.severity_filter.push(severity);
            true
        }
    }

    /// Returns whether `severity` is currently selected in [`Self::severity_filter`].
    #[must_use]
    pub fn is_severity_selected(&self, severity: ActionSeverity) -> bool {
        self.severity_filter.contains(&severity)
    }

    /// Toggles `outcome` inside [`Self::outcome_filter`] and returns whether it is now selected.
    pub fn toggle_outcome(&mut self, outcome: ActionOutcome) -> bool {
        if let Some(pos) = self.outcome_filter.iter().position(|&o| o == outcome) {
            self.outcome_filter.remove(pos);
            false
        } else {
            self.outcome_filter.push(outcome);
            true
        }
    }

    /// Returns whether `outcome` is currently selected in [`Self::outcome_filter`].
    #[must_use]
    pub fn is_outcome_selected(&self, outcome: ActionOutcome) -> bool {
        self.outcome_filter.contains(&outcome)
    }

    /// Builds an [`ActionLogFilter`] representing the viewer's current segment, severity,
    /// outcome, and text filters.
    #[must_use]
    pub fn active_filter(&self) -> ActionLogFilter {
        let mut filter = ActionLogFilter::all();
        if self.show_human {
            filter = filter.with_segment(ActionActorSegment::Human);
        }
        if self.show_ai_agent {
            filter = filter.with_segment(ActionActorSegment::AiAgent);
        }
        if self.show_non_agentic_llm {
            filter = filter.with_segment(ActionActorSegment::NonAgenticLlm);
        }
        for &severity in &self.severity_filter {
            filter = filter.with_severity(severity);
        }
        for &outcome in &self.outcome_filter {
            filter = filter.with_outcome(outcome);
        }
        let trimmed = self.search_query.trim();
        if !trimmed.is_empty() {
            filter = filter.with_text_contains(trimmed);
        }
        filter
    }

    /// Returns all entries matching the current segment toggles and active filters.
    ///
    /// When all three actor segments are toggled off, returns an empty `Vec`.
    #[must_use]
    pub fn visible_entries(&self) -> Vec<&BrowserActionLogEntry> {
        if !self.show_human && !self.show_ai_agent && !self.show_non_agentic_llm {
            return Vec::new();
        }
        let filter = self.active_filter();
        self.entries
            .iter()
            .filter(|entry| filter.matches(entry))
            .collect()
    }

    /// Returns all currently stored entries belonging to `segment`.
    #[must_use]
    pub fn entries_for_segment(&self, segment: ActionActorSegment) -> Vec<&BrowserActionLogEntry> {
        self.entries
            .iter()
            .filter(|entry| entry.segment == segment)
            .collect()
    }

    /// Returns the total count of entries in `segment`.
    #[must_use]
    pub fn segment_count(&self, segment: ActionActorSegment) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.segment == segment)
            .count()
    }
}
