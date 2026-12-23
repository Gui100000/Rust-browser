//! Bounded per-tab back/forward navigation history stack.

use std::collections::VecDeque;

use crate::audit::current_utc_timestamp_ms;

use super::types::{TabHistoryEntry, TabHistorySnapshot};

#[derive(Debug, Clone)]
pub(super) struct TabHistoryStack {
    entries: VecDeque<TabHistoryEntry>,
    current_index: usize,
}

impl TabHistoryStack {
    pub(super) fn new(url: String, title: String) -> Self {
        let mut entries = VecDeque::with_capacity(8);
        entries.push_back(TabHistoryEntry {
            url,
            title,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        Self {
            entries,
            current_index: 0,
        }
    }

    pub(super) fn navigate(&mut self, url: String, max_entries: usize) {
        let cap = max_entries.max(1);
        // Clear any forward history entries beyond the current cursor.
        self.entries.truncate(self.current_index.saturating_add(1));
        self.entries.push_back(TabHistoryEntry {
            title: url.clone(),
            url,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        while self.entries.len() > cap {
            self.entries.pop_front();
        }
        self.current_index = self.entries.len().saturating_sub(1);
    }

    pub(super) fn replace_current_url(&mut self, url: String) {
        if let Some(entry) = self.entries.get_mut(self.current_index) {
            entry.url = url;
        }
    }

    pub(super) fn can_go_back(&self) -> bool {
        self.current_index > 0
    }

    pub(super) fn can_go_forward(&self) -> bool {
        self.current_index.saturating_add(1) < self.entries.len()
    }

    pub(super) fn go_back(&mut self) -> Option<String> {
        if !self.can_go_back() {
            return None;
        }
        self.current_index -= 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    pub(super) fn go_forward(&mut self) -> Option<String> {
        if !self.can_go_forward() {
            return None;
        }
        self.current_index += 1;
        self.entries
            .get(self.current_index)
            .map(|entry| entry.url.clone())
    }

    pub(super) fn snapshot(&self) -> TabHistorySnapshot {
        TabHistorySnapshot {
            entries: self.entries.iter().cloned().collect(),
            current_index: self.current_index,
            can_go_back: self.can_go_back(),
            can_go_forward: self.can_go_forward(),
        }
    }
}
