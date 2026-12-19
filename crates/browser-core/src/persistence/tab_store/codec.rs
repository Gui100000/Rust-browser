//! Serialization records, delta structures, and secret-redaction codecs for [`super::RedbTabManager`].

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::browsing::redact_url_query_secrets;
use crate::tab::{
    DEFAULT_MAX_TAB_HISTORY_ENTRIES, SessionId, TabHistoryEntry, TabHistorySnapshot, TabId,
    TabState, TabSummary,
};

use super::TAB_STORE_SCHEMA_VERSION;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct PersistedSessionMeta {
    #[serde(default)]
    pub(super) schema_version: u32,
    pub(super) base_session_id: String,
    pub(super) session_generation: u64,
    pub(super) session_id: SessionId,
    pub(super) next_id: u64,
    pub(super) active_tab_id: Option<TabId>,
    pub(super) max_history_per_tab: usize,
}

impl Default for PersistedSessionMeta {
    fn default() -> Self {
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            base_session_id: "default-session".to_owned(),
            session_generation: 0,
            session_id: SessionId("default-session".to_owned()),
            next_id: 1,
            active_tab_id: None,
            max_history_per_tab: DEFAULT_MAX_TAB_HISTORY_ENTRIES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct PersistedHistoryStack {
    #[serde(default)]
    pub(super) schema_version: u32,
    pub(super) entries: VecDeque<TabHistoryEntry>,
    pub(super) current_index: usize,
}

impl Default for PersistedHistoryStack {
    fn default() -> Self {
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            entries: VecDeque::new(),
            current_index: 0,
        }
    }
}

impl PersistedHistoryStack {
    pub(super) fn new(url: String, title: String) -> Self {
        let mut entries = VecDeque::with_capacity(8);
        entries.push_back(TabHistoryEntry {
            url,
            title,
            visited_at_ms: current_utc_timestamp_ms(),
        });
        Self {
            schema_version: TAB_STORE_SCHEMA_VERSION,
            entries,
            current_index: 0,
        }
    }

    pub(super) fn navigate(&mut self, url: String, max_entries: usize) {
        let cap = max_entries.max(1);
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

#[derive(Debug, Default)]
pub(super) struct TabStoreDelta {
    pub(super) meta: Option<PersistedSessionMeta>,
    pub(super) upsert_tabs: Vec<TabSummary>,
    pub(super) delete_tabs: Vec<TabId>,
    pub(super) upsert_history: Vec<(TabId, PersistedHistoryStack)>,
    pub(super) delete_history: Vec<TabId>,
}

impl TabStoreDelta {
    pub(super) fn is_empty(&self) -> bool {
        self.meta.is_none()
            && self.upsert_tabs.is_empty()
            && self.delete_tabs.is_empty()
            && self.upsert_history.is_empty()
            && self.delete_history.is_empty()
    }
}

fn redact_free_text(text: &str) -> String {
    if !text.contains("[REDACTED]") {
        return redact_sensitive_text(text);
    }
    text.split("[REDACTED]")
        .map(redact_sensitive_text)
        .collect::<Vec<_>>()
        .join("[REDACTED]")
}

fn redact_embedded_urls(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::with_capacity(text.len());
    let mut cursor = 0;

    while let Some(rel_scheme) = text[cursor..].find("://") {
        let scheme_sep = cursor + rel_scheme;
        let mut url_start = scheme_sep;
        while url_start > cursor {
            let b = bytes[url_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                url_start -= 1;
            } else {
                break;
            }
        }
        let after_scheme = scheme_sep + 3;
        let remainder = &text[after_scheme..];
        let url_end_rel = remainder
            .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ')' | '>' | ',' | ';'))
            .unwrap_or(remainder.len());
        let url_end = after_scheme + url_end_rel;

        output.push_str(&text[cursor..url_start]);
        output.push_str(&redact_url_query_secrets(&text[url_start..url_end]));
        cursor = url_end;
    }

    output.push_str(&text[cursor..]);
    output
}

fn redact_persisted_url(url: &str) -> String {
    redact_free_text(&redact_url_query_secrets(url))
}

fn redact_persisted_text(text: &str) -> String {
    redact_free_text(&redact_embedded_urls(text))
}

pub(super) fn redact_tab_summary(tab: &TabSummary) -> TabSummary {
    let mut redacted = tab.clone();
    redacted.url = redact_persisted_url(&tab.url);
    redacted.title = if tab.title == tab.url {
        redacted.url.clone()
    } else {
        redact_persisted_text(&tab.title)
    };
    if let TabState::Error(ref message) = tab.state {
        redacted.state = TabState::Error(redact_persisted_text(message));
    }
    redacted
}

pub(super) fn redact_history_stack(stack: &PersistedHistoryStack) -> PersistedHistoryStack {
    let mut redacted = stack.clone();
    for entry in &mut redacted.entries {
        let raw_url = entry.url.clone();
        entry.url = redact_persisted_url(&raw_url);
        entry.title = if entry.title == raw_url {
            entry.url.clone()
        } else {
            redact_persisted_text(&entry.title)
        };
    }
    redacted
}
