use std::collections::BTreeMap;

use crate::semantic::SemanticGraph;

use super::TranslatedSegment;

#[derive(Debug, Clone)]
pub(super) struct CachedTranslation {
    pub(super) source_language: String,
    pub(super) target_language: String,
    pub(super) translated_graph: SemanticGraph,
    pub(super) segments: Vec<TranslatedSegment>,
    pub(super) translated_count: usize,
    pub(super) preserved_verbatim_count: usize,
    pub(super) last_used_tick: u64,
}

#[derive(Debug, Default)]
pub(super) struct TranslationCache {
    pub(super) capacity: usize,
    tick: u64,
    entries: BTreeMap<(u64, String), CachedTranslation>,
}

impl TranslationCache {
    pub(super) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            tick: 0,
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn get(&mut self, key: &(u64, String)) -> Option<CachedTranslation> {
        if self.capacity == 0 {
            return None;
        }
        self.tick = self.tick.saturating_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(key)?;
        entry.last_used_tick = tick;
        Some(entry.clone())
    }

    pub(super) fn insert(&mut self, key: (u64, String), mut value: CachedTranslation) {
        if self.capacity == 0 {
            return;
        }
        self.tick = self.tick.saturating_add(1);
        value.last_used_tick = self.tick;

        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            // Evict the least-recently-used entry.
            if let Some(lru_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used_tick)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }
        self.entries.insert(key, value);
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
    }
}
