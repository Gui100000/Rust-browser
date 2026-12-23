//! Browsing history mutation actions for [`BrowserApp`].

use browser_core::HistoryEntryId;

use crate::BrowserApp;

impl BrowserApp {
    /// Removes a single browsing history visit by [`HistoryEntryId`] and synchronizes the
    /// History drawer model.
    pub fn remove_history_entry(&mut self, id: HistoryEntryId) -> bool {
        let removed = self.browsing_history.delete_entry(id);
        if removed {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_history_entry(id);
            }
            self.sync_history_drawer();
        }
        removed
    }

    /// Clears all visits from [`Self::browsing_history_store`] and synchronizes the History
    /// drawer model.
    pub fn clear_browsing_history(&mut self) -> usize {
        let removed = self.browsing_history.clear();
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.clear_history();
        }
        self.sync_history_drawer();
        removed
    }
}
