//! Bookmark mutation actions for [`BrowserApp`].

use browser_core::{BookmarkEntry as CoreBookmarkEntry, BookmarkId, CoreError, TabManager};

use crate::BrowserApp;

impl BrowserApp {
    /// Adds or updates a validated bookmark in [`Self::bookmark_store`] and synchronizes the
    /// Bookmarks drawer model.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` violates [`browser_core::NavigationPolicy`],
    /// or [`CoreError::ConfigError`] if the store capacity is zero.
    pub fn add_bookmark(
        &mut self,
        url: impl Into<String>,
        title: impl Into<String>,
        folder: impl Into<String>,
    ) -> Result<CoreBookmarkEntry, CoreError> {
        let entry = self.bookmarks.upsert(url, title, folder)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_bookmark(&entry);
        }
        self.sync_bookmarks_drawer();
        Ok(entry)
    }

    /// Removes a bookmark by [`BookmarkId`] and synchronizes the Bookmarks drawer model.
    pub fn remove_bookmark(&mut self, id: BookmarkId) -> Option<CoreBookmarkEntry> {
        let removed = self.bookmarks.remove(id);
        if removed.is_some() {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_bookmark(id);
            }
            self.sync_bookmarks_drawer();
        }
        removed
    }

    /// Toggles bookmark state for the currently active tab's URL.
    ///
    /// Returns `Ok(Some(entry))` when a new bookmark is added, `Ok(None)` when an existing
    /// bookmark for the active tab is removed or no tab is active.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if the active tab URL is not permitted by
    /// [`browser_core::NavigationPolicy`].
    pub fn toggle_bookmark_for_active_tab(
        &mut self,
        folder: impl Into<String>,
    ) -> Result<Option<CoreBookmarkEntry>, CoreError> {
        let Some((url, title)) = self
            .tabs
            .active_tab()
            .map(|tab| (tab.url.clone(), tab.title.clone()))
        else {
            return Ok(None);
        };
        if self.bookmarks.get_by_url(&url).is_some() {
            if let Some(removed) = self.bookmarks.remove_by_url(&url) {
                #[cfg(feature = "persistence")]
                if let Some(ref store) = self.profile_store {
                    let _ = store.remove_bookmark(removed.id);
                }
                #[cfg(not(feature = "persistence"))]
                let _ = removed;
            }
            self.sync_bookmarks_drawer();
            return Ok(None);
        }
        let entry = self.bookmarks.upsert(url, title, folder)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_bookmark(&entry);
        }
        self.sync_bookmarks_drawer();
        Ok(Some(entry))
    }
}
