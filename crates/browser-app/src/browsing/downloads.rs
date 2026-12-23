//! Download status mapping and lifecycle actions for [`BrowserApp`].

use browser_core::{
    CoreError, DownloadId, DownloadItem as CoreDownloadItem, DownloadState, LifecycleEvent, TabId,
    TabManager, TrustLevel,
};
use browser_ui::browsing::DownloadStatus as UiDownloadStatus;

use crate::BrowserApp;

const fn map_download_state_to_ui_status(state: &DownloadState) -> UiDownloadStatus {
    match state {
        DownloadState::Pending => UiDownloadStatus::InProgress {
            received_bytes: 0,
            total_bytes: None,
        },
        DownloadState::InProgress {
            bytes_received,
            total_bytes,
        } => UiDownloadStatus::InProgress {
            received_bytes: *bytes_received,
            total_bytes: *total_bytes,
        },
        DownloadState::Paused { .. } => UiDownloadStatus::Paused,
        DownloadState::Completed { .. } => UiDownloadStatus::Completed,
        DownloadState::Canceled => UiDownloadStatus::Cancelled,
        DownloadState::Failed { .. } => UiDownloadStatus::Failed {
            reason: String::new(),
        },
    }
}

pub(super) fn download_state_to_ui_status(state: &DownloadState) -> UiDownloadStatus {
    match state {
        DownloadState::Failed { reason } => UiDownloadStatus::Failed {
            reason: reason.clone(),
        },
        other => map_download_state_to_ui_status(other),
    }
}

impl BrowserApp {
    /// Removes a tracked download by [`DownloadId`] and synchronizes the Downloads drawer model.
    pub fn remove_download(&mut self, id: DownloadId) -> Option<CoreDownloadItem> {
        let removed = self.downloads.remove(id);
        if removed.is_some() {
            #[cfg(feature = "persistence")]
            if let Some(ref store) = self.profile_store {
                let _ = store.remove_download(id);
            }
            self.sync_downloads_drawer();
        }
        removed
    }

    /// Registers a download in [`Self::download_registry`] after URL validation and fail-closed
    /// filename sanitization, emits [`LifecycleEvent::OnDownload`] on the hook bus with redacted
    /// metadata, and synchronizes the Downloads drawer model.
    ///
    /// # Errors
    /// Returns [`CoreError::NavigationBlocked`] if `url` is rejected by policy, or
    /// [`CoreError::ConfigError`] if `filename` fails sanitization or capacity is zero.
    pub fn register_download(
        &mut self,
        url: impl Into<String>,
        filename: impl Into<String>,
        mime_type: Option<String>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.register(url, filename, mime_type)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        let tab_id = self.tabs.active_tab().map_or(TabId(0), |tab| tab.id);
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::OnDownload {
                tab_id,
                url: item.url.clone(),
                filename: Some(item.filename.clone()),
                trust: TrustLevel::UserDirect,
            });
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Updates transfer progress for a tracked download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn update_download_progress(
        &mut self,
        id: DownloadId,
        bytes_received: u64,
        total_bytes: Option<u64>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self
            .downloads
            .update_progress(id, bytes_received, total_bytes)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Marks a tracked download as completed and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn complete_download(
        &mut self,
        id: DownloadId,
        total_bytes: u64,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.mark_completed(id, total_bytes)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Marks a tracked download as failed with a redacted diagnostic reason and synchronizes
    /// the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn fail_download(
        &mut self,
        id: DownloadId,
        reason: impl Into<String>,
    ) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.mark_failed(id, reason)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }

    /// Cancels an active download and synchronizes the Downloads drawer.
    ///
    /// # Errors
    /// Returns [`CoreError::ConfigError`] if `id` is not found, or [`CoreError::InvalidTransition`]
    /// if the download is already in a terminal state.
    pub fn cancel_download(&mut self, id: DownloadId) -> Result<CoreDownloadItem, CoreError> {
        let item = self.downloads.cancel(id)?;
        #[cfg(feature = "persistence")]
        if let Some(ref store) = self.profile_store {
            let _ = store.put_download_item(&item);
        }
        self.sync_downloads_drawer();
        Ok(item)
    }
}
