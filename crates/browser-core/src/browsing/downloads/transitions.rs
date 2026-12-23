use std::sync::PoisonError;

use super::registry::DownloadRegistry;
use super::types::{DownloadId, DownloadItem, DownloadState};
use crate::audit::{current_utc_timestamp_ms, redact_sensitive_text};
use crate::error::CoreError;

impl DownloadRegistry {
    /// Updates transfer progress for an active download.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn update_progress(
        &self,
        id: DownloadId,
        bytes_received: u64,
        total_bytes: Option<u64>,
    ) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot update progress of a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::InProgress {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Marks an active download as [`DownloadState::Completed`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn mark_completed(
        &self,
        id: DownloadId,
        total_bytes: u64,
    ) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot complete a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Completed { total_bytes };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Marks an active download as [`DownloadState::Failed`] with a redacted reason.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn mark_failed(
        &self,
        id: DownloadId,
        reason: impl Into<String>,
    ) -> Result<DownloadItem, CoreError> {
        let safe_reason = redact_sensitive_text(reason.into().trim());
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot fail a finished or canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Failed {
            reason: safe_reason,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Cancels an active download, transitioning it to [`DownloadState::Canceled`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already in a terminal state.
    pub fn cancel(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if item.state.is_terminal() {
            return Err(CoreError::InvalidTransition(
                "cannot cancel a finished or already canceled download".to_owned(),
            ));
        }

        item.state = DownloadState::Canceled;
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Pauses an active (`Pending` or `InProgress`) download, transitioning it to
    /// [`DownloadState::Paused`] while preserving received and total byte counts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is already paused or in a terminal state.
    pub fn pause(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        let (bytes_received, total_bytes) = match item.state {
            DownloadState::Pending => (0, None),
            DownloadState::InProgress {
                bytes_received,
                total_bytes,
            } => (bytes_received, total_bytes),
            DownloadState::Paused { .. } => {
                return Err(CoreError::InvalidTransition(
                    "download is already paused".to_owned(),
                ));
            }
            DownloadState::Completed { .. }
            | DownloadState::Failed { .. }
            | DownloadState::Canceled => {
                return Err(CoreError::InvalidTransition(
                    "cannot pause a finished or canceled download".to_owned(),
                ));
            }
        };

        item.state = DownloadState::Paused {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Resumes a [`DownloadState::Paused`] download, transitioning it back to
    /// [`DownloadState::InProgress`] with its preserved byte counts.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is not currently paused.
    pub fn resume(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        let DownloadState::Paused {
            bytes_received,
            total_bytes,
        } = item.state
        else {
            return Err(CoreError::InvalidTransition(
                "only paused downloads can be resumed".to_owned(),
            ));
        };

        item.state = DownloadState::InProgress {
            bytes_received,
            total_bytes,
        };
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }

    /// Retries a [`DownloadState::Failed`] or [`DownloadState::Canceled`] download,
    /// resetting it to [`DownloadState::Pending`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ConfigError`] if `id` does not exist, or
    /// [`CoreError::InvalidTransition`] if the download is not in a failed or canceled state.
    pub fn retry(&self, id: DownloadId) -> Result<DownloadItem, CoreError> {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let item = guard
            .items
            .iter_mut()
            .find(|item| item.id == id)
            .ok_or_else(|| CoreError::ConfigError(format!("download {id} not found")))?;

        if !matches!(
            item.state,
            DownloadState::Failed { .. } | DownloadState::Canceled
        ) {
            return Err(CoreError::InvalidTransition(
                "only failed or canceled downloads can be retried".to_owned(),
            ));
        }

        item.state = DownloadState::Pending;
        item.updated_at_ms = current_utc_timestamp_ms();
        Ok(item.clone())
    }
}
