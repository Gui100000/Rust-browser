use super::*;
use crate::error::CoreError;

#[test]
fn pause_resume_and_retry_validate_transitions_and_preserve_progress() {
    let registry = DownloadRegistry::new();
    let item = registry
        .register("https://example.org/archive.tar.gz", "archive.tar.gz", None)
        .expect("register download");
    let id = item.id;

    // Cannot resume or retry while Pending.
    assert!(matches!(
        registry.resume(id),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.retry(id),
        Err(CoreError::InvalidTransition(_))
    ));

    // Update progress, then pause and verify progress is preserved.
    let _ = registry
        .update_progress(id, 512, Some(2048))
        .expect("update progress");
    let paused = registry.pause(id).expect("pause in-progress download");
    assert_eq!(
        paused.state,
        DownloadState::Paused {
            bytes_received: 512,
            total_bytes: Some(2048),
        }
    );
    assert!(!paused.state.is_terminal());

    // Cannot pause an already paused download or retry it.
    assert!(matches!(
        registry.pause(id),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.retry(id),
        Err(CoreError::InvalidTransition(_))
    ));

    // Resume restores InProgress with preserved byte counts.
    let resumed = registry.resume(id).expect("resume paused download");
    assert_eq!(
        resumed.state,
        DownloadState::InProgress {
            bytes_received: 512,
            total_bytes: Some(2048),
        }
    );

    // Fail, then retry resets to Pending.
    let _ = registry.mark_failed(id, "network reset").expect("fail");
    assert!(matches!(
        registry.pause(id),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.resume(id),
        Err(CoreError::InvalidTransition(_))
    ));
    let retried = registry.retry(id).expect("retry failed download");
    assert_eq!(retried.state, DownloadState::Pending);

    // Pause from Pending starts at 0 / None, cancel from Paused succeeds, then retry succeeds.
    let paused_pending = registry.pause(id).expect("pause pending");
    assert_eq!(
        paused_pending.state,
        DownloadState::Paused {
            bytes_received: 0,
            total_bytes: None,
        }
    );
    let canceled = registry.cancel(id).expect("cancel paused");
    assert_eq!(canceled.state, DownloadState::Canceled);
    let retried_canceled = registry.retry(id).expect("retry canceled");
    assert_eq!(retried_canceled.state, DownloadState::Pending);

    // Completed downloads cannot be paused, resumed, or retried.
    let _ = registry.mark_completed(id, 2048).expect("complete");
    assert!(matches!(
        registry.pause(id),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.resume(id),
        Err(CoreError::InvalidTransition(_))
    ));
    assert!(matches!(
        registry.retry(id),
        Err(CoreError::InvalidTransition(_))
    ));

    // Unknown download ID returns ConfigError.
    assert!(matches!(
        registry.pause(DownloadId(999)),
        Err(CoreError::ConfigError(_))
    ));
    assert!(matches!(
        registry.resume(DownloadId(999)),
        Err(CoreError::ConfigError(_))
    ));
    assert!(matches!(
        registry.retry(DownloadId(999)),
        Err(CoreError::ConfigError(_))
    ));
}

#[test]
fn download_state_paused_serde_round_trip() {
    let state = DownloadState::Paused {
        bytes_received: 1024,
        total_bytes: Some(4096),
    };
    let json = serde_json::to_string(&state).expect("serialize paused");
    assert!(json.contains("\"status\":\"paused\""));
    let decoded: DownloadState = serde_json::from_str(&json).expect("deserialize paused");
    assert_eq!(decoded, state);
}
