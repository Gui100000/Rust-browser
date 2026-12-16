//! Shared test helpers for `browser-app` integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temporary profile directory for isolated `browser-app` CLI test runs.
///
/// Ensures parallel integration tests never contend on the shared OS user profile
/// directory (`~/.config/rust-browser/` on Linux, `%APPDATA%\rust-browser\` on Windows),
/// and cleans up the directory automatically when dropped.
pub struct TempProfileDir {
    path: PathBuf,
}

impl TempProfileDir {
    pub fn new(label: &str) -> Self {
        let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "rust-browser-test-profile-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempProfileDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
