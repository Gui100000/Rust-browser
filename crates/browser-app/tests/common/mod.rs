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

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the effective profile directory that `browser-app` resolves for `config.toml`
    /// when invoked with [`Self::apply_to_command`].
    #[allow(dead_code)]
    pub fn config_dir(&self) -> PathBuf {
        #[cfg(feature = "persistence")]
        {
            self.path.clone()
        }
        #[cfg(not(feature = "persistence"))]
        {
            #[cfg(target_os = "macos")]
            {
                self.path
                    .join("Library")
                    .join("Application Support")
                    .join("rust-browser")
            }
            #[cfg(not(target_os = "macos"))]
            {
                self.path.join("rust-browser")
            }
        }
    }

    /// Configures `cmd` to use this isolated profile directory:
    /// - When `persistence` is enabled, passes `--profile-dir <path>`.
    /// - When `persistence` is disabled (`--no-default-features`), isolates default profile
    ///   resolution via `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `APPDATA` / `LOCALAPPDATA` / `HOME`
    ///   so tests remain hermetic without triggering the fail-closed `--profile-dir` guard.
    pub fn apply_to_command<'a>(
        &self,
        cmd: &'a mut std::process::Command,
    ) -> &'a mut std::process::Command {
        #[cfg(feature = "persistence")]
        {
            cmd.arg("--profile-dir").arg(&self.path)
        }
        #[cfg(not(feature = "persistence"))]
        {
            cmd.env("XDG_CONFIG_HOME", &self.path)
                .env("XDG_DATA_HOME", &self.path)
                .env("APPDATA", &self.path)
                .env("LOCALAPPDATA", &self.path)
                .env("HOME", &self.path)
        }
    }
}

impl Drop for TempProfileDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}
