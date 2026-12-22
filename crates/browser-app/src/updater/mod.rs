//! Desktop CLI version reporting, Pure-Rust signed update verification, and staged atomic
//! binary replacement with rollback.

use std::fmt;
use std::str::FromStr;

#[cfg(all(feature = "updater", feature = "net"))]
use browser_core::{UpdateChannel, UpdateCheckOutcome};

mod gzip;
mod remote;
mod rollback;
mod swap;
#[cfg(test)]
mod tests;

#[cfg(all(feature = "updater", feature = "net", test))]
pub use remote::{
    UPDATER_MAX_BODY_BYTES, UPDATER_READ_TIMEOUT, apply_remote_update_with_fetcher,
    check_remote_update_with_fetcher, default_manifest_urls,
};
#[cfg(all(feature = "updater", feature = "net"))]
pub use remote::{apply_remote_update, check_remote_update};
#[cfg(all(feature = "updater", feature = "net", test))]
pub(crate) use remote::{
    build_updater_http_fetcher, download_verified_artifact_with_fetcher, updater_http_limits,
    updater_manifest_http_limits, updater_signature_http_limits,
};
#[cfg(any(feature = "updater", test))]
pub use rollback::cleanup_stale_rollback_temp_files;
#[cfg(feature = "updater")]
pub use rollback::{
    MigratedStateBackup, UpgradeBootStatus, begin_upgrade_boot_check, complete_upgrade_boot_check,
    record_migrated_state_backups, rollback_update_at,
};
#[cfg(all(feature = "updater", test))]
pub use rollback::{PendingUpgradeMarker, pending_upgrade_marker_path, rollback_manifest_path};
#[cfg(test)]
pub use rollback::{rollback_backup_path, rollback_binary_swap};
#[cfg(all(feature = "updater", test))]
pub use swap::stage_and_swap_binary;

/// Crate semantic version compiled into this `browser-app` binary.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Update release channel parsed from `--update-channel <stable|prerelease>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CliUpdateChannel {
    /// Production stable release channel.
    #[default]
    Stable,
    /// Pre-release channel.
    Prerelease,
}

impl CliUpdateChannel {
    /// Returns the canonical lowercase channel label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Prerelease => "prerelease",
        }
    }

    /// Converts to [`browser_core::UpdateChannel`] when the `updater` and `net` features are active.
    #[cfg(all(feature = "updater", feature = "net"))]
    #[must_use]
    pub const fn to_core_channel(self) -> UpdateChannel {
        match self {
            Self::Stable => UpdateChannel::Stable,
            Self::Prerelease => UpdateChannel::Prerelease,
        }
    }
}

impl fmt::Display for CliUpdateChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CliUpdateChannel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stable" => Ok(Self::Stable),
            "prerelease" => Ok(Self::Prerelease),
            other => Err(format!(
                "invalid value '{other}' for --update-channel; expected 'stable' or 'prerelease'"
            )),
        }
    }
}

/// Returns the Rust target triple for this compiled binary.
#[must_use]
pub const fn current_target_triple() -> &'static str {
    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "macos"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "windows"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_arch = "aarch64", target_os = "android"))]
    {
        "aarch64-linux-android"
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_os = "linux"),
        all(target_arch = "aarch64", target_os = "linux"),
        all(target_arch = "x86_64", target_os = "macos"),
        all(target_arch = "aarch64", target_os = "macos"),
        all(target_arch = "x86_64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "windows"),
        all(target_arch = "aarch64", target_os = "android"),
    )))]
    {
        "unknown-target"
    }
}

/// Formats the plain-language `--version` / `-V` output line.
#[must_use]
pub fn format_version_banner() -> String {
    format!("browser-app {} ({})", APP_VERSION, current_target_triple())
}

/// Entrypoint for `--rollback-update` CLI command.
pub fn handle_cli_rollback_command() -> Result<String, String> {
    #[cfg(feature = "updater")]
    {
        let current_exe = std::env::current_exe()
            .map_err(|err| format!("failed to resolve current executable path: {err}"))?;
        rollback_update_at(&current_exe)
    }

    #[cfg(not(feature = "updater"))]
    {
        Err(
            "--rollback-update requires the `updater` Cargo feature; rebuild with: cargo build -p browser-app --features \"updater,net\""
                .to_owned(),
        )
    }
}

/// Entrypoint for `--check-update` and `--apply-update` CLI commands.
pub fn handle_cli_update_command(
    apply: bool,
    channel: CliUpdateChannel,
    experimental_tls_opt_in: bool,
) -> Result<String, String> {
    #[cfg(all(feature = "updater", feature = "net"))]
    {
        if apply {
            apply_remote_update(channel, experimental_tls_opt_in)
        } else {
            match check_remote_update(channel, experimental_tls_opt_in)? {
                UpdateCheckOutcome::UpToDate {
                    current_version,
                    key_id,
                } => Ok(format!(
                    "browser-app {current_version} is up to date (channel={channel}, verified_key={key_id})"
                )),
                UpdateCheckOutcome::UpdateAvailable(update) => Ok(format!(
                    "update available: browser-app {} -> {} (channel={}, target={}, size={} bytes, verified_key={})",
                    APP_VERSION,
                    update.version,
                    update.channel,
                    update.artifact.target,
                    update.artifact.size_bytes,
                    update.key_id
                )),
            }
        }
    }

    #[cfg(not(all(feature = "updater", feature = "net")))]
    {
        let flag = if apply {
            "--apply-update"
        } else {
            "--check-update"
        };
        let _ = (channel, experimental_tls_opt_in);
        Err(format!(
            "{flag} requires both the `updater` and `net` Cargo features; rebuild with: cargo build -p browser-app --features \"updater,net\""
        ))
    }
}
