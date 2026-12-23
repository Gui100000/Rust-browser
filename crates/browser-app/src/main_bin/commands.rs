//! Early CLI command dispatch (`--help`, `--version`, `--js-worker`, updater
//! commands) and pending-upgrade boot-check lifecycle helpers.

#[cfg(all(feature = "js", not(any(target_os = "android", target_os = "ios"))))]
use std::io;
#[cfg(feature = "updater")]
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::cli::{CLI_USAGE, CliOptions};
use crate::updater;

/// Handles CLI flags that exit immediately without initializing a browser
/// profile or consuming an updater boot attempt.
pub(crate) fn try_handle_early_cli_command(options: &CliOptions) -> Option<ExitCode> {
    if options.show_help {
        println!("{CLI_USAGE}");
        return Some(ExitCode::SUCCESS);
    }

    if options.show_version {
        println!("{}", updater::format_version_banner());
        return Some(ExitCode::SUCCESS);
    }

    if options.js_worker {
        #[cfg(all(feature = "js", not(any(target_os = "android", target_os = "ios"))))]
        {
            return Some(match web_engine::js::run_js_worker_stdio() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("Rust-browser JS worker error: {err}");
                    ExitCode::FAILURE
                }
            });
        }

        #[cfg(not(all(feature = "js", not(any(target_os = "android", target_os = "ios")))))]
        {
            eprintln!(
                "Rust-browser JS worker mode is unavailable because the `js` feature is disabled or this host target is mobile."
            );
            return Some(ExitCode::FAILURE);
        }
    }

    if options.rollback_update {
        return Some(match updater::handle_cli_rollback_command() {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Rust-browser rollback error: {err}");
                ExitCode::FAILURE
            }
        });
    }

    if options.check_update || options.apply_update {
        if options.offline {
            let flag = if options.apply_update {
                "--apply-update"
            } else {
                "--check-update"
            };
            eprintln!(
                "Rust-browser updater error: {flag} cannot run while --offline is enabled because checking or downloading updates requires network access. Re-run without --offline, or use --rollback-update for local rollback."
            );
            return Some(ExitCode::FAILURE);
        }
        return Some(
            match updater::handle_cli_update_command(
                options.apply_update,
                options.update_channel,
                options.experimental_pure_rust_tls,
            ) {
                Ok(message) => {
                    println!("{message}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("Rust-browser updater error: {err}");
                    ExitCode::FAILURE
                }
            },
        );
    }

    None
}

#[cfg(feature = "updater")]
pub(crate) fn begin_upgrade_boot_check(
    options: &CliOptions,
    current_exe: Option<&Path>,
    is_bookmark_cli: bool,
) -> Result<Option<PathBuf>, ExitCode> {
    if options.dry_run || is_bookmark_cli {
        return Ok(None);
    }

    let Some(exe_path) = current_exe else {
        return Ok(None);
    };

    match updater::begin_upgrade_boot_check(exe_path) {
        Ok(updater::UpgradeBootStatus::None) => Ok(None),
        Ok(updater::UpgradeBootStatus::PendingVerification(_)) => Ok(Some(exe_path.to_path_buf())),
        Ok(updater::UpgradeBootStatus::RolledBack {
            failed_version,
            previous_version,
            restored_profile_files,
        }) => {
            if restored_profile_files.is_empty() {
                eprintln!(
                    "Rust-browser detected a failed startup after upgrading to {failed_version} and automatically restored the previous version ({previous_version}). Please relaunch browser-app."
                );
            } else {
                let restored_list = restored_profile_files
                    .iter()
                    .map(|path| format!("'{}'", path.display()))
                    .collect::<Vec<_>>()
                    .join(", ");
                eprintln!(
                    "Rust-browser detected a failed startup after upgrading to {failed_version} and automatically restored the previous version ({previous_version}) along with pre-upgrade profile snapshots ({restored_list}). Please relaunch browser-app."
                );
            }
            Err(ExitCode::FAILURE)
        }
        Err(err) => {
            eprintln!("Rust-browser upgrade recovery error: {err}");
            Err(ExitCode::FAILURE)
        }
    }
}

#[cfg(feature = "updater")]
pub(crate) fn complete_healthy_startup(
    current_exe: Option<&Path>,
    pending_upgrade_exe: Option<&Path>,
) {
    if let Some(exe_path) = pending_upgrade_exe {
        if let Err(err) = updater::complete_upgrade_boot_check(exe_path) {
            eprintln!("Rust-browser notice: failed to clear pending-upgrade state: {err}");
        }
    } else if let Some(exe_path) = current_exe {
        updater::cleanup_stale_rollback_temp_files(exe_path);
    }
}

#[cfg(feature = "updater")]
pub(crate) fn record_migrated_backups(
    exe_path: &Path,
    backups: &[(PathBuf, PathBuf)],
    warning_prefix: &str,
) {
    if backups.is_empty() {
        return;
    }

    let records: Vec<updater::MigratedStateBackup> = backups
        .iter()
        .map(|(target_path, backup_path)| updater::MigratedStateBackup {
            target_path: target_path.clone(),
            backup_path: backup_path.clone(),
        })
        .collect();
    if let Err(err) = updater::record_migrated_state_backups(exe_path, &records) {
        eprintln!("{warning_prefix}: {err}");
    }
}
