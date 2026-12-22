//! Desktop profile directory resolution, CLI path validation, and persistent store bootstrap
//! helpers for `browser-app`.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
#[cfg(all(test, unix, feature = "persistence"))]
use std::thread;
#[cfg(all(test, unix, feature = "persistence"))]
use std::time::Duration;

#[cfg(feature = "desktop-profiles")]
use browser_app::DesktopTerminalRunnerConfig;
use browser_app::{BrowserApp, DEFAULT_DESKTOP_STARTUP_URL, ExperimentalTlsOptIn};
use browser_core::BrowserConfig;

pub(crate) const fn is_bidi_or_control_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

pub(crate) fn sanitize_cli_diagnostic_token(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !is_bidi_or_control_char(ch))
        .take(128)
        .collect()
}

pub(crate) fn validate_terminal_workdir_arg(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(
            "missing value for --terminal-workdir; expected an existing directory path".to_owned(),
        );
    }
    if raw.chars().any(is_bidi_or_control_char) {
        return Err(
            "invalid --terminal-workdir; control and bidirectional override characters are not permitted"
                .to_owned(),
        );
    }
    let path = PathBuf::from(raw);
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(
            "invalid --terminal-workdir; parent directory traversal ('..') is not permitted"
                .to_owned(),
        );
    }
    Ok(path)
}

pub(crate) fn validate_profile_dir_arg(raw: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err("missing value for --profile-dir; expected a directory path".to_owned());
    }
    if raw.chars().any(is_bidi_or_control_char) {
        return Err(
            "invalid --profile-dir; control and bidirectional override characters are not permitted"
                .to_owned(),
        );
    }
    let path = PathBuf::from(raw);
    validate_profile_dir_path(&path)?;
    Ok(path)
}

pub(crate) fn validate_profile_dir_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("profile directory path must not be empty".to_owned());
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("profile directory path must not contain NUL bytes".to_owned());
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(
            "invalid --profile-dir; parent directory traversal ('..') is not permitted".to_owned(),
        );
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err("invalid --profile-dir; symbolic links are not permitted".to_owned());
        }
        if !meta.is_dir() {
            return Err(format!(
                "invalid --profile-dir '{}'; path exists and is not a directory",
                path.display()
            ));
        }
    }
    Ok(())
}

/// Validates a desktop CLI bookmark migration file path (`--export-bookmarks` /
/// `--import-bookmarks`), rejecting empty strings, control/bidi characters, NUL bytes,
/// `..` parent traversal, symbolic links (on the file or any existing ancestor), and
/// unsupported file extensions.
pub(crate) fn validate_bookmark_file_path_arg(
    flag: &str,
    raw: &str,
    must_exist: bool,
) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(format!(
            "missing value for {flag}; expected an .html or .csv file path"
        ));
    }
    if raw.chars().any(is_bidi_or_control_char) {
        return Err(format!(
            "invalid {flag}; control and bidirectional override characters are not permitted"
        ));
    }
    let path = PathBuf::from(raw);
    validate_bookmark_file_path(flag, &path, must_exist)?;
    Ok(path)
}

pub(crate) fn validate_bookmark_file_path(
    flag: &str,
    path: &Path,
    must_exist: bool,
) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{flag} file path must not be empty"));
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(format!("{flag} file path must not contain NUL bytes"));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(format!(
            "invalid {flag}; parent directory traversal ('..') is not permitted"
        ));
    }
    let ext_ok = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext.eq_ignore_ascii_case("html")
                || ext.eq_ignore_ascii_case("htm")
                || ext.eq_ignore_ascii_case("csv")
        });
    if !ext_ok {
        return Err(format!(
            "invalid {flag}; expected a file path ending in .html, .htm, or .csv"
        ));
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor)
            && meta.file_type().is_symlink()
        {
            return Err(format!(
                "invalid {flag}; symbolic links in parent directories are not permitted"
            ));
        }
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("invalid {flag}; symbolic links are not permitted"));
            }
            if !meta.is_file() {
                return Err(format!(
                    "invalid {flag}; path exists and is not a regular file"
                ));
            }
        }
        Err(_) if must_exist => {
            return Err(format!(
                "invalid {flag}; file does not exist or cannot be inspected"
            ));
        }
        Err(_) => {}
    }
    Ok(())
}

/// Resolves the stable OS profile directory using Pure-Rust `std::env::var_os` rules
/// (`XDG_CONFIG_HOME`/`XDG_DATA_HOME` on Linux, `Library/Application Support` on macOS,
/// `APPDATA`/`LOCALAPPDATA` on Windows), or validates an explicit `--profile-dir` override.
pub(crate) fn resolve_profile_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        validate_profile_dir_path(path)?;
        return Ok(path.to_path_buf());
    }

    const APP_DIR_NAME: &str = "rust-browser";

    #[cfg(target_os = "macos")]
    let resolved = env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| {
            PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join(APP_DIR_NAME)
        })
        .ok_or_else(|| "unable to resolve macOS profile directory: HOME is not set".to_owned())?;

    #[cfg(target_os = "windows")]
    let resolved = env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .or_else(|| env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()))
        .map(|base| PathBuf::from(base).join(APP_DIR_NAME))
        .ok_or_else(|| {
            "unable to resolve Windows profile directory: APPDATA and LOCALAPPDATA are not set"
                .to_owned()
        })?;

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let resolved = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("XDG_DATA_HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        })
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })
        .map(|base| base.join(APP_DIR_NAME))
        .ok_or_else(|| {
            "unable to resolve Linux profile directory: XDG_CONFIG_HOME, XDG_DATA_HOME, and HOME are not set"
                .to_owned()
        })?;

    validate_profile_dir_path(&resolved)?;
    Ok(resolved)
}

pub(crate) fn apply_cli_terminal_workdir(
    app: BrowserApp,
    terminal_workdir: Option<&Path>,
) -> Result<BrowserApp, String> {
    let Some(workdir) = terminal_workdir else {
        return Ok(app);
    };

    #[cfg(feature = "desktop-profiles")]
    {
        app.with_desktop_os_terminal_runner(DesktopTerminalRunnerConfig::with_working_dir(workdir))
            .map_err(|err| {
                format!(
                    "failed to configure --terminal-workdir `{}`: {err}",
                    workdir.display()
                )
            })
    }

    #[cfg(not(feature = "desktop-profiles"))]
    {
        let _ = (app, workdir);
        Err(
            "--terminal-workdir requires the `desktop-profiles` Cargo feature; desktop OS terminal execution is disabled in this build"
                .to_owned(),
        )
    }
}

/// Resolves the initial desktop startup homepage: fresh online desktop profiles default to
/// [`DEFAULT_DESKTOP_STARTUP_URL`] (`https://www.google.com`), while `--offline` launches and
/// profiles with an existing `config.toml` preserve their configured homepage (including
/// `about:blank`).
pub(crate) fn resolve_desktop_startup_homepage(
    config: &mut BrowserConfig,
    config_file_existed: bool,
    offline: bool,
) {
    if !offline && !config_file_existed && config.default_homepage == "about:blank" {
        config.default_homepage = DEFAULT_DESKTOP_STARTUP_URL.to_owned();
    }
}

pub(crate) fn configure_http_fetcher(
    mut app: BrowserApp,
    offline: bool,
    experimental_pure_rust_tls: bool,
) -> Result<BrowserApp, String> {
    if offline || !experimental_pure_rust_tls {
        return Ok(app);
    }

    app.try_enable_experimental_pure_rust_tls(ExperimentalTlsOptIn::pure_rust_experimental())
        .map_err(|err| err.to_string())?;
    Ok(app)
}

pub(crate) fn attach_desktop_keyring(app: BrowserApp) -> Result<BrowserApp, String> {
    #[cfg(feature = "desktop-keyring")]
    {
        app.with_default_os_keyring_vault()
            .map_err(|err| format!("failed to attach desktop OS keyring vault: {err}"))
    }
    #[cfg(not(feature = "desktop-keyring"))]
    {
        Ok(app)
    }
}

#[cfg(all(test, unix, feature = "persistence"))]
pub(crate) fn configure_desktop_subsystems(
    app: BrowserApp,
    config: &BrowserConfig,
    profile_dir: Option<&Path>,
    explicit_profile_dir: bool,
) -> Result<BrowserApp, String> {
    #[cfg(not(feature = "persistence"))]
    let _ = config;

    let app = attach_desktop_keyring(app)?;

    #[cfg(feature = "persistence")]
    let app = if let Some(dir) = profile_dir {
        use browser_core::TabManager as _;

        ensure_profile_dir_private(dir)?;
        let audit_path = dir.join("audit.redb");
        let tabs_path = dir.join("tabs.redb");
        let profile_path = dir.join("profile.redb");

        let (mut wired_app, attached) = attach_redb_stores_with_retry(
            app,
            &audit_path,
            &tabs_path,
            &profile_path,
            explicit_profile_dir,
        )?;
        if attached && wired_app.tabs().list_tabs().is_empty() {
            let startup_url = config
                .navigation
                .validate_url(&config.default_homepage)
                .map_or_else(|_| "about:blank".to_owned(), |v| v.into_inner());
            if wired_app
                .open_tab_without_engine_sync(&startup_url)
                .is_err()
            {
                let _ = wired_app.open_tab_without_engine_sync("about:blank");
            }
        }
        wired_app
    } else {
        app
    };

    #[cfg(not(feature = "persistence"))]
    {
        if explicit_profile_dir {
            return Err(
                "--profile-dir requires the `persistence` Cargo feature for durable tabs.redb, audit.redb, and profile.redb storage; rebuild with `--features persistence` (or default features)"
                    .to_owned(),
            );
        }
        if profile_dir.is_some() {
            eprintln!(
                "Rust-browser warning: durable profile persistence (tabs.redb, audit.redb, profile.redb) is disabled because this build was compiled without the `persistence` feature. \
                 Rebuild with `--features persistence` (or default features) to persist tabs, audit logs, bookmarks, history, and downloads."
            );
        }
    }

    Ok(app)
}

#[cfg(all(test, unix, feature = "persistence"))]
fn ensure_profile_dir_private(dir: &Path) -> Result<(), String> {
    browser_core::secure_fs::ensure_private_dir(dir, "profile directory")
        .map_err(|err| err.to_string())
}

#[cfg(all(test, unix, feature = "persistence"))]
fn is_redb_lock_contention(err: &browser_core::CoreError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("already open")
        || msg.contains("locked")
        || msg.contains("sharing violation")
        || msg.contains("cannot access the file")
}

#[cfg(all(test, unix, feature = "persistence"))]
fn attach_redb_stores_with_retry(
    mut app: BrowserApp,
    audit_path: &Path,
    tabs_path: &Path,
    profile_path: &Path,
    explicit_profile_dir: bool,
) -> Result<(BrowserApp, bool), String> {
    if explicit_profile_dir {
        let audit_sink = browser_core::RedbAuditSink::open(audit_path).map_err(|err| {
            format!(
                "failed to open profile audit store '{}': {err}",
                audit_path.display()
            )
        })?;
        let tab_manager = browser_core::RedbTabManager::open(tabs_path, "desktop-profile")
            .map_err(|err| {
                format!(
                    "failed to open profile tab store '{}': {err}",
                    tabs_path.display()
                )
            })?;
        let profile_store = browser_core::RedbProfileStore::open(profile_path).map_err(|err| {
            format!(
                "failed to open profile browsing store '{}': {err}",
                profile_path.display()
            )
        })?;
        app = app.with_audit_sink(Box::new(audit_sink));
        app = app.with_attached_redb_tab_manager(tab_manager);
        app = app
            .with_attached_redb_profile_store(profile_store)
            .map_err(|err| {
                format!(
                    "failed to hydrate profile browsing store '{}': {err}",
                    profile_path.display()
                )
            })?;
        return Ok((app, true));
    }

    const MAX_ATTEMPTS: usize = 5;
    let mut opened_audit = None;
    for attempt in 0..MAX_ATTEMPTS {
        match browser_core::RedbAuditSink::open(audit_path) {
            Ok(audit_sink) => {
                opened_audit = Some(audit_sink);
                break;
            }
            Err(err) if is_redb_lock_contention(&err) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                eprintln!(
                    "Rust-browser notice: profile audit store '{}' is locked by another instance; continuing with in-memory stores",
                    audit_path.display()
                );
                return Ok((app, false));
            }
            Err(err) => {
                return Err(format!(
                    "failed to open profile audit store '{}': {err}",
                    audit_path.display()
                ));
            }
        }
    }
    let Some(audit_sink) = opened_audit else {
        return Ok((app, false));
    };

    let mut opened_tabs = None;
    for attempt in 0..MAX_ATTEMPTS {
        match browser_core::RedbTabManager::open(tabs_path, "desktop-profile") {
            Ok(manager) => {
                opened_tabs = Some(manager);
                break;
            }
            Err(err) if is_redb_lock_contention(&err) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                drop(audit_sink);
                eprintln!(
                    "Rust-browser notice: profile tab store '{}' is locked by another instance; continuing with in-memory stores",
                    tabs_path.display()
                );
                return Ok((app, false));
            }
            Err(err) => {
                drop(audit_sink);
                return Err(format!(
                    "failed to open profile tab store '{}': {err}",
                    tabs_path.display()
                ));
            }
        }
    }
    let Some(tab_manager) = opened_tabs else {
        drop(audit_sink);
        return Ok((app, false));
    };

    let mut opened_profile = None;
    for attempt in 0..MAX_ATTEMPTS {
        match browser_core::RedbProfileStore::open(profile_path) {
            Ok(store) => {
                opened_profile = Some(store);
                break;
            }
            Err(err) if is_redb_lock_contention(&err) => {
                if attempt + 1 < MAX_ATTEMPTS {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                drop(tab_manager);
                drop(audit_sink);
                eprintln!(
                    "Rust-browser notice: profile browsing store '{}' is locked by another instance; continuing with in-memory stores",
                    profile_path.display()
                );
                return Ok((app, false));
            }
            Err(err) => {
                drop(tab_manager);
                drop(audit_sink);
                return Err(format!(
                    "failed to open profile browsing store '{}': {err}",
                    profile_path.display()
                ));
            }
        }
    }
    let Some(profile_store) = opened_profile else {
        drop(tab_manager);
        drop(audit_sink);
        return Ok((app, false));
    };

    // Attach all three stores atomically only after every handle opened cleanly.
    app = app.with_audit_sink(Box::new(audit_sink));
    app = app.with_attached_redb_tab_manager(tab_manager);
    app = app
        .with_attached_redb_profile_store(profile_store)
        .map_err(|err| {
            format!(
                "failed to hydrate profile browsing store '{}': {err}",
                profile_path.display()
            )
        })?;
    Ok((app, true))
}
