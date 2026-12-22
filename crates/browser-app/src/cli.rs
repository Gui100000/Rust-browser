//! Desktop CLI argument parsing, usage copy, and diagnostic sanitization for `browser-app`.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use agent_mcp::JsonRpcFraming;
use browser_app::{
    BrowserApp, normalize_cli_startup_url, parse_loopback_socket_addr, parse_mcp_framing,
    parse_remote_debugging_port, parse_transport_trust_ceiling,
};
use browser_core::{ExecutionMode, TrustLevel};
use browser_migrator::MAX_PORTABLE_BUNDLE_BYTES;

pub(crate) use crate::profile_bootstrap::sanitize_cli_diagnostic_token;
use crate::profile_bootstrap::{
    validate_bookmark_file_path, validate_bookmark_file_path_arg, validate_profile_dir_arg,
    validate_terminal_workdir_arg,
};
use crate::updater::CliUpdateChannel;

pub(crate) const CLI_USAGE: &str = "\
Usage: browser-app [OPTIONS] [--] [URL...]

Options:
  --gui                              Launch in desktop GUI mode (default; requires --features gui-wgpu)
  --headless                         Launch in Headless Grounding mode
  --offline                          Disable live HTTP/HTTPS fetching and use offline fallback pages
  --experimental-pure-rust-tls       Opt into experimental Pure-Rust TLS (rustls-rustcrypto) on non-production builds (requires net)
  --dry-run                          Initialize BrowserApp without entering GUI or transport server loops
  --url <URL>                        Open a startup URL on launch (repeatable; also accepts positional [URL...])
  --profile-dir <PATH>               Use a custom profile directory for config.toml, tabs.redb, audit.redb, and profile.redb (requires persistence)
  --mcp-stdio                        Serve MCP 2026-07-28 JSON-RPC 2.0 over stdin/stdout (combinable with --gui, --mcp-http, and --remote-debugging-port)
  --mcp-framing <MODE>               Wire framing for --mcp-stdio: auto (default), ndjson, content-length
  --mcp-http <ADDR>                  Serve loopback Streamable-HTTP MCP 2026-07-28 on <ADDR> (e.g. 127.0.0.1:8787; bearer auth via RUST_BROWSER_LAUNCH_SECRET or auto-generated token file)
  --remote-debugging-port <PORT>     Serve loopback CDP discovery & WebSocket on 127.0.0.1:<PORT> (1..=65535; bearer auth via RUST_BROWSER_LAUNCH_SECRET or auto-generated token file)
  --transport-trust-ceiling <LEVEL>  Opt-in wire transport trust ceiling: untrusted (default), external, user-direct
  --js-worker                        Run the isolated Pure-Rust boa_engine JS worker loop over stdin/stdout
  --terminal-workdir <PATH>          Opt-in desktop HITL terminal allowlisted working directory (requires desktop-profiles)
  --export-bookmarks <PATH>          Export bookmarks from the active profile to a Netscape .html or RFC 4180 .csv file and exit
  --import-bookmarks <PATH>          Import bookmarks from a Netscape .html or RFC 4180 .csv file into the active profile and exit
  --check-update                     Check for a signed update manifest on the selected channel (requires updater,net)
  --apply-update                     Download, verify, stage, and atomically apply a signed desktop update (requires updater,net)
  --rollback-update                  Restore the previous desktop binary backup (<exe>.old) and clear any pending-upgrade marker
  --update-channel <CHANNEL>         Release channel for updates: stable (default) or prerelease
  -V, --version                      Print version and target triple and exit
  -h, --help                         Print this help message and exit";

/// Parsed CLI options for the desktop `browser-app` binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CliOptions {
    pub(crate) mode: ExecutionMode,
    pub(crate) mode_explicit: bool,
    pub(crate) offline: bool,
    pub(crate) experimental_pure_rust_tls: bool,
    pub(crate) dry_run: bool,
    pub(crate) show_help: bool,
    pub(crate) show_version: bool,
    pub(crate) check_update: bool,
    pub(crate) apply_update: bool,
    pub(crate) rollback_update: bool,
    pub(crate) update_channel: CliUpdateChannel,
    pub(crate) profile_dir: Option<PathBuf>,
    pub(crate) mcp_stdio: bool,
    pub(crate) mcp_framing: JsonRpcFraming,
    pub(crate) mcp_http: Option<SocketAddr>,
    pub(crate) remote_debugging_port: Option<u16>,
    pub(crate) transport_trust_ceiling: Option<TrustLevel>,
    pub(crate) js_worker: bool,
    pub(crate) terminal_workdir: Option<PathBuf>,
    pub(crate) export_bookmarks: Option<PathBuf>,
    pub(crate) import_bookmarks: Option<PathBuf>,
    pub(crate) startup_urls: Vec<String>,
}

fn parse_startup_url_arg(raw: &str, from_flag: bool) -> Result<String, String> {
    if from_flag && raw.trim().is_empty() {
        return Err(
            "missing value for --url; expected a URL such as https://example.com".to_owned(),
        );
    }
    normalize_cli_startup_url(raw).map_err(|reason| {
        let safe_arg = sanitize_cli_diagnostic_token(raw);
        if from_flag {
            format!(
                "invalid --url '{safe_arg}': {reason}; run with --help to see supported options"
            )
        } else {
            format!(
                "unexpected argument '{safe_arg}': {reason}; run with --help to see supported options"
            )
        }
    })
}

impl CliOptions {
    pub(crate) fn from_args<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut mode = ExecutionMode::Gui;
        let mut mode_explicit = false;
        let mut offline = false;
        let mut experimental_pure_rust_tls = false;
        let mut dry_run = false;
        let mut show_help = false;
        let mut show_version = false;
        let mut check_update = false;
        let mut apply_update = false;
        let mut rollback_update = false;
        let mut update_channel = CliUpdateChannel::Stable;
        let mut profile_dir: Option<PathBuf> = None;
        let mut mcp_stdio = false;
        let mut mcp_framing = JsonRpcFraming::AutoDetect;
        let mut mcp_http: Option<SocketAddr> = None;
        let mut remote_debugging_port: Option<u16> = None;
        let mut transport_trust_ceiling: Option<TrustLevel> = None;
        let mut js_worker = false;
        let mut terminal_workdir: Option<PathBuf> = None;
        let mut export_bookmarks: Option<PathBuf> = None;
        let mut import_bookmarks: Option<PathBuf> = None;
        let mut startup_urls: Vec<String> = Vec::new();
        let mut positional_only = false;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let text = arg.as_ref();
            if positional_only {
                startup_urls.push(parse_startup_url_arg(text, false)?);
                continue;
            }
            if text == "--" {
                positional_only = true;
                continue;
            }
            if let Some(value) = text.strip_prefix("--url=") {
                startup_urls.push(parse_startup_url_arg(value, true)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--mcp-framing=") {
                mcp_framing = parse_mcp_framing(value)?;
                continue;
            }
            if let Some(value) = text.strip_prefix("--mcp-http=") {
                mcp_http = Some(parse_loopback_socket_addr(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--remote-debugging-port=") {
                remote_debugging_port = Some(parse_remote_debugging_port(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--transport-trust-ceiling=") {
                transport_trust_ceiling = Some(parse_transport_trust_ceiling(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--terminal-workdir=") {
                terminal_workdir = Some(validate_terminal_workdir_arg(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--export-bookmarks=") {
                export_bookmarks = Some(validate_bookmark_file_path_arg(
                    "--export-bookmarks",
                    value,
                    false,
                )?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--import-bookmarks=") {
                import_bookmarks = Some(validate_bookmark_file_path_arg(
                    "--import-bookmarks",
                    value,
                    true,
                )?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--profile-dir=") {
                profile_dir = Some(validate_profile_dir_arg(value)?);
                continue;
            }
            if let Some(value) = text.strip_prefix("--update-channel=") {
                update_channel = value.parse::<CliUpdateChannel>()?;
                continue;
            }
            match text {
                "--gui" => {
                    mode = ExecutionMode::Gui;
                    mode_explicit = true;
                }
                "--headless" => {
                    mode = ExecutionMode::Headless;
                    mode_explicit = true;
                }
                "--offline" => offline = true,
                "--experimental-pure-rust-tls" => experimental_pure_rust_tls = true,
                "--dry-run" => dry_run = true,
                "--help" | "-h" => show_help = true,
                "--version" | "-V" => show_version = true,
                "--check-update" => check_update = true,
                "--apply-update" => apply_update = true,
                "--rollback-update" => rollback_update = true,
                "--mcp-stdio" => mcp_stdio = true,
                "--js-worker" => js_worker = true,
                "--url" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --url; expected a URL such as https://example.com"
                                .to_owned(),
                        );
                    };
                    startup_urls.push(parse_startup_url_arg(next.as_ref(), true)?);
                }
                "--profile-dir" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --profile-dir; expected a directory path".to_owned()
                        );
                    };
                    profile_dir = Some(validate_profile_dir_arg(next.as_ref())?);
                }
                "--update-channel" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --update-channel; expected 'stable' or 'prerelease'"
                                .to_owned(),
                        );
                    };
                    update_channel = next.as_ref().parse::<CliUpdateChannel>()?;
                }
                "--mcp-framing" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --mcp-framing; expected one of: auto, ndjson, content-length"
                                .to_owned(),
                        );
                    };
                    mcp_framing = parse_mcp_framing(next.as_ref())?;
                }
                "--mcp-http" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --mcp-http; expected a loopback address such as 127.0.0.1:8787"
                                .to_owned(),
                        );
                    };
                    mcp_http = Some(parse_loopback_socket_addr(next.as_ref())?);
                }
                "--remote-debugging-port" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --remote-debugging-port; expected a TCP port in 1..=65535"
                                .to_owned(),
                        );
                    };
                    remote_debugging_port = Some(parse_remote_debugging_port(next.as_ref())?);
                }
                "--transport-trust-ceiling" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --transport-trust-ceiling; expected one of: untrusted, external, user-direct"
                                .to_owned(),
                        );
                    };
                    transport_trust_ceiling = Some(parse_transport_trust_ceiling(next.as_ref())?);
                }
                "--terminal-workdir" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --terminal-workdir; expected an existing directory path"
                                .to_owned(),
                        );
                    };
                    terminal_workdir = Some(validate_terminal_workdir_arg(next.as_ref())?);
                }
                "--export-bookmarks" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --export-bookmarks; expected an .html or .csv file path"
                                .to_owned(),
                        );
                    };
                    export_bookmarks = Some(validate_bookmark_file_path_arg(
                        "--export-bookmarks",
                        next.as_ref(),
                        false,
                    )?);
                }
                "--import-bookmarks" => {
                    let Some(next) = iter.next() else {
                        return Err(
                            "missing value for --import-bookmarks; expected an .html or .csv file path"
                                .to_owned(),
                        );
                    };
                    import_bookmarks = Some(validate_bookmark_file_path_arg(
                        "--import-bookmarks",
                        next.as_ref(),
                        true,
                    )?);
                }
                unexpected if unexpected.starts_with('-') => {
                    let safe_arg = sanitize_cli_diagnostic_token(unexpected);
                    return Err(format!(
                        "unexpected option '{safe_arg}'; run with --help to see supported options"
                    ));
                }
                positional => {
                    startup_urls.push(parse_startup_url_arg(positional, false)?);
                }
            }
        }

        if offline && experimental_pure_rust_tls {
            return Err(
                "--experimental-pure-rust-tls cannot be combined with --offline; choose either offline mode or explicit experimental TLS opt-in on a non-production build"
                    .to_owned(),
            );
        }

        if js_worker
            && (mcp_stdio
                || mcp_http.is_some()
                || remote_debugging_port.is_some()
                || export_bookmarks.is_some()
                || import_bookmarks.is_some())
        {
            return Err(
                "--js-worker cannot be combined with transport or bookmark migration flags"
                    .to_owned(),
            );
        }

        if !mode_explicit && (mcp_stdio || mcp_http.is_some() || remote_debugging_port.is_some()) {
            mode = ExecutionMode::Headless;
            mode_explicit = true;
        }

        Ok(Self {
            mode,
            mode_explicit,
            offline,
            experimental_pure_rust_tls,
            dry_run,
            show_help,
            show_version,
            check_update,
            apply_update,
            rollback_update,
            update_channel,
            profile_dir,
            mcp_stdio,
            mcp_framing,
            mcp_http,
            remote_debugging_port,
            transport_trust_ceiling,
            js_worker,
            terminal_workdir,
            export_bookmarks,
            import_bookmarks,
            startup_urls,
        })
    }
}

fn is_csv_bookmark_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("csv"))
}

/// Runs CLI `--import-bookmarks` and/or `--export-bookmarks` against an initialized
/// [`BrowserApp`] profile and returns a concise plain-language summary without logging raw URLs
/// or titles.
pub(crate) fn run_cli_bookmark_migration(
    app: &mut BrowserApp,
    import_path: Option<&Path>,
    export_path: Option<&Path>,
) -> Result<String, String> {
    let mut parts = Vec::new();

    if let Some(path) = import_path {
        validate_bookmark_file_path("--import-bookmarks", path, true)?;
        let meta = fs::symlink_metadata(path)
            .map_err(|_| "Could not inspect the bookmark import file.".to_owned())?;
        if meta.len() > MAX_PORTABLE_BUNDLE_BYTES as u64 {
            return Err(format!(
                "Bookmark import file exceeds the maximum allowed size of {MAX_PORTABLE_BUNDLE_BYTES} bytes."
            ));
        }
        let raw = fs::read_to_string(path)
            .map_err(|_| "Could not read the bookmark import file as UTF-8 text.".to_owned())?;
        let is_csv = is_csv_bookmark_path(path);
        let imported = if is_csv {
            app.import_bookmarks_csv(&raw)
        } else {
            app.import_bookmarks_html(&raw)
        }
        .map_err(|err| format!("Could not import bookmarks: {err}"))?;
        let format_label = if is_csv { "CSV" } else { "Netscape HTML" };
        parts.push(format!(
            "Imported {imported} bookmarks ({format_label}) from '{}'.",
            path.display()
        ));
    }

    if let Some(path) = export_path {
        validate_bookmark_file_path("--export-bookmarks", path, false)?;
        let is_csv = is_csv_bookmark_path(path);
        let payload = if is_csv {
            app.export_bookmarks_csv()
        } else {
            app.export_bookmarks_html()
        }
        .map_err(|err| format!("Could not export bookmarks: {err}"))?;
        fs::write(path, payload.as_bytes())
            .map_err(|_| "Could not write the bookmark export file to disk.".to_owned())?;
        let count = app.bookmark_store().list().len();
        let format_label = if is_csv { "CSV" } else { "Netscape HTML" };
        parts.push(format!(
            "Exported {count} bookmarks ({format_label}, {} bytes) to '{}'.",
            payload.len(),
            path.display()
        ));
    }

    Ok(parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cli_startup_url_handles_schemes_domains_localhost_ips_and_rejects_typos() {
        assert_eq!(
            normalize_cli_startup_url("https://www.rust-lang.org"),
            Ok("https://www.rust-lang.org".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("about:blank"),
            Ok("about:blank".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("example.com"),
            Ok("https://example.com".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("example.com:8443/docs?page=2"),
            Ok("https://example.com:8443/docs?page=2".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("localhost"),
            Ok("http://localhost".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("localhost:8080/health"),
            Ok("http://localhost:8080/health".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("127.0.0.1:9000"),
            Ok("http://127.0.0.1:9000".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("[::1]:8080"),
            Ok("http://[::1]:8080".to_owned())
        );
        // Dangerous explicit schemes remain intact so NavigationPolicy blocks them.
        assert_eq!(
            normalize_cli_startup_url("javascript:alert(1)"),
            Ok("javascript:alert(1)".to_owned())
        );
        assert_eq!(
            normalize_cli_startup_url("data:text/html,<h1>x</h1>"),
            Ok("data:text/html,<h1>x</h1>".to_owned())
        );

        // Empty, control/bidi, and bare non-URL typos are rejected without search fallback.
        for invalid in [
            "",
            "   ",
            "unexpected-arg",
            "rust",
            "hello world",
            "https://example.com/\nline",
            "https://example.com/\u{202E}spoof",
            "--unknown",
        ] {
            assert!(
                normalize_cli_startup_url(invalid).is_err(),
                "expected '{invalid:?}' to be rejected by normalize_cli_startup_url"
            );
        }
    }

    #[test]
    fn cli_options_parse_startup_urls_from_flags_equals_positional_and_separator() {
        let opts = CliOptions::from_args([
            "--headless",
            "--url",
            "https://www.rust-lang.org",
            "--url=example.com/docs",
            "localhost:8080",
            "--",
            "127.0.0.1:3000",
            "[::1]",
        ])
        .expect("startup URLs should parse cleanly");

        assert_eq!(opts.mode, ExecutionMode::Headless);
        assert_eq!(
            opts.startup_urls,
            vec![
                "https://www.rust-lang.org".to_owned(),
                "https://example.com/docs".to_owned(),
                "http://localhost:8080".to_owned(),
                "http://127.0.0.1:3000".to_owned(),
                "http://[::1]".to_owned(),
            ]
        );
        assert!(CLI_USAGE.contains("--url <URL>"));
        assert!(CLI_USAGE.contains("[--] [URL...]"));
    }

    #[test]
    fn cli_options_reject_missing_url_values_unknown_flags_and_sanitizes_control_chars() {
        assert!(CliOptions::from_args(["--url"]).is_err());
        assert!(CliOptions::from_args(["--url="]).is_err());
        assert!(CliOptions::from_args(["--url", "   "]).is_err());
        assert!(CliOptions::from_args(["--url", "not-a-url"]).is_err());
        assert!(CliOptions::from_args(["--", "--not-a-url"]).is_err());

        let bidi_err = CliOptions::from_args(["--url", "https://example.com/\u{202E}evil\n"])
            .expect_err("control/bidi URL must fail");
        assert!(!bidi_err.contains('\u{202E}'));
        assert!(!bidi_err.contains('\n'));
        assert!(bidi_err.contains("--help"));
    }
}
