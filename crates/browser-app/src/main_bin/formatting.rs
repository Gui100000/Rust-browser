//! Plain-language status formatters and startup banner output for `browser-app`.

use agent_mcp::JsonRpcFraming;
use browser_app::{AppHostTarget, AppStatusSummary, TlsProviderProfile};
use browser_core::ExecutionMode;
use browser_ui::LayoutMode;

use crate::cli::CliOptions;

pub(crate) const fn format_host_target(target: AppHostTarget) -> &'static str {
    match target {
        AppHostTarget::Desktop => "Desktop",
        AppHostTarget::Android => "Android",
        AppHostTarget::Ios => "iOS",
    }
}

pub(crate) const fn format_execution_mode(mode: ExecutionMode) -> &'static str {
    match mode {
        ExecutionMode::Gui => "GUI",
        ExecutionMode::Headless => "Headless",
    }
}

pub(crate) const fn format_layout_mode(mode: LayoutMode) -> &'static str {
    match mode {
        LayoutMode::DesktopMultiPane => "Desktop Multi-Pane",
        LayoutMode::TabletSplitView => "Tablet Split-View",
        LayoutMode::PhoneCompactSinglePane => "Phone Compact Single-Pane",
    }
}

pub(crate) const fn format_tls_profile(profile: TlsProviderProfile) -> &'static str {
    match profile {
        TlsProviderProfile::PureRustOfflineDefault => "PureRustOfflineDefault",
        TlsProviderProfile::PureRustRustCryptoExperimental => "PureRustRustCryptoExperimental",
        TlsProviderProfile::AuditedPostQuantumExternal => "AuditedPostQuantumExternal",
    }
}

pub(crate) const fn format_mcp_framing(framing: JsonRpcFraming) -> &'static str {
    match framing {
        JsonRpcFraming::NewlineDelimited => "newline-delimited",
        JsonRpcFraming::ContentLength => "content-length",
        JsonRpcFraming::AutoDetect => "auto-detect",
    }
}

pub(crate) fn emit_status_line(use_stderr: bool, line: &str) {
    if use_stderr {
        eprintln!("{line}");
    } else {
        println!("{line}");
    }
}

pub(crate) fn emit_startup_summary(options: &CliOptions, summary: &AppStatusSummary) {
    let use_stderr = options.mcp_stdio;
    let has_network_transports =
        options.mcp_http.is_some() || options.remote_debugging_port.is_some();

    if options.mcp_stdio {
        emit_status_line(
            true,
            &format!(
                "Rust-browser MCP stdio initialized | host={} mode={} framing={} tabs={} desktop_profiles={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                format_mcp_framing(options.mcp_framing),
                summary.active_tab_count,
                summary.desktop_profiles_enabled,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }
    if has_network_transports {
        let mcp_http_label = options.mcp_http.map_or_else(
            || "disabled".to_owned(),
            |addr| format!("http://{addr}/mcp"),
        );
        let cdp_label = options.remote_debugging_port.map_or_else(
            || "disabled".to_owned(),
            |port| format!("http://127.0.0.1:{port}/json/version"),
        );
        emit_status_line(
            use_stderr,
            &format!(
                "Rust-browser live loopback transports initialized | host={} mode={} mcp_http=\"{}\" cdp=\"{}\" tabs={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                mcp_http_label,
                cdp_label,
                summary.active_tab_count,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }
    if !options.mcp_stdio && !has_network_transports {
        emit_status_line(
            false,
            &format!(
                "Rust-browser initialized | host={} mode={} layout=\"{}\" tabs={} desktop_profiles={} tls={} handoff=\"{}\"",
                format_host_target(summary.host_target),
                format_execution_mode(summary.execution_mode),
                format_layout_mode(summary.layout_mode),
                summary.active_tab_count,
                summary.desktop_profiles_enabled,
                format_tls_profile(summary.tls_provider_profile),
                summary.handoff_badge,
            ),
        );
    }
}
