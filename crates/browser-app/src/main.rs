//! Thin desktop CLI entrypoint for `Gui100000/Rust-browser`.
//!
//! Initializes [`browser_app::BrowserApp`] in [`browser_core::ExecutionMode::Gui`] by default,
//! or in [`browser_core::ExecutionMode::Headless`] when `--headless` is passed, and prints a
//! structured Phase 1 initialization summary.

#![warn(missing_docs)]

use std::env;

use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};

fn main() {
    let args: Vec<String> = env::args().collect();
    let mode = if args.iter().any(|arg| arg == "--headless") {
        ExecutionMode::Headless
    } else {
        ExecutionMode::Gui
    };

    let config = BrowserConfig {
        execution_mode: mode,
        ..BrowserConfig::default()
    };

    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        config,
        ViewportSize::new(1440, 900, 1.0),
    );
    let summary = app.status_summary();

    println!(
        "Rust-browser Phase 1 initialized | host={:?} mode={:?} layout={:?} tabs={} desktop_profiles={} handoff=\"{}\"",
        summary.host_target,
        summary.execution_mode,
        summary.layout_mode,
        summary.active_tab_count,
        summary.desktop_profiles_enabled,
        summary.handoff_badge,
    );
}
