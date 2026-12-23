//! Desktop `egui 0.38` + `wgpu 30` + `winit 0.30` event-loop action dispatcher, shell command
//! drainer, structured redacted error surfacing, and authoritative state synchronization for
//! [`crate::BrowserApp`].

#[path = "../desktop_host_raster.rs"]
mod desktop_host_raster;

mod chrome_actions;
mod frame;
mod gui_runner;
mod loop_events;

pub use crate::desktop_background_nav::BackgroundNavigationCoordinator;
pub use crate::desktop_host_sync::{drain_bridge_commands, sync_shell_from_app};
pub(crate) use crate::desktop_host_sync::{
    record_desktop_core_error, record_redacted_desktop_error,
};
pub use chrome_actions::apply_chrome_action;
pub(crate) use chrome_actions::apply_chrome_action_collecting_errors;
pub use desktop_host_raster::{
    ScrollRasterStats, ScrollRasterWorker, present_active_page_frame,
    present_active_page_frame_with_buffer, send_active_page_frame,
};
pub use frame::{
    process_desktop_frame, process_desktop_frame_with_coordinator,
    process_desktop_frame_with_workers,
};
pub use gui_runner::{run_desktop_gui, run_desktop_gui_session};
pub use loop_events::handle_desktop_session_loop_event;
#[cfg(test)]
pub(crate) use loop_events::{
    handle_desktop_loop_event, handle_desktop_loop_event_with_coordinator,
};

#[cfg(test)]
pub(crate) use crate::desktop_host_sync::{
    DesktopDisplayStatus, classify_unix_display_status, format_desktop_host_startup_error,
    format_display_preflight_error, prepare_desktop_live_shell, sync_shell_from_app_with_stats,
};

#[cfg(test)]
#[path = "../desktop_host_tests.rs"]
mod tests;

#[cfg(test)]
mod boot_check_tests;
