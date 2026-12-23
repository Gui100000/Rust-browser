//! Tab lifecycle and URL navigation C-ABI entrypoints.

mod history;
mod snapshot;
mod tabs;

#[cfg(test)]
mod history_tests;
#[cfg(test)]
mod tests;

pub use history::{
    browser_app_go_back, browser_app_go_forward, browser_app_reload_active_tab,
    browser_app_submit_omnibox_url,
};
pub use snapshot::browser_app_active_tab_json;
pub use tabs::{
    browser_app_close_tab, browser_app_navigate_tab, browser_app_open_tab, browser_app_switch_tab,
    browser_app_tab_count,
};
