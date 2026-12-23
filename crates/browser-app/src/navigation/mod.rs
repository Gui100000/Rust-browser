//! Tab lifecycle management and synchronized UI/orchestrator tab operations for [`BrowserApp`].

#[cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]
mod background;
mod engine_sync;
mod error_page;
mod tab_lifecycle;
#[cfg(test)]
mod tests;

#[cfg(doc)]
use crate::BrowserApp;

pub use error_page::build_navigation_error_html;
