//! Off-main-thread desktop navigation worker pool, cooperative cancellation, and split-phase
//! desktop control/viewport link dispatchers for [`BrowserApp`].

mod coordinator;
mod dispatch;
mod worker_pool;

#[cfg(doc)]
use crate::BrowserApp;

pub use coordinator::BackgroundNavigationCoordinator;
pub(crate) use dispatch::{
    dispatch_select_tab, dispatch_viewport_activation_with_coordinator,
    handle_desktop_browser_control_with_coordinator, try_dispatch_background_navigation,
};
pub(crate) use worker_pool::BackgroundNavigationKind;
