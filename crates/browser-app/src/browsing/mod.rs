//! Core human browsing controls, bookmarks, history, downloads, and drawer synchronization
//! wiring for [`BrowserApp`].

mod bookmarks;
mod commands;
mod downloads;
mod drawer_sync;
mod history;
mod navigation;

#[cfg(doc)]
use crate::BrowserApp;

pub use crate::omnibox_url::normalize_cli_startup_url;
pub(crate) use crate::omnibox_url::normalize_omnibox_url;

#[cfg(test)]
#[path = "../browsing_tests.rs"]
mod tests;
