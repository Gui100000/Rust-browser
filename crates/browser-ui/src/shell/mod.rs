//! Toolkit-agnostic [`UiShell`] trait and state-only [`HeadlessUiShell`] implementation.

mod accessibility;
mod browsing;
mod input_routing;
mod notices;
mod state;
mod trait_impl;

#[cfg(test)]
mod tests;

pub use self::notices::CompatibilityNotice;
pub use self::state::{HeadlessUiShell, UiShell};
