//! Binary-only helper submodules for the `browser-app` CLI entrypoint.
//!
//! Splits startup formatting, early CLI/updater commands, profile & app
//! initialization, live transport/GUI runtime execution, and unit tests into
//! cohesive modules so `src/main.rs` stays concise.

pub(crate) mod commands;
pub(crate) mod formatting;
pub(crate) mod profile_launch;
pub(crate) mod runtime;

#[cfg(test)]
mod tests;
