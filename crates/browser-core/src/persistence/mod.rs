//! Opt-in Pure-Rust ACID persistence backed by `redb`.
//!
//! Enabled only when the `persistence` Cargo feature is active, keeping default
//! and `--no-default-features` mobile/headless dependency graphs free of disk
//! storage crates.

mod audit_store;
mod tab_store;

pub use self::audit_store::RedbAuditSink;
pub use self::tab_store::RedbTabManager;
