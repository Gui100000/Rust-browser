#![forbid(unsafe_code)]
//! Capability-scoped Pure-Rust WASI Preview 1 (`wasi_snapshot_preview1`) host bindings for
//! [`wasmi::Linker`].
//!
//! Forwards caller-configured `args`, `env`, bounded `stdout`/`stderr` writes, `proc_exit`, and
//! allowlisted `allowed_virtual_dirs` preopens without exposing ambient host filesystem, network,
//! or environment state.

mod memory;
mod syscalls;
mod types;

#[cfg(test)]
mod tests;

pub(super) use self::syscalls::register_wasi_preview1;
#[allow(unused_imports)]
pub(super) use self::types::BoundedWasiOutput;
pub(super) use self::types::{WasiProcExit, WasiStoreState};
