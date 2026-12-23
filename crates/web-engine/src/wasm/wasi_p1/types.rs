//! WASI Preview 1 constants, host exit sentinel, bounded stdio accumulator, and per-store state.

use std::fmt;

use crate::wasm::runtime::AggregateStoreLimiter;
use crate::wasm::{WasiHostConfig, WasmExecutionLimits};

pub(super) const WASI_ESUCCESS: i32 = 0;
pub(super) const WASI_EACCES: i32 = 2;
pub(super) const WASI_EBADF: i32 = 8;
pub(super) const WASI_EFAULT: i32 = 21;
pub(super) const WASI_EINVAL: i32 = 28;
pub(super) const WASI_ENAMETOOLONG: i32 = 37;
pub(super) const WASI_ENOENT: i32 = 44;
pub(super) const WASI_ENOSYS: i32 = 52;
pub(super) const WASI_ENOTCAPABLE: i32 = 76;

/// Maximum number of iovec entries accepted by a single `fd_write` call.
pub(super) const MAX_WASI_IOVS: usize = 1024;
/// Deterministic fuel charged per iovec entry in `fd_write` so hostile zero-length or
/// output-capped iovec arrays cannot spin CPU without yielding to fuel/deadline checks.
pub(super) const WASI_FD_WRITE_IOV_FUEL_COST: u64 = 4;

pub(super) const WASI_FILETYPE_CHARACTER_DEVICE: u8 = 2;
pub(super) const WASI_FILETYPE_DIRECTORY: u8 = 3;
pub(super) const WASI_PREOPENTYPE_DIR: u8 = 0;

/// Sentinel host error raised by `wasi_snapshot_preview1::proc_exit` so `WasmiRuntime` can
/// unwind cleanly and report the guest's exit code without treating it as an execution failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::wasm) struct WasiProcExit(pub(in crate::wasm) i32);

impl fmt::Display for WasiProcExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WASI module exited with status code {}", self.0)
    }
}

impl std::error::Error for WasiProcExit {}

impl wasmi::errors::HostError for WasiProcExit {}

/// Bounded UTF-8-safe output accumulator shared between `stdout` and `stderr`.
#[derive(Debug, Default)]
pub(in crate::wasm) struct BoundedWasiOutput {
    max_total_bytes: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

impl BoundedWasiOutput {
    pub(super) fn new(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
        }
    }

    pub(super) fn write_stdout(&mut self, data: &[u8]) {
        let used = self.stdout.len().saturating_add(self.stderr.len());
        let remaining = self.max_total_bytes.saturating_sub(used);
        let to_copy = data.len().min(remaining);
        self.stdout.extend_from_slice(&data[..to_copy]);
        if to_copy < data.len() {
            self.truncated = true;
        }
    }

    pub(super) fn write_stderr(&mut self, data: &[u8]) {
        let used = self.stdout.len().saturating_add(self.stderr.len());
        let remaining = self.max_total_bytes.saturating_sub(used);
        let to_copy = data.len().min(remaining);
        self.stderr.extend_from_slice(&data[..to_copy]);
        if to_copy < data.len() {
            self.truncated = true;
        }
    }

    pub(in crate::wasm) fn into_strings(self) -> (String, String, bool) {
        let stdout = String::from_utf8_lossy(&self.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&self.stderr).into_owned();
        (stdout, stderr, self.truncated)
    }
}

/// Per-store host state combining [`AggregateStoreLimiter`] with capability-scoped WASI Preview 1
/// state (`args`, `env`, preopened virtual directories, and bounded stdio).
pub(in crate::wasm) struct WasiStoreState {
    pub(in crate::wasm) limiter: AggregateStoreLimiter,
    pub(super) args: Vec<Vec<u8>>,
    pub(super) env: Vec<Vec<u8>>,
    preopens: Vec<String>,
    pub(super) output: BoundedWasiOutput,
    pub(super) exit_code: Option<i32>,
}

impl WasiStoreState {
    pub(in crate::wasm) fn new(limits: &WasmExecutionLimits, host_config: &WasiHostConfig) -> Self {
        let args = host_config
            .args
            .iter()
            .map(|arg| {
                let mut bytes = arg.as_bytes().to_vec();
                bytes.push(0);
                bytes
            })
            .collect();
        let env = host_config
            .env
            .iter()
            .map(|(k, v)| {
                let mut bytes = Vec::with_capacity(k.len() + 1 + v.len() + 1);
                bytes.extend_from_slice(k.as_bytes());
                bytes.push(b'=');
                bytes.extend_from_slice(v.as_bytes());
                bytes.push(0);
                bytes
            })
            .collect();
        Self {
            limiter: AggregateStoreLimiter::from_limits(limits),
            args,
            env,
            preopens: host_config.allowed_virtual_dirs.clone(),
            output: BoundedWasiOutput::new(host_config.max_output_bytes),
            exit_code: None,
        }
    }

    pub(in crate::wasm) fn take_output(self) -> (String, String, bool, Option<i32>) {
        let (stdout, stderr, truncated) = self.output.into_strings();
        (stdout, stderr, truncated, self.exit_code)
    }

    pub(super) fn preopen_for_fd(&self, fd: i32) -> Option<&str> {
        let idx = usize::try_from(fd.checked_sub(3)?).ok()?;
        self.preopens.get(idx).map(String::as_str)
    }
}
