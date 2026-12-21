#![forbid(unsafe_code)]
//! Capability-scoped Pure-Rust WASI Preview 1 (`wasi_snapshot_preview1`) host bindings for
//! [`wasmi::Linker`].
//!
//! Forwards caller-configured `args`, `env`, bounded `stdout`/`stderr` writes, `proc_exit`, and
//! allowlisted `allowed_virtual_dirs` preopens without exposing ambient host filesystem, network,
//! or environment state.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use super::runtime::AggregateStoreLimiter;
use super::{WasiHostConfig, WasmExecutionLimits};

const WASI_ESUCCESS: i32 = 0;
const WASI_EACCES: i32 = 2;
const WASI_EBADF: i32 = 8;
const WASI_EINVAL: i32 = 28;
const WASI_ENAMETOOLONG: i32 = 37;
const WASI_ENOENT: i32 = 44;
const WASI_ENOSYS: i32 = 52;
const WASI_ENOTCAPABLE: i32 = 76;

const WASI_FILETYPE_CHARACTER_DEVICE: u8 = 2;
const WASI_FILETYPE_DIRECTORY: u8 = 3;
const WASI_PREOPENTYPE_DIR: u8 = 0;

/// Sentinel host error raised by `wasi_snapshot_preview1::proc_exit` so `WasmiRuntime` can
/// unwind cleanly and report the guest's exit code without treating it as an execution failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct WasiProcExit(pub(super) i32);

impl fmt::Display for WasiProcExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WASI module exited with status code {}", self.0)
    }
}

impl std::error::Error for WasiProcExit {}

impl wasmi::errors::HostError for WasiProcExit {}

/// Bounded UTF-8-safe output accumulator shared between `stdout` and `stderr`.
#[derive(Debug, Default)]
pub(super) struct BoundedWasiOutput {
    max_total_bytes: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    truncated: bool,
}

impl BoundedWasiOutput {
    fn new(max_total_bytes: usize) -> Self {
        Self {
            max_total_bytes,
            stdout: Vec::new(),
            stderr: Vec::new(),
            truncated: false,
        }
    }

    fn write_stdout(&mut self, data: &[u8]) {
        let used = self.stdout.len().saturating_add(self.stderr.len());
        let remaining = self.max_total_bytes.saturating_sub(used);
        let to_copy = data.len().min(remaining);
        self.stdout.extend_from_slice(&data[..to_copy]);
        if to_copy < data.len() {
            self.truncated = true;
        }
    }

    fn write_stderr(&mut self, data: &[u8]) {
        let used = self.stdout.len().saturating_add(self.stderr.len());
        let remaining = self.max_total_bytes.saturating_sub(used);
        let to_copy = data.len().min(remaining);
        self.stderr.extend_from_slice(&data[..to_copy]);
        if to_copy < data.len() {
            self.truncated = true;
        }
    }

    pub(super) fn into_strings(self) -> (String, String, bool) {
        let stdout = String::from_utf8_lossy(&self.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&self.stderr).into_owned();
        (stdout, stderr, self.truncated)
    }
}

/// Per-store host state combining [`AggregateStoreLimiter`] with capability-scoped WASI Preview 1
/// state (`args`, `env`, preopened virtual directories, and bounded stdio).
pub(super) struct WasiStoreState {
    pub(super) limiter: AggregateStoreLimiter,
    args: Vec<Vec<u8>>,
    env: Vec<Vec<u8>>,
    preopens: Vec<String>,
    output: BoundedWasiOutput,
    exit_code: Option<i32>,
}

impl WasiStoreState {
    pub(super) fn new(limits: &WasmExecutionLimits, host_config: &WasiHostConfig) -> Self {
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

    pub(super) fn take_output(self) -> (String, String, bool, Option<i32>) {
        let (stdout, stderr, truncated) = self.output.into_strings();
        (stdout, stderr, truncated, self.exit_code)
    }

    fn preopen_for_fd(&self, fd: i32) -> Option<&str> {
        let idx = usize::try_from(fd.checked_sub(3)?).ok()?;
        self.preopens.get(idx).map(String::as_str)
    }
}

fn get_memory(caller: &mut wasmi::Caller<'_, WasiStoreState>) -> Option<wasmi::Memory> {
    caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
}

fn write_u32_le(
    memory: wasmi::Memory,
    caller: &mut wasmi::Caller<'_, WasiStoreState>,
    ptr: i32,
    val: u32,
) -> Result<(), i32> {
    let offset = usize::try_from(ptr).map_err(|_| WASI_EINVAL)?;
    memory
        .write(caller, offset, &val.to_le_bytes())
        .map_err(|_| WASI_EINVAL)
}

fn write_u64_le(
    memory: wasmi::Memory,
    caller: &mut wasmi::Caller<'_, WasiStoreState>,
    ptr: i32,
    val: u64,
) -> Result<(), i32> {
    let offset = usize::try_from(ptr).map_err(|_| WASI_EINVAL)?;
    memory
        .write(caller, offset, &val.to_le_bytes())
        .map_err(|_| WASI_EINVAL)
}

fn read_u32_le(
    memory: wasmi::Memory,
    caller: &wasmi::Caller<'_, WasiStoreState>,
    ptr: i32,
) -> Result<u32, i32> {
    let offset = usize::try_from(ptr).map_err(|_| WASI_EINVAL)?;
    let mut buf = [0u8; 4];
    memory
        .read(caller, offset, &mut buf)
        .map_err(|_| WASI_EINVAL)?;
    Ok(u32::from_le_bytes(buf))
}

fn write_string_table(
    memory: wasmi::Memory,
    caller: &mut wasmi::Caller<'_, WasiStoreState>,
    entries: &[Vec<u8>],
    ptrs_base: i32,
    buf_base: i32,
) -> i32 {
    let Ok(mut ptr_cursor) = usize::try_from(ptrs_base) else {
        return WASI_EINVAL;
    };
    let Ok(mut buf_cursor) = usize::try_from(buf_base) else {
        return WASI_EINVAL;
    };

    for entry in entries {
        let Ok(entry_ptr) = u32::try_from(buf_cursor) else {
            return WASI_EINVAL;
        };
        if memory
            .write(&mut *caller, ptr_cursor, &entry_ptr.to_le_bytes())
            .is_err()
        {
            return WASI_EINVAL;
        }
        if memory.write(&mut *caller, buf_cursor, entry).is_err() {
            return WASI_EINVAL;
        }
        ptr_cursor = match ptr_cursor.checked_add(4) {
            Some(next) => next,
            None => return WASI_EINVAL,
        };
        buf_cursor = match buf_cursor.checked_add(entry.len()) {
            Some(next) => next,
            None => return WASI_EINVAL,
        };
    }

    WASI_ESUCCESS
}

/// Registers capability-scoped Pure-Rust `wasi_snapshot_preview1` host bindings on `linker`.
pub(super) fn register_wasi_preview1(
    linker: &mut wasmi::Linker<WasiStoreState>,
) -> Result<(), wasmi::Error> {
    const MOD: &str = "wasi_snapshot_preview1";

    linker.func_wrap(
        MOD,
        "args_sizes_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>, argc_ptr: i32, buf_size_ptr: i32| -> i32 {
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let argc = caller.data().args.len();
            let buf_size: usize = caller.data().args.iter().map(Vec::len).sum();
            let (Ok(argc_u32), Ok(buf_size_u32)) = (u32::try_from(argc), u32::try_from(buf_size))
            else {
                return WASI_EINVAL;
            };
            if let Err(code) = write_u32_le(memory, &mut caller, argc_ptr, argc_u32) {
                return code;
            }
            if let Err(code) = write_u32_le(memory, &mut caller, buf_size_ptr, buf_size_u32) {
                return code;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "args_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>, argv_ptr: i32, argv_buf_ptr: i32| -> i32 {
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let args = caller.data().args.clone();
            write_string_table(memory, &mut caller, &args, argv_ptr, argv_buf_ptr)
        },
    )?;

    linker.func_wrap(
        MOD,
        "environ_sizes_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         environc_ptr: i32,
         buf_size_ptr: i32|
         -> i32 {
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let count = caller.data().env.len();
            let buf_size: usize = caller.data().env.iter().map(Vec::len).sum();
            let (Ok(count_u32), Ok(buf_size_u32)) = (u32::try_from(count), u32::try_from(buf_size))
            else {
                return WASI_EINVAL;
            };
            if let Err(code) = write_u32_le(memory, &mut caller, environc_ptr, count_u32) {
                return code;
            }
            if let Err(code) = write_u32_le(memory, &mut caller, buf_size_ptr, buf_size_u32) {
                return code;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "environ_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         environ_ptr: i32,
         environ_buf_ptr: i32|
         -> i32 {
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let env = caller.data().env.clone();
            write_string_table(memory, &mut caller, &env, environ_ptr, environ_buf_ptr)
        },
    )?;

    linker.func_wrap(
        MOD,
        "fd_write",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         fd: i32,
         iovs_ptr: i32,
         iovs_len: i32,
         nwritten_ptr: i32|
         -> i32 {
            if fd != 1 && fd != 2 {
                return WASI_EBADF;
            }
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let Ok(iov_count) = usize::try_from(iovs_len) else {
                return WASI_EINVAL;
            };
            let mut total_written: u32 = 0;
            for idx in 0..iov_count {
                let Some(offset_bytes) = idx.checked_mul(8) else {
                    return WASI_EINVAL;
                };
                let Ok(offset_i32) = i32::try_from(offset_bytes) else {
                    return WASI_EINVAL;
                };
                let Some(entry_ptr) = iovs_ptr.checked_add(offset_i32) else {
                    return WASI_EINVAL;
                };
                let Ok(buf_ptr) = read_u32_le(memory, &caller, entry_ptr) else {
                    return WASI_EINVAL;
                };
                let Some(len_ptr) = entry_ptr.checked_add(4) else {
                    return WASI_EINVAL;
                };
                let Ok(buf_len) = read_u32_le(memory, &caller, len_ptr) else {
                    return WASI_EINVAL;
                };
                let mut chunk = vec![0u8; buf_len as usize];
                if memory.read(&caller, buf_ptr as usize, &mut chunk).is_err() {
                    return WASI_EINVAL;
                }
                if fd == 1 {
                    caller.data_mut().output.write_stdout(&chunk);
                } else {
                    caller.data_mut().output.write_stderr(&chunk);
                }
                total_written = total_written.saturating_add(buf_len);
            }
            if let Err(code) = write_u32_le(memory, &mut caller, nwritten_ptr, total_written) {
                return code;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "fd_prestat_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>, fd: i32, buf_ptr: i32| -> i32 {
            let Some(preopen) = caller.data().preopen_for_fd(fd).map(str::to_owned) else {
                return WASI_EBADF;
            };
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let Ok(offset) = usize::try_from(buf_ptr) else {
                return WASI_EINVAL;
            };
            let Ok(name_len) = u32::try_from(preopen.len()) else {
                return WASI_ENAMETOOLONG;
            };
            let mut prestat = [0u8; 8];
            prestat[0] = WASI_PREOPENTYPE_DIR;
            prestat[4..8].copy_from_slice(&name_len.to_le_bytes());
            if memory.write(&mut caller, offset, &prestat).is_err() {
                return WASI_EINVAL;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "fd_prestat_dir_name",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         fd: i32,
         path_ptr: i32,
         path_len: i32|
         -> i32 {
            let Some(preopen) = caller.data().preopen_for_fd(fd).map(str::to_owned) else {
                return WASI_EBADF;
            };
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let Ok(offset) = usize::try_from(path_ptr) else {
                return WASI_EINVAL;
            };
            let Ok(max_len) = usize::try_from(path_len) else {
                return WASI_EINVAL;
            };
            if max_len < preopen.len() {
                return WASI_ENAMETOOLONG;
            }
            if memory
                .write(&mut caller, offset, preopen.as_bytes())
                .is_err()
            {
                return WASI_EINVAL;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "fd_fdstat_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>, fd: i32, buf_ptr: i32| -> i32 {
            let filetype = if (0..=2).contains(&fd) {
                WASI_FILETYPE_CHARACTER_DEVICE
            } else if caller.data().preopen_for_fd(fd).is_some() {
                WASI_FILETYPE_DIRECTORY
            } else {
                return WASI_EBADF;
            };
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let Ok(offset) = usize::try_from(buf_ptr) else {
                return WASI_EINVAL;
            };
            let mut stat = [0u8; 24];
            stat[0] = filetype;
            if memory.write(&mut caller, offset, &stat).is_err() {
                return WASI_EINVAL;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "fd_close",
        |caller: wasmi::Caller<'_, WasiStoreState>, fd: i32| -> i32 {
            if (0..=2).contains(&fd) || caller.data().preopen_for_fd(fd).is_some() {
                WASI_ESUCCESS
            } else {
                WASI_EBADF
            }
        },
    )?;

    linker.func_wrap(
        MOD,
        "path_open",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         dirfd: i32,
         _dirflags: i32,
         path_ptr: i32,
         path_len: i32,
         _oflags: i32,
         _fs_rights_base: i64,
         _fs_rights_inheriting: i64,
         _fdflags: i32,
         _opened_fd_ptr: i32|
         -> i32 {
            if caller.data().preopen_for_fd(dirfd).is_none() {
                return WASI_EBADF;
            }
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let (Ok(offset), Ok(len)) = (usize::try_from(path_ptr), usize::try_from(path_len))
            else {
                return WASI_EINVAL;
            };
            if len > 4096 {
                return WASI_ENAMETOOLONG;
            }
            let mut raw = vec![0u8; len];
            if memory.read(&caller, offset, &mut raw).is_err() {
                return WASI_EINVAL;
            }
            let Ok(path_str) = std::str::from_utf8(&raw) else {
                return WASI_EINVAL;
            };
            if path_str.starts_with('/')
                || path_str.contains('\0')
                || path_str.split('/').any(|seg| seg == "..")
            {
                return WASI_EACCES;
            }
            // Virtual directory capability exists, but host filesystem I/O is not mounted into
            // the in-memory sandbox; fail closed without leaking host files.
            WASI_ENOENT
        },
    )?;

    linker.func_wrap(
        MOD,
        "proc_exit",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         exit_code: i32|
         -> Result<(), wasmi::Error> {
            caller.data_mut().exit_code = Some(exit_code);
            Err(wasmi::Error::host(WasiProcExit(exit_code)))
        },
    )?;

    linker.func_wrap(
        MOD,
        "clock_time_get",
        |mut caller: wasmi::Caller<'_, WasiStoreState>,
         _clock_id: i32,
         _precision: i64,
         time_ptr: i32|
         -> i32 {
            let Some(memory) = get_memory(&mut caller) else {
                return WASI_EINVAL;
            };
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            if let Err(code) = write_u64_le(memory, &mut caller, time_ptr, nanos) {
                return code;
            }
            WASI_ESUCCESS
        },
    )?;

    linker.func_wrap(
        MOD,
        "random_get",
        |_caller: wasmi::Caller<'_, WasiStoreState>, _buf_ptr: i32, _buf_len: i32| -> i32 {
            let _ = WASI_ENOTCAPABLE;
            WASI_ENOSYS
        },
    )?;

    Ok(())
}
