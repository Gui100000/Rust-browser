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
const WASI_EFAULT: i32 = 21;
const WASI_EINVAL: i32 = 28;
const WASI_ENAMETOOLONG: i32 = 37;
const WASI_ENOENT: i32 = 44;
const WASI_ENOSYS: i32 = 52;
const WASI_ENOTCAPABLE: i32 = 76;

/// Maximum number of iovec entries accepted by a single `fd_write` call.
const MAX_WASI_IOVS: usize = 1024;
/// Deterministic fuel charged per iovec entry in `fd_write` so hostile zero-length or
/// output-capped iovec arrays cannot spin CPU without yielding to fuel/deadline checks.
const WASI_FD_WRITE_IOV_FUEL_COST: u64 = 4;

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
            if iov_count > MAX_WASI_IOVS {
                return WASI_EINVAL;
            }

            // Charge per-iovec fuel so hostile zero-length or output-capped iovec arrays
            // cannot spin CPU without burning fuel and hitting wall-clock deadline checks.
            if iov_count > 0
                && let Ok(current_fuel) = caller.get_fuel()
            {
                let iov_fuel = (iov_count as u64).saturating_mul(WASI_FD_WRITE_IOV_FUEL_COST);
                let _ = caller.set_fuel(current_fuel.saturating_sub(iov_fuel));
            }

            let iovs_ptr_u32 = iovs_ptr as u32;
            let nwritten_ptr_u32 = nwritten_ptr as u32;

            let (mem, state) = memory.data_and_store_mut(&mut caller);
            let mem_len = mem.len();

            // Validate `nwritten_ptr` (4-byte u32) up front with u32 + usize overflow checks.
            let Some(nwritten_end_u32) = nwritten_ptr_u32.checked_add(4) else {
                return WASI_EFAULT;
            };
            let nwritten_base = nwritten_ptr_u32 as usize;
            let Some(nwritten_end) = nwritten_base.checked_add(4) else {
                return WASI_EFAULT;
            };
            if (nwritten_end_u32 as usize) > mem_len || nwritten_end > mem_len {
                return WASI_EFAULT;
            }

            // Validate the entire iovec array `[iovs_ptr .. iovs_ptr + iov_count * 8]`.
            let Some(iovs_byte_len) = iov_count.checked_mul(8) else {
                return WASI_EFAULT;
            };
            let Ok(iovs_byte_len_u32) = u32::try_from(iovs_byte_len) else {
                return WASI_EFAULT;
            };
            let Some(iovs_end_u32) = iovs_ptr_u32.checked_add(iovs_byte_len_u32) else {
                return WASI_EFAULT;
            };
            let iovs_base = iovs_ptr_u32 as usize;
            let Some(iovs_end) = iovs_base.checked_add(iovs_byte_len) else {
                return WASI_EFAULT;
            };
            if (iovs_end_u32 as usize) > mem_len || iovs_end > mem_len {
                return WASI_EFAULT;
            }

            let mut total_written: u32 = 0;
            for idx in 0..iov_count {
                let Some(entry_offset) = idx
                    .checked_mul(8)
                    .and_then(|off| iovs_base.checked_add(off))
                else {
                    return WASI_EFAULT;
                };
                let Some(entry_end) = entry_offset.checked_add(8) else {
                    return WASI_EFAULT;
                };
                let Some(entry) = mem.get(entry_offset..entry_end) else {
                    return WASI_EFAULT;
                };
                let buf_ptr = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
                let buf_len = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);

                if buf_ptr.checked_add(buf_len).is_none() {
                    return WASI_EFAULT;
                }
                let buf_start = buf_ptr as usize;
                let Some(buf_end) = buf_start.checked_add(buf_len as usize) else {
                    return WASI_EFAULT;
                };
                let Some(chunk) = mem.get(buf_start..buf_end) else {
                    return WASI_EFAULT;
                };

                if fd == 1 {
                    state.output.write_stdout(chunk);
                } else {
                    state.output.write_stderr(chunk);
                }
                total_written = total_written.saturating_add(buf_len);
            }

            mem[nwritten_base..nwritten_end].copy_from_slice(&total_written.to_le_bytes());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wasm::WasmiRuntime;

    fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
        loop {
            let mut byte = (val & 0x7f) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn push_sleb_i32(out: &mut Vec<u8>, mut val: i32) {
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
            if done {
                out.push(byte);
                break;
            }
            out.push(byte | 0x80);
        }
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_uleb(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_uleb(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    /// Builds a 1-page (64 KiB) WASI module whose `main() -> i32` initializes optional data
    /// bytes at offset `0` and invokes `fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)`,
    /// returning the WASI errno.
    fn build_fd_write_probe_module(
        fd: i32,
        iovs_ptr: u32,
        iovs_len: i32,
        nwritten_ptr: u32,
        initial_mem_at_0: &[u8],
    ) -> Vec<u8> {
        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section: 0 = (i32, i32, i32, i32) -> i32, 1 = () -> i32
        push_section(
            &mut wasm,
            1,
            &[
                2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f,
            ],
        );
        // Import section: func 0 = wasi_snapshot_preview1::fd_write (type 0)
        let mut imports = vec![1];
        push_str(&mut imports, "wasi_snapshot_preview1");
        push_str(&mut imports, "fd_write");
        imports.extend_from_slice(&[0x00, 0x00]);
        push_section(&mut wasm, 2, &imports);
        // Function section: func 1 = main (type 1)
        push_section(&mut wasm, 3, &[1, 1]);
        // Memory section: 1 memory, min 1 page (65536 bytes)
        push_section(&mut wasm, 5, &[1, 0x00, 1]);
        // Export section: "memory" -> mem 0, "main" -> func 1
        let mut exports = vec![2];
        push_str(&mut exports, "memory");
        exports.extend_from_slice(&[0x02, 0x00]);
        push_str(&mut exports, "main");
        exports.extend_from_slice(&[0x00, 0x01]);
        push_section(&mut wasm, 7, &exports);
        // Code section: call fd_write(fd, iovs_ptr, iovs_len, nwritten_ptr)
        let mut body = vec![0x00]; // 0 locals
        body.push(0x41);
        push_sleb_i32(&mut body, fd);
        body.push(0x41);
        push_sleb_i32(&mut body, iovs_ptr as i32);
        body.push(0x41);
        push_sleb_i32(&mut body, iovs_len);
        body.push(0x41);
        push_sleb_i32(&mut body, nwritten_ptr as i32);
        body.extend_from_slice(&[0x10, 0x00, 0x0b]); // call 0, end
        let mut code = vec![1];
        push_uleb(&mut code, body.len() as u32);
        code.extend_from_slice(&body);
        push_section(&mut wasm, 10, &code);
        // Data section: active segment at offset 0
        if !initial_mem_at_0.is_empty() {
            let mut data = vec![1, 0x00, 0x41, 0x00, 0x0b];
            push_uleb(&mut data, initial_mem_at_0.len() as u32);
            data.extend_from_slice(initial_mem_at_0);
            push_section(&mut wasm, 11, &data);
        }
        wasm
    }

    fn iovec_bytes(buf_ptr: u32, buf_len: u32) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&buf_ptr.to_le_bytes());
        out[4..8].copy_from_slice(&buf_len.to_le_bytes());
        out
    }

    #[test]
    fn fd_write_rejects_huge_buf_len_with_efault_without_allocating() {
        // 1-page module passing buf_len = 0x7FFF_FFFF (2 GiB - 1) must return WASI_EFAULT
        // with zero host heap allocation.
        let iov = iovec_bytes(0, 0x7FFF_FFFF);
        let wasm = build_fd_write_probe_module(1, 0, 1, 16, &iov);
        let report = WasmiRuntime::new()
            .execute_wasi_module(
                &wasm,
                &WasmExecutionLimits::default(),
                &WasiHostConfig::default(),
            )
            .expect("host call should return WASI errno cleanly");
        assert_eq!(report.output.as_deref(), Some("21")); // WASI_EFAULT
        assert!(report.stdout.is_empty());
    }

    #[test]
    fn fd_write_rejects_excessive_and_negative_iov_count_with_einval() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default();
        let host = WasiHostConfig::default();

        for bad_iovs_len in [1_000_000i32, (MAX_WASI_IOVS as i32) + 1, -1, i32::MIN] {
            let wasm = build_fd_write_probe_module(1, 0, bad_iovs_len, 16, &[]);
            let report = runtime
                .execute_wasi_module(&wasm, &limits, &host)
                .expect("excessive iov_count must return WASI_EINVAL cleanly");
            assert_eq!(
                report.output.as_deref(),
                Some("28"), // WASI_EINVAL
                "expected WASI_EINVAL for iovs_len={bad_iovs_len}"
            );
        }
    }

    #[test]
    fn fd_write_handles_zero_length_iovecs_at_valid_and_boundary_offsets() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default();
        let host = WasiHostConfig::default();

        // buf_len == 0 at offset 0 -> WASI_ESUCCESS
        let iov_zero = iovec_bytes(0, 0);
        let report_zero = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0, 1, 16, &iov_zero),
                &limits,
                &host,
            )
            .expect("zero-length iovec at offset 0 should succeed");
        assert_eq!(report_zero.output.as_deref(), Some("0"));
        assert!(report_zero.stdout.is_empty());

        // buf_len == 0 at exact end of 1-page memory (65536) -> WASI_ESUCCESS
        let iov_end = iovec_bytes(65_536, 0);
        let report_end = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0, 1, 16, &iov_end),
                &limits,
                &host,
            )
            .expect("zero-length iovec at exact end-of-memory should succeed");
        assert_eq!(report_end.output.as_deref(), Some("0"));

        // buf_len == 0 past end of 1-page memory (65537) -> WASI_EFAULT
        let iov_past = iovec_bytes(65_537, 0);
        let report_past = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0, 1, 16, &iov_past),
                &limits,
                &host,
            )
            .expect("zero-length iovec past end-of-memory should return EFAULT");
        assert_eq!(report_past.output.as_deref(), Some("21"));

        // iov_count == 0 at exact end-of-memory (65536) -> WASI_ESUCCESS
        let report_empty_end = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 65_536, 0, 16, &[]),
                &limits,
                &host,
            )
            .expect("empty iov array at end-of-memory should succeed");
        assert_eq!(report_empty_end.output.as_deref(), Some("0"));
    }

    #[test]
    fn fd_write_rejects_u32_overflow_in_buf_iovs_and_nwritten_pointers() {
        let runtime = WasmiRuntime::new();
        let limits = WasmExecutionLimits::default();
        let host = WasiHostConfig::default();

        // buf_ptr + buf_len wraps u32 (0xFFFF_FFF0 + 0x20)
        let iov_wrap = iovec_bytes(0xFFFF_FFF0, 0x20);
        let r1 = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0, 1, 16, &iov_wrap),
                &limits,
                &host,
            )
            .expect("u32 overflow on buf_ptr + buf_len must return EFAULT");
        assert_eq!(r1.output.as_deref(), Some("21"));

        // iovs_ptr + i * 8 wraps u32 (0xFFFF_FFFC + 8)
        let r2 = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0xFFFF_FFFC, 1, 16, &[]),
                &limits,
                &host,
            )
            .expect("u32 overflow on iovs_ptr + 8 must return EFAULT");
        assert_eq!(r2.output.as_deref(), Some("21"));

        // nwritten_ptr + 4 wraps u32 (0xFFFF_FFFE + 4)
        let r3 = runtime
            .execute_wasi_module(
                &build_fd_write_probe_module(1, 0, 0, 0xFFFF_FFFE, &[]),
                &limits,
                &host,
            )
            .expect("u32 overflow on nwritten_ptr + 4 must return EFAULT");
        assert_eq!(r3.output.as_deref(), Some("21"));
    }

    #[test]
    fn fd_write_preserves_valid_multi_iovec_writes_and_charges_per_iovec_fuel() {
        let runtime = WasmiRuntime::new();
        // Memory layout: [0..8] iov0 -> (32, 5) "hello", [8..16] iov1 -> (37, 6) " world",
        // [16..20] nwritten, [32..43] "hello world".
        let mut mem = vec![0u8; 43];
        mem[0..8].copy_from_slice(&iovec_bytes(32, 5));
        mem[8..16].copy_from_slice(&iovec_bytes(37, 6));
        mem[32..43].copy_from_slice(b"hello world");

        let wasm = build_fd_write_probe_module(1, 0, 2, 16, &mem);
        let report = runtime
            .execute_wasi_module(
                &wasm,
                &WasmExecutionLimits::default(),
                &WasiHostConfig {
                    max_output_bytes: 8,
                    ..WasiHostConfig::default()
                },
            )
            .expect("valid multi-iovec write should succeed");
        assert_eq!(report.output.as_deref(), Some("0"));
        assert_eq!(report.stdout, "hello wo");
        assert!(report.truncated);

        // Verify per-iovec fuel charging: 1024 zero-length iovecs must consume at least
        // 1024 * WASI_FD_WRITE_IOV_FUEL_COST fuel in a single call.
        let zero_iovs_wasm = build_fd_write_probe_module(1, 0, MAX_WASI_IOVS as i32, 16, &[]);
        let fuel_report = runtime
            .execute_wasi_module(
                &zero_iovs_wasm,
                &WasmExecutionLimits::default(),
                &WasiHostConfig::default(),
            )
            .expect("1024 zero-length iovecs within budget should succeed");
        assert_eq!(fuel_report.output.as_deref(), Some("0"));
        assert!(
            fuel_report.fuel_consumed >= (MAX_WASI_IOVS as u64) * WASI_FD_WRITE_IOV_FUEL_COST,
            "expected per-iovec fuel >= {}, got {}",
            (MAX_WASI_IOVS as u64) * WASI_FD_WRITE_IOV_FUEL_COST,
            fuel_report.fuel_consumed
        );
    }
}
