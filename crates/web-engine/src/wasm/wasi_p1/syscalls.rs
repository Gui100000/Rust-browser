//! Capability-scoped `wasi_snapshot_preview1` syscall host-function registrations.

use std::time::{SystemTime, UNIX_EPOCH};

use super::memory::{get_memory, write_string_table, write_u32_le, write_u64_le};
use super::types::{
    MAX_WASI_IOVS, WASI_EACCES, WASI_EBADF, WASI_EFAULT, WASI_EINVAL, WASI_ENAMETOOLONG,
    WASI_ENOENT, WASI_ENOSYS, WASI_ENOTCAPABLE, WASI_ESUCCESS, WASI_FD_WRITE_IOV_FUEL_COST,
    WASI_FILETYPE_CHARACTER_DEVICE, WASI_FILETYPE_DIRECTORY, WASI_PREOPENTYPE_DIR, WasiProcExit,
    WasiStoreState,
};

/// Registers capability-scoped Pure-Rust `wasi_snapshot_preview1` host bindings on `linker`.
pub(in crate::wasm) fn register_wasi_preview1(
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
