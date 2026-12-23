//! Linear-memory read/write helpers for capability-scoped WASI Preview 1 host functions.

use super::types::{WASI_EINVAL, WASI_ESUCCESS, WasiStoreState};

pub(super) fn get_memory(caller: &mut wasmi::Caller<'_, WasiStoreState>) -> Option<wasmi::Memory> {
    caller
        .get_export("memory")
        .and_then(wasmi::Extern::into_memory)
}

pub(super) fn write_u32_le(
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

pub(super) fn write_u64_le(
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

pub(super) fn write_string_table(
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
