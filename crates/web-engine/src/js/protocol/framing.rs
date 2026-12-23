//! 4-byte big-endian length-prefixed `serde_json` IPC framing and byte zeroization.

use std::io::{self, Read, Write};

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Hard ceiling on a single IPC frame payload in bytes (`16 MiB`).
pub(in crate::js) const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub(super) fn wipe_bytes(buf: &mut Vec<u8>) {
    for byte in buf.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(buf.as_slice());
    buf.clear();
}

/// Serializes `msg` as a 4-byte big-endian length-prefixed JSON frame and flushes `writer`.
pub(in crate::js) fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    msg: &T,
    max_bytes: usize,
) -> io::Result<()> {
    let mut payload = serde_json::to_vec(msg).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to serialize IPC frame: {err}"),
        )
    })?;
    if payload.is_empty() || payload.len() > max_bytes {
        let len = payload.len();
        wipe_bytes(&mut payload);
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame size {len} bytes is outside allowed range 1..={max_bytes}"),
        ));
    }
    let len_u32 = match u32::try_from(payload.len()) {
        Ok(val) => val,
        Err(_) => {
            wipe_bytes(&mut payload);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC frame length exceeds u32::MAX",
            ));
        }
    };
    let write_res = writer
        .write_all(&len_u32.to_be_bytes())
        .and_then(|()| writer.write_all(&payload))
        .and_then(|()| writer.flush());
    wipe_bytes(&mut payload);
    write_res
}

/// Reads a 4-byte big-endian length-prefixed JSON frame from `reader`.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub(in crate::js) fn read_frame<R: Read, T: DeserializeOwned>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<T>> {
    let mut header = [0u8; 4];
    let mut read_so_far = 0usize;
    while read_so_far < 4 {
        match reader.read(&mut header[read_so_far..]) {
            Ok(0) => {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated IPC frame length header",
                ));
            }
            Ok(n) => read_so_far += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }

    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame length {len} bytes is outside allowed range 1..={max_bytes}"),
        ));
    }

    let mut payload = vec![0u8; len];
    if let Err(err) = reader.read_exact(&mut payload) {
        wipe_bytes(&mut payload);
        return Err(err);
    }

    let decoded = serde_json::from_slice::<T>(&payload).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to deserialize IPC frame: {err}"),
        )
    });
    wipe_bytes(&mut payload);
    decoded.map(Some)
}
