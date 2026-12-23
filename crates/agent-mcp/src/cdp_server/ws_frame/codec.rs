//! One-shot RFC 6455 client frame readers and server frame writers.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::AtomicBool;

use super::reader::WsMessageReader;
#[cfg(doc)]
use super::types::DEFAULT_MAX_WS_FRAGMENTS;
use super::types::{WsFrame, WsOpcode, WsReadError};

/// Reads a single masked client-to-server RFC 6455 WebSocket frame, enforcing `max_frame_bytes`
/// strictly BEFORE allocating the payload buffer.
///
/// # Errors
/// Returns [`WsReadError`] on EOF, I/O error, unmasked client frame, oversized frame, or
/// RFC 6455 protocol violation.
pub fn read_client_frame<R: Read>(
    stream: &mut R,
    max_frame_bytes: usize,
) -> Result<WsFrame, WsReadError> {
    let mut header = [0u8; 2];
    match stream.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Err(WsReadError::Eof),
        Err(err) => return Err(WsReadError::Io(err)),
    }

    let fin = (header[0] & 0x80) != 0;
    let rsv = header[0] & 0x70;
    if rsv != 0 {
        return Err(WsReadError::ProtocolError("non-zero RSV bits unsupported"));
    }

    let raw_opcode = header[0] & 0x0F;
    let opcode = WsOpcode::from_byte(raw_opcode).ok_or(WsReadError::InvalidOpcode(raw_opcode))?;

    let masked = (header[1] & 0x80) != 0;
    if !masked {
        return Err(WsReadError::UnmaskedClientFrame);
    }

    let len_code = header[1] & 0x7F;
    let payload_len: usize = match len_code {
        0..=125 => usize::from(len_code),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        _ => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            let raw = u64::from_be_bytes(ext);
            if (raw & (1u64 << 63)) != 0 {
                return Err(WsReadError::ProtocolError(
                    "most significant bit of 64-bit length must be zero",
                ));
            }
            usize::try_from(raw).map_err(|_| WsReadError::FrameTooLarge {
                max_bytes: max_frame_bytes,
            })?
        }
    };

    if opcode.is_control() && (!fin || payload_len > 125) {
        return Err(WsReadError::ProtocolError(
            "control frames must not be fragmented and must be <= 125 bytes",
        ));
    }

    if payload_len > max_frame_bytes {
        return Err(WsReadError::FrameTooLarge {
            max_bytes: max_frame_bytes,
        });
    }

    let mut mask_key = [0u8; 4];
    stream.read_exact(&mut mask_key)?;

    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload)?;
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask_key[idx & 3];
        }
    }

    Ok(WsFrame {
        fin,
        opcode,
        payload,
    })
}

/// Reads a complete client-to-server WebSocket message by delegating to [`WsMessageReader`],
/// reassembling fragmented `Continuation` frames up to `max_frame_bytes` and
/// [`DEFAULT_MAX_WS_FRAGMENTS`]. Control frames (`Ping`, `Pong`, `Close`) are returned directly.
///
/// Long-lived connections should instantiate [`WsMessageReader`] directly so partial frame
/// buffers and in-flight fragments persist across interleaved control frames and socket timeouts.
///
/// # Errors
/// Returns [`WsReadError`] on EOF, I/O error, oversized message, excessive fragments, or protocol
/// error.
pub fn read_client_message<R: Read>(
    stream: &mut R,
    max_frame_bytes: usize,
) -> Result<WsFrame, WsReadError> {
    let shutdown = AtomicBool::new(false);
    let mut reader = WsMessageReader::new(max_frame_bytes);
    reader.read_message(stream, &shutdown)
}

/// Writes an unmasked server-to-client RFC 6455 WebSocket frame (`FIN=1`) and flushes.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_server_frame<W: Write>(
    stream: &mut W,
    opcode: WsOpcode,
    payload: &[u8],
) -> io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | opcode.as_byte());
    let len = payload.len();
    if len <= 125 {
        header.push(len as u8);
    } else if len <= usize::from(u16::MAX) {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    stream.write_all(&header)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    stream.flush()
}

/// Writes an unmasked server-to-client UTF-8 text frame.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_server_text<W: Write>(stream: &mut W, text: &str) -> io::Result<()> {
    write_server_frame(stream, WsOpcode::Text, text.as_bytes())
}

/// Writes an unmasked server-to-client `Pong` frame.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_server_pong<W: Write>(stream: &mut W, payload: &[u8]) -> io::Result<()> {
    let bounded = &payload[..payload.len().min(125)];
    write_server_frame(stream, WsOpcode::Pong, bounded)
}

/// Writes an unmasked server-to-client `Close` frame with a 2-byte status code.
///
/// # Errors
/// Returns any underlying [`io::Error`].
pub fn write_server_close<W: Write>(stream: &mut W, status_code: u16) -> io::Result<()> {
    write_server_frame(stream, WsOpcode::Close, &status_code.to_be_bytes())
}
