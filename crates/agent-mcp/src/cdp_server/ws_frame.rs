//! Bounded, zero-dependency Pure-Rust RFC 6455 WebSocket frame reader and writer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, ErrorKind, Read, Write};

/// RFC 6455 WebSocket frame opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsOpcode {
    /// `0x0` Continuation frame.
    Continuation,
    /// `0x1` UTF-8 text frame.
    Text,
    /// `0x2` Binary frame.
    Binary,
    /// `0x8` Connection Close control frame.
    Close,
    /// `0x9` Ping control frame.
    Ping,
    /// `0xA` Pong control frame.
    Pong,
}

impl WsOpcode {
    /// Parses a 4-bit RFC 6455 opcode.
    #[must_use]
    pub const fn from_byte(raw: u8) -> Option<Self> {
        match raw {
            0x0 => Some(Self::Continuation),
            0x1 => Some(Self::Text),
            0x2 => Some(Self::Binary),
            0x8 => Some(Self::Close),
            0x9 => Some(Self::Ping),
            0xA => Some(Self::Pong),
            _ => None,
        }
    }

    /// Returns the 4-bit wire opcode byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::Continuation => 0x0,
            Self::Text => 0x1,
            Self::Binary => 0x2,
            Self::Close => 0x8,
            Self::Ping => 0x9,
            Self::Pong => 0xA,
        }
    }

    /// Returns `true` if this opcode is a WebSocket control frame (`Close`, `Ping`, `Pong`).
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Decoded RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    /// Whether this frame has the `FIN` bit set.
    pub fin: bool,
    /// Frame opcode.
    pub opcode: WsOpcode,
    /// Unmasked payload bytes.
    pub payload: Vec<u8>,
}

/// Errors returned while reading a client-to-server RFC 6455 WebSocket frame.
#[derive(Debug)]
pub enum WsReadError {
    /// Underlying socket I/O error.
    Io(io::Error),
    /// Clean EOF from peer.
    Eof,
    /// Client sent an unmasked frame (violating RFC 6455 Section 5.1).
    UnmaskedClientFrame,
    /// Declared payload length exceeded `max_frame_bytes` before allocation.
    FrameTooLarge {
        /// Maximum permitted payload size in bytes.
        max_bytes: usize,
    },
    /// Unknown or unsupported opcode.
    InvalidOpcode(u8),
    /// General RFC 6455 framing violation (e.g., fragmented control frame or reserved bits).
    ProtocolError(&'static str),
}

impl From<io::Error> for WsReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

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
        127 => {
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
        _ => unreachable!(),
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

/// Reads a complete client-to-server WebSocket message, reassembling fragmented `Continuation`
/// frames up to `max_frame_bytes`. Control frames (`Ping`, `Pong`, `Close`) are returned directly.
///
/// # Errors
/// Returns [`WsReadError`] on EOF, I/O error, oversized message, or protocol error.
pub fn read_client_message<R: Read>(
    stream: &mut R,
    max_frame_bytes: usize,
) -> Result<WsFrame, WsReadError> {
    let first = read_client_frame(stream, max_frame_bytes)?;
    if first.opcode.is_control() || first.fin {
        if first.opcode == WsOpcode::Continuation {
            return Err(WsReadError::ProtocolError(
                "unexpected continuation frame without initial data frame",
            ));
        }
        return Ok(first);
    }

    let initial_opcode = first.opcode;
    let mut assembled = first.payload;
    loop {
        let next = read_client_frame(stream, max_frame_bytes)?;
        if next.opcode.is_control() {
            return Ok(next);
        }
        if next.opcode != WsOpcode::Continuation {
            return Err(WsReadError::ProtocolError(
                "expected continuation frame during fragmented message",
            ));
        }
        if assembled.len().saturating_add(next.payload.len()) > max_frame_bytes {
            return Err(WsReadError::FrameTooLarge {
                max_bytes: max_frame_bytes,
            });
        }
        assembled.extend_from_slice(&next.payload);
        if next.fin {
            return Ok(WsFrame {
                fin: true,
                opcode: initial_opcode,
                payload: assembled,
            });
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_masked_client_frame(
        fin: bool,
        opcode: WsOpcode,
        mask: [u8; 4],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | opcode.as_byte());
        if payload.len() <= 125 {
            out.push(0x80 | (payload.len() as u8));
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[test]
    fn masked_client_text_frame_roundtrips() {
        let wire = encode_masked_client_frame(
            true,
            WsOpcode::Text,
            [0x37, 0xFA, 0x21, 0x3D],
            br#"{"id":1,"method":"Browser.getVersion"}"#,
        );
        let mut cursor = io::Cursor::new(wire);
        let frame = read_client_message(&mut cursor, 4096).expect("valid frame");
        assert!(frame.fin);
        assert_eq!(frame.opcode, WsOpcode::Text);
        assert_eq!(frame.payload, br#"{"id":1,"method":"Browser.getVersion"}"#);
    }

    #[test]
    fn unmasked_client_frame_is_rejected() {
        let wire = vec![0x81, 0x02, b'h', b'i'];
        let mut cursor = io::Cursor::new(wire);
        let err = read_client_frame(&mut cursor, 4096);
        assert!(matches!(err, Err(WsReadError::UnmaskedClientFrame)));
    }

    #[test]
    fn oversized_client_frame_rejected_before_allocation() {
        // Claims 65000 bytes payload with 16-bit extended length, limit is 128 bytes.
        let wire = vec![0x81, 0x80 | 126, 0xFD, 0xE8, 0, 0, 0, 0];
        let mut cursor = io::Cursor::new(wire);
        let err = read_client_frame(&mut cursor, 128);
        assert!(matches!(
            err,
            Err(WsReadError::FrameTooLarge { max_bytes: 128 })
        ));
    }
}
