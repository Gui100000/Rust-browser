//! Bounded, zero-dependency Pure-Rust RFC 6455 WebSocket frame reader and writer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, ErrorKind, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};

/// Default maximum number of fragments permitted in a single reassembled WebSocket message.
pub const DEFAULT_MAX_WS_FRAGMENTS: usize = 64;

/// Maximum RFC 6455 client-to-server frame header size (2 base + 8 extended length + 4 mask).
const MAX_CLIENT_FRAME_HEADER_BYTES: usize = 14;

/// Read chunk size used by [`WsMessageReader`] when filling its bounded internal buffer.
const WS_READ_CHUNK_BYTES: usize = 4096;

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
    /// Fragmented message exceeded the maximum permitted number of continuation frames.
    TooManyFragments {
        /// Maximum permitted fragment count per message.
        max_fragments: usize,
    },
    /// Reader stopped cleanly because the server shutdown flag was signaled.
    Shutdown,
    /// Unknown or unsupported opcode.
    InvalidOpcode(u8),
    /// General RFC 6455 framing violation (e.g., fragmented control frame or reserved bits).
    ProtocolError(&'static str),
}

#[derive(Debug)]
struct InFlightFragment {
    opcode: WsOpcode,
    payload: Vec<u8>,
    fragment_count: usize,
}

/// Bounded, stateful RFC 6455 client-to-server WebSocket message reader.
///
/// Uses [`Read::read`] into an internal buffer capped at `max_frame_bytes + 14` bytes so
/// partial frame bytes and in-flight fragmented messages are preserved across
/// [`ErrorKind::WouldBlock`], [`ErrorKind::TimedOut`], [`ErrorKind::Interrupted`], and
/// interleaved control frames (`Ping`, `Pong`, `Close`). Enforces a per-message fragment
/// limit and polls `shutdown` during reassembly to defend against zero-byte continuation
/// floods.
#[derive(Debug)]
pub struct WsMessageReader {
    max_frame_bytes: usize,
    max_fragments: usize,
    buf: Vec<u8>,
    pos: usize,
    fragmented: Option<InFlightFragment>,
}

impl WsMessageReader {
    /// Creates a new stateful reader with [`DEFAULT_MAX_WS_FRAGMENTS`] as the fragment cap.
    #[must_use]
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self::with_limits(max_frame_bytes, DEFAULT_MAX_WS_FRAGMENTS)
    }

    /// Creates a new stateful reader with explicit payload byte and fragment count limits.
    #[must_use]
    pub const fn with_limits(max_frame_bytes: usize, max_fragments: usize) -> Self {
        Self {
            max_frame_bytes,
            max_fragments,
            buf: Vec::new(),
            pos: 0,
            fragmented: None,
        }
    }

    /// Returns the maximum number of unread bytes retained in the internal buffer.
    #[must_use]
    pub const fn max_buffered_bytes(&self) -> usize {
        self.max_frame_bytes
            .saturating_add(MAX_CLIENT_FRAME_HEADER_BYTES)
    }

    /// Returns the number of currently buffered unread bytes.
    #[must_use]
    pub fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn compact_if_needed(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    fn try_parse_frame(&mut self) -> Result<Option<WsFrame>, WsReadError> {
        let unread = &self.buf[self.pos..];
        if unread.len() < 2 {
            return Ok(None);
        }

        let header0 = unread[0];
        let header1 = unread[1];
        let fin = (header0 & 0x80) != 0;
        let rsv = header0 & 0x70;
        if rsv != 0 {
            return Err(WsReadError::ProtocolError("non-zero RSV bits unsupported"));
        }

        let raw_opcode = header0 & 0x0F;
        let opcode =
            WsOpcode::from_byte(raw_opcode).ok_or(WsReadError::InvalidOpcode(raw_opcode))?;

        let masked = (header1 & 0x80) != 0;
        if !masked {
            return Err(WsReadError::UnmaskedClientFrame);
        }

        let len_code = header1 & 0x7F;
        let (payload_len, header_len): (usize, usize) = match len_code {
            0..=125 => (usize::from(len_code), 2),
            126 => {
                if unread.len() < 4 {
                    return Ok(None);
                }
                let ext = [unread[2], unread[3]];
                (usize::from(u16::from_be_bytes(ext)), 4)
            }
            _ => {
                if unread.len() < 10 {
                    return Ok(None);
                }
                let ext = [
                    unread[2], unread[3], unread[4], unread[5], unread[6], unread[7], unread[8],
                    unread[9],
                ];
                let raw = u64::from_be_bytes(ext);
                if (raw & (1u64 << 63)) != 0 {
                    return Err(WsReadError::ProtocolError(
                        "most significant bit of 64-bit length must be zero",
                    ));
                }
                let len = usize::try_from(raw).map_err(|_| WsReadError::FrameTooLarge {
                    max_bytes: self.max_frame_bytes,
                })?;
                (len, 10)
            }
        };

        if opcode.is_control() && (!fin || payload_len > 125) {
            return Err(WsReadError::ProtocolError(
                "control frames must not be fragmented and must be <= 125 bytes",
            ));
        }

        if payload_len > self.max_frame_bytes {
            return Err(WsReadError::FrameTooLarge {
                max_bytes: self.max_frame_bytes,
            });
        }

        let mask_end = header_len + 4;
        let total_len = mask_end
            .checked_add(payload_len)
            .ok_or(WsReadError::FrameTooLarge {
                max_bytes: self.max_frame_bytes,
            })?;
        if unread.len() < total_len {
            return Ok(None);
        }

        let mask_key = [
            unread[header_len],
            unread[header_len + 1],
            unread[header_len + 2],
            unread[header_len + 3],
        ];
        let mut payload = Vec::with_capacity(payload_len);
        for (idx, &byte) in unread[mask_end..total_len].iter().enumerate() {
            payload.push(byte ^ mask_key[idx & 3]);
        }

        self.pos += total_len;
        if self.pos >= self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }

        Ok(Some(WsFrame {
            fin,
            opcode,
            payload,
        }))
    }

    fn read_frame<R: Read>(
        &mut self,
        stream: &mut R,
        shutdown: &AtomicBool,
    ) -> Result<WsFrame, WsReadError> {
        let max_buf = self.max_buffered_bytes();
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return Err(WsReadError::Shutdown);
            }
            if let Some(frame) = self.try_parse_frame()? {
                return Ok(frame);
            }

            self.compact_if_needed();
            let remaining_cap = max_buf.saturating_sub(self.buf.len());
            if remaining_cap == 0 {
                return Err(WsReadError::FrameTooLarge {
                    max_bytes: self.max_frame_bytes,
                });
            }

            let mut chunk = [0u8; WS_READ_CHUNK_BYTES];
            let to_read = remaining_cap.min(chunk.len());
            match stream.read(&mut chunk[..to_read]) {
                Ok(0) => return Err(WsReadError::Eof),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(WsReadError::Io(err)),
            }
        }
    }

    /// Reads the next complete client-to-server WebSocket message or control frame.
    ///
    /// Partial frame bytes and in-flight fragmented data messages are preserved across
    /// `WouldBlock`, `TimedOut`, `Interrupted`, and interleaved control frames.
    ///
    /// # Errors
    /// Returns [`WsReadError`] on EOF, I/O timeout/error, shutdown, oversized frame,
    /// excessive continuation fragments, unmasked frame, invalid opcode, or protocol error.
    pub fn read_message<R: Read>(
        &mut self,
        stream: &mut R,
        shutdown: &AtomicBool,
    ) -> Result<WsFrame, WsReadError> {
        loop {
            if shutdown.load(Ordering::SeqCst) {
                return Err(WsReadError::Shutdown);
            }

            let frame = self.read_frame(stream, shutdown)?;

            if frame.opcode.is_control() {
                return Ok(frame);
            }

            match (&mut self.fragmented, frame.opcode) {
                (None, WsOpcode::Continuation) => {
                    return Err(WsReadError::ProtocolError(
                        "unexpected continuation frame without initial data frame",
                    ));
                }
                (None, WsOpcode::Text | WsOpcode::Binary) => {
                    if frame.fin {
                        return Ok(frame);
                    }
                    if self.max_fragments == 0 {
                        return Err(WsReadError::TooManyFragments {
                            max_fragments: self.max_fragments,
                        });
                    }
                    self.fragmented = Some(InFlightFragment {
                        opcode: frame.opcode,
                        payload: frame.payload,
                        fragment_count: 1,
                    });
                }
                (Some(_), WsOpcode::Text | WsOpcode::Binary) => {
                    return Err(WsReadError::ProtocolError(
                        "expected continuation frame during fragmented message",
                    ));
                }
                (Some(in_flight), WsOpcode::Continuation) => {
                    in_flight.fragment_count = in_flight.fragment_count.saturating_add(1);
                    if in_flight.fragment_count > self.max_fragments {
                        self.fragmented = None;
                        return Err(WsReadError::TooManyFragments {
                            max_fragments: self.max_fragments,
                        });
                    }
                    if in_flight.payload.len().saturating_add(frame.payload.len())
                        > self.max_frame_bytes
                    {
                        self.fragmented = None;
                        return Err(WsReadError::FrameTooLarge {
                            max_bytes: self.max_frame_bytes,
                        });
                    }
                    in_flight.payload.extend_from_slice(&frame.payload);
                    if frame.fin
                        && let Some(done) = self.fragmented.take()
                    {
                        return Ok(WsFrame {
                            fin: true,
                            opcode: done.opcode,
                            payload: done.payload,
                        });
                    }
                }
                (_, WsOpcode::Close | WsOpcode::Ping | WsOpcode::Pong) => return Ok(frame),
            }
        }
    }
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

    enum ReadStep {
        Bytes(Vec<u8>),
        Err(ErrorKind),
    }

    struct ScriptedReader {
        steps: std::collections::VecDeque<ReadStep>,
    }

    impl ScriptedReader {
        fn new(steps: Vec<ReadStep>) -> Self {
            Self {
                steps: steps.into(),
            }
        }
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                None => Ok(0),
                Some(ReadStep::Err(kind)) => Err(io::Error::new(kind, "scripted I/O error")),
                Some(ReadStep::Bytes(mut chunk)) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.steps.push_front(ReadStep::Bytes(chunk.split_off(n)));
                    }
                    Ok(n)
                }
            }
        }
    }

    #[test]
    fn stateful_reader_preserves_partial_frame_across_timeouts_and_interrupted() {
        let payload = br#"{"id":42,"method":"Browser.getVersion"}"#;
        let wire =
            encode_masked_client_frame(true, WsOpcode::Text, [0x11, 0x22, 0x33, 0x44], payload);
        // Split across base header, mask key, and payload with TimedOut, WouldBlock, and Interrupted.
        let mut scripted = ScriptedReader::new(vec![
            ReadStep::Bytes(wire[..1].to_vec()),
            ReadStep::Err(ErrorKind::TimedOut),
            ReadStep::Bytes(wire[1..4].to_vec()),
            ReadStep::Err(ErrorKind::WouldBlock),
            ReadStep::Err(ErrorKind::Interrupted),
            ReadStep::Bytes(wire[4..12].to_vec()),
            ReadStep::Err(ErrorKind::TimedOut),
            ReadStep::Bytes(wire[12..].to_vec()),
        ]);

        let shutdown = AtomicBool::new(false);
        let mut reader = WsMessageReader::new(4096);

        let err1 = reader.read_message(&mut scripted, &shutdown);
        assert!(matches!(err1, Err(WsReadError::Io(ref e)) if e.kind() == ErrorKind::TimedOut));
        assert_eq!(reader.buffered_len(), 1);

        let err2 = reader.read_message(&mut scripted, &shutdown);
        assert!(matches!(err2, Err(WsReadError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock));
        assert_eq!(reader.buffered_len(), 4);

        // Interrupted is retried transparently until the next TimedOut.
        let err3 = reader.read_message(&mut scripted, &shutdown);
        assert!(matches!(err3, Err(WsReadError::Io(ref e)) if e.kind() == ErrorKind::TimedOut));
        assert_eq!(reader.buffered_len(), 12);

        let frame = reader
            .read_message(&mut scripted, &shutdown)
            .expect("reassembled frame after split timeouts");
        assert!(frame.fin);
        assert_eq!(frame.opcode, WsOpcode::Text);
        assert_eq!(frame.payload, payload);
        assert_eq!(reader.buffered_len(), 0);
    }

    #[test]
    fn stateful_reader_preserves_fragments_across_interleaved_ping_and_timeouts() {
        let frag1 = encode_masked_client_frame(false, WsOpcode::Text, [1, 2, 3, 4], b"{\"id\":7,");
        let ping = encode_masked_client_frame(true, WsOpcode::Ping, [5, 6, 7, 8], b"keepalive");
        let frag2 = encode_masked_client_frame(
            true,
            WsOpcode::Continuation,
            [9, 10, 11, 12],
            b"\"method\":\"Browser.getVersion\"}",
        );

        let mut scripted = ScriptedReader::new(vec![
            ReadStep::Bytes(frag1),
            ReadStep::Err(ErrorKind::TimedOut),
            ReadStep::Bytes(ping),
            ReadStep::Err(ErrorKind::WouldBlock),
            ReadStep::Bytes(frag2),
        ]);

        let shutdown = AtomicBool::new(false);
        let mut reader = WsMessageReader::new(4096);

        // First call reads frag1, then hits TimedOut while waiting for continuation.
        let err1 = reader.read_message(&mut scripted, &shutdown);
        assert!(matches!(err1, Err(WsReadError::Io(ref e)) if e.kind() == ErrorKind::TimedOut));

        // Next call delivers the interleaved Ping without discarding frag1.
        let control = reader
            .read_message(&mut scripted, &shutdown)
            .expect("interleaved Ping frame");
        assert_eq!(control.opcode, WsOpcode::Ping);
        assert_eq!(control.payload, b"keepalive");

        // Next call hits WouldBlock, still preserving frag1.
        let err2 = reader.read_message(&mut scripted, &shutdown);
        assert!(matches!(err2, Err(WsReadError::Io(ref e)) if e.kind() == ErrorKind::WouldBlock));

        // Final call receives frag2 and yields the full reassembled Text message.
        let msg = reader
            .read_message(&mut scripted, &shutdown)
            .expect("reassembled Text message");
        assert!(msg.fin);
        assert_eq!(msg.opcode, WsOpcode::Text);
        assert_eq!(msg.payload, br#"{"id":7,"method":"Browser.getVersion"}"#);
    }

    #[test]
    fn stateful_reader_rejects_zero_byte_continuation_flood_at_fragment_cap() {
        let mut wire = encode_masked_client_frame(false, WsOpcode::Text, [1, 2, 3, 4], b"");
        // Send DEFAULT_MAX_WS_FRAGMENTS zero-byte continuations (total = cap + 1).
        for _ in 0..DEFAULT_MAX_WS_FRAGMENTS {
            wire.extend_from_slice(&encode_masked_client_frame(
                false,
                WsOpcode::Continuation,
                [5, 6, 7, 8],
                b"",
            ));
        }

        let mut cursor = io::Cursor::new(wire);
        let shutdown = AtomicBool::new(false);
        let mut reader = WsMessageReader::new(4096);

        let err = reader.read_message(&mut cursor, &shutdown);
        assert!(matches!(
            err,
            Err(WsReadError::TooManyFragments {
                max_fragments: DEFAULT_MAX_WS_FRAGMENTS
            })
        ));
    }

    #[test]
    fn stateful_reader_aborts_continuation_reassembly_on_shutdown() {
        let frag1 = encode_masked_client_frame(false, WsOpcode::Text, [1, 2, 3, 4], b"part1");
        let mut cursor = io::Cursor::new(frag1);
        let shutdown = AtomicBool::new(true);
        let mut reader = WsMessageReader::new(4096);

        let err = reader.read_message(&mut cursor, &shutdown);
        assert!(matches!(err, Err(WsReadError::Shutdown)));
    }

    #[test]
    fn stateful_reader_caps_buffered_bytes_to_max_frame_plus_header() {
        let reader = WsMessageReader::new(256);
        assert_eq!(reader.max_buffered_bytes(), 256 + 14);
    }
}
