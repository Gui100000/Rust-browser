//! Bounded, stateful RFC 6455 client-to-server WebSocket message reader.

use std::io::{ErrorKind, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use super::types::{
    DEFAULT_MAX_WS_FRAGMENTS, MAX_CLIENT_FRAME_HEADER_BYTES, WsFrame, WsOpcode, WsReadError,
};

/// Read chunk size used by [`WsMessageReader`] when filling its bounded internal buffer.
const WS_READ_CHUNK_BYTES: usize = 4096;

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
