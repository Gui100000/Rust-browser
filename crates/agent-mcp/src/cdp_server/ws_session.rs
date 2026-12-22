//! Bounded RFC 6455 WebSocket handshake and frame session.
//!
//! When the opt-in `cdp-tungstenite` feature is enabled (ADR 0006), delegates handshake
//! derivation and framing to `tungstenite` (`default-features = false, features = ["handshake"]`).
//! Otherwise falls back to the zero-dependency Pure-Rust `sha1` + `ws_frame` implementation so
//! `--no-default-features` and default workspace builds remain free of `tungstenite`/`http`/`bytes`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, ErrorKind, Read};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::AtomicBool;

#[cfg(feature = "cdp-tungstenite")]
use tungstenite::Error as WsError;
#[cfg(feature = "cdp-tungstenite")]
use tungstenite::handshake::derive_accept_key;
#[cfg(feature = "cdp-tungstenite")]
use tungstenite::protocol::WebSocketConfig;
#[cfg(feature = "cdp-tungstenite")]
use tungstenite::protocol::frame::coding::{CloseCode, Control, Data, OpCode};
#[cfg(feature = "cdp-tungstenite")]
use tungstenite::protocol::frame::{CloseFrame, Frame, FrameSocket, Utf8Bytes};

#[cfg(not(feature = "cdp-tungstenite"))]
use super::ws_frame::{
    WsMessageReader, WsReadError, write_server_close, write_server_pong, write_server_text,
};

/// Default maximum number of fragments permitted in a single reassembled WebSocket message.
pub const DEFAULT_MAX_WS_FRAGMENTS: usize = 64;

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
    #[cfg(not(feature = "cdp-tungstenite"))]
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
    #[cfg(not(feature = "cdp-tungstenite"))]
    #[must_use]
    pub const fn is_control(self) -> bool {
        matches!(self, Self::Close | Self::Ping | Self::Pong)
    }
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for a client `Sec-WebSocket-Key`.
#[cfg(feature = "cdp-tungstenite")]
#[must_use]
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    derive_accept_key(sec_websocket_key.trim().as_bytes())
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value for a client `Sec-WebSocket-Key`.
#[cfg(not(feature = "cdp-tungstenite"))]
#[must_use]
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    super::sha1::compute_websocket_accept(sec_websocket_key)
}

/// Inbound client WebSocket event decoded by [`CdpWsSession`].
pub(crate) enum WsClientEvent {
    Text(String),
    Ping(Vec<u8>),
    Pong,
    Close(u16),
    Binary,
    IdleTick,
    ProtocolViolation(u16),
    Disconnected,
}

#[cfg(feature = "cdp-tungstenite")]
struct InFlightText {
    payload: Vec<u8>,
    fragments: usize,
}

/// Server-side RFC 6455 WebSocket session backed by `tungstenite::protocol::frame::FrameSocket`
/// with explicit [`WebSocketConfig`] size/masking limits and fragment flood protection.
#[cfg(feature = "cdp-tungstenite")]
pub(crate) struct CdpWsSession {
    socket: FrameSocket<TcpStream>,
    config: WebSocketConfig,
    in_flight: Option<InFlightText>,
}

#[cfg(feature = "cdp-tungstenite")]
impl CdpWsSession {
    pub(crate) fn new(stream: TcpStream, max_frame_bytes: usize) -> Self {
        let config = WebSocketConfig::default()
            .max_frame_size(Some(max_frame_bytes))
            .max_message_size(Some(max_frame_bytes))
            .accept_unmasked_frames(false);
        Self {
            socket: FrameSocket::new(stream),
            config,
            in_flight: None,
        }
    }

    pub(crate) fn stream_mut(&mut self) -> &mut TcpStream {
        self.socket.get_mut()
    }

    pub(crate) fn read_event(&mut self, _shutdown: &AtomicBool) -> WsClientEvent {
        loop {
            let frame = match self.socket.read(self.config.max_frame_size) {
                Ok(Some(frame)) => frame,
                Ok(None) => return WsClientEvent::Disconnected,
                Err(WsError::Io(ref err)) if err.kind() == ErrorKind::Interrupted => continue,
                Err(WsError::Io(ref err))
                    if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
                {
                    return WsClientEvent::IdleTick;
                }
                Err(WsError::Capacity(_)) => return WsClientEvent::ProtocolViolation(1009),
                Err(WsError::Utf8(_)) => return WsClientEvent::ProtocolViolation(1007),
                Err(WsError::Protocol(_)) => return WsClientEvent::ProtocolViolation(1002),
                Err(_) => return WsClientEvent::Disconnected,
            };

            let hdr = frame.header().clone();
            if hdr.rsv1 || hdr.rsv2 || hdr.rsv3 {
                return WsClientEvent::ProtocolViolation(1002);
            }

            let mut payload = frame.into_payload().to_vec();
            if !self.config.accept_unmasked_frames {
                let Some(mask) = hdr.mask else {
                    return WsClientEvent::ProtocolViolation(1002);
                };
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[i & 3];
                }
            }

            match hdr.opcode {
                OpCode::Control(ctrl) => {
                    if !hdr.is_final || payload.len() > 125 {
                        return WsClientEvent::ProtocolViolation(1002);
                    }
                    return match ctrl {
                        Control::Ping => WsClientEvent::Ping(payload),
                        Control::Pong => WsClientEvent::Pong,
                        Control::Close => {
                            WsClientEvent::Close(validate_client_close_payload(&payload))
                        }
                        Control::Reserved(_) => WsClientEvent::ProtocolViolation(1002),
                    };
                }
                OpCode::Data(data) => {
                    let max_msg = self.config.max_message_size.unwrap_or(usize::MAX);
                    match (data, self.in_flight.as_mut()) {
                        (Data::Binary, None) => return WsClientEvent::Binary,
                        (Data::Binary | Data::Text, Some(_))
                        | (Data::Continue, None)
                        | (Data::Reserved(_), _) => {
                            return WsClientEvent::ProtocolViolation(1002);
                        }
                        (Data::Text, None) => {
                            if payload.len() > max_msg {
                                return WsClientEvent::ProtocolViolation(1009);
                            }
                            if hdr.is_final {
                                return match String::from_utf8(payload) {
                                    Ok(text) => WsClientEvent::Text(text),
                                    Err(_) => WsClientEvent::ProtocolViolation(1007),
                                };
                            }
                            self.in_flight = Some(InFlightText {
                                payload,
                                fragments: 1,
                            });
                        }
                        (Data::Continue, Some(frag)) => {
                            frag.fragments += 1;
                            if frag.fragments > DEFAULT_MAX_WS_FRAGMENTS
                                || frag.payload.len().saturating_add(payload.len()) > max_msg
                            {
                                return WsClientEvent::ProtocolViolation(1009);
                            }
                            frag.payload.extend_from_slice(&payload);
                            if hdr.is_final
                                && let Some(done) = self.in_flight.take()
                            {
                                return match String::from_utf8(done.payload) {
                                    Ok(text) => WsClientEvent::Text(text),
                                    Err(_) => WsClientEvent::ProtocolViolation(1007),
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    pub(crate) fn send_text(&mut self, text: &str) -> io::Result<()> {
        let frame = Frame::message(text.to_owned(), OpCode::Data(Data::Text), true);
        self.socket
            .send(frame)
            .map_err(|err| io::Error::other(err.to_string()))
    }

    pub(crate) fn send_pong(&mut self, payload: Vec<u8>) -> io::Result<()> {
        self.socket
            .send(Frame::pong(payload))
            .map_err(|err| io::Error::other(err.to_string()))
    }

    pub(crate) fn close_gracefully(&mut self, status_code: u16) {
        let close = CloseFrame {
            code: CloseCode::from(status_code),
            reason: Utf8Bytes::default(),
        };
        let _ = self.socket.send(Frame::close(Some(close)));
        drain_and_shutdown(self.socket.get_mut());
    }
}

/// Server-side RFC 6455 WebSocket session backed by the zero-dependency Pure-Rust
/// [`WsMessageReader`] fallback (active when `cdp-tungstenite` is disabled).
#[cfg(not(feature = "cdp-tungstenite"))]
pub(crate) struct CdpWsSession {
    stream: TcpStream,
    reader: WsMessageReader,
}

#[cfg(not(feature = "cdp-tungstenite"))]
impl CdpWsSession {
    pub(crate) fn new(stream: TcpStream, max_frame_bytes: usize) -> Self {
        Self {
            stream,
            reader: WsMessageReader::new(max_frame_bytes),
        }
    }

    pub(crate) fn stream_mut(&mut self) -> &mut TcpStream {
        &mut self.stream
    }

    pub(crate) fn read_event(&mut self, shutdown: &AtomicBool) -> WsClientEvent {
        match self.reader.read_message(&mut self.stream, shutdown) {
            Ok(frame) => match frame.opcode {
                WsOpcode::Ping => WsClientEvent::Ping(frame.payload),
                WsOpcode::Pong => WsClientEvent::Pong,
                WsOpcode::Close => {
                    WsClientEvent::Close(validate_client_close_payload(&frame.payload))
                }
                WsOpcode::Binary | WsOpcode::Continuation => WsClientEvent::Binary,
                WsOpcode::Text => match String::from_utf8(frame.payload) {
                    Ok(text) => WsClientEvent::Text(text),
                    Err(_) => WsClientEvent::ProtocolViolation(1007),
                },
            },
            Err(WsReadError::Io(ref err))
                if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                WsClientEvent::IdleTick
            }
            Err(WsReadError::FrameTooLarge { .. } | WsReadError::TooManyFragments { .. }) => {
                WsClientEvent::ProtocolViolation(1009)
            }
            Err(
                WsReadError::UnmaskedClientFrame
                | WsReadError::ProtocolError(_)
                | WsReadError::InvalidOpcode(_),
            ) => WsClientEvent::ProtocolViolation(1002),
            Err(WsReadError::Shutdown | WsReadError::Eof | WsReadError::Io(_)) => {
                WsClientEvent::Disconnected
            }
        }
    }

    pub(crate) fn send_text(&mut self, text: &str) -> io::Result<()> {
        write_server_text(&mut self.stream, text)
    }

    pub(crate) fn send_pong(&mut self, payload: Vec<u8>) -> io::Result<()> {
        write_server_pong(&mut self.stream, &payload)
    }

    pub(crate) fn close_gracefully(&mut self, status_code: u16) {
        let _ = write_server_close(&mut self.stream, status_code);
        drain_and_shutdown(&mut self.stream);
    }
}

fn drain_and_shutdown(stream: &mut TcpStream) {
    let _ = stream.shutdown(Shutdown::Write);
    // Drain a small bounded amount of already-buffered client bytes so closing
    // the socket does not emit a TCP RST that clobbers the Close frame.
    let _ = stream.set_nonblocking(true);
    let mut drain_buf = [0u8; 256];
    let _ = stream.read(&mut drain_buf);
}

const fn is_valid_rfc6455_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1011 | 3000..=4999)
}

fn validate_client_close_payload(payload: &[u8]) -> u16 {
    match payload.len() {
        0 => 1000,
        1 => 1002,
        _ => {
            let code = u16::from_be_bytes([payload[0], payload[1]]);
            if !is_valid_rfc6455_close_code(code) {
                return 1002;
            }
            if std::str::from_utf8(&payload[2..]).is_err() {
                return 1007;
            }
            1000
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn websocket_accept_matches_rfc6455_example() {
        // RFC 6455 Section 1.3 canonical test vector.
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }
}
