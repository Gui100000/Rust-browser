//! Core RFC 6455 WebSocket frame types, constants, and error definitions.

use std::io;

/// Default maximum number of fragments permitted in a single reassembled WebSocket message.
pub const DEFAULT_MAX_WS_FRAGMENTS: usize = 64;

/// Maximum RFC 6455 client-to-server frame header size (2 base + 8 extended length + 4 mask).
pub(super) const MAX_CLIENT_FRAME_HEADER_BYTES: usize = 14;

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

impl From<io::Error> for WsReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}
