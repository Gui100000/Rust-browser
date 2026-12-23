//! Bounded, zero-dependency Pure-Rust RFC 6455 WebSocket frame reader and writer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod codec;
mod reader;
#[cfg(test)]
mod tests;
mod types;

pub use codec::{
    read_client_frame, read_client_message, write_server_close, write_server_frame,
    write_server_pong, write_server_text,
};
pub use reader::WsMessageReader;
pub use types::{DEFAULT_MAX_WS_FRAGMENTS, WsFrame, WsOpcode, WsReadError};
