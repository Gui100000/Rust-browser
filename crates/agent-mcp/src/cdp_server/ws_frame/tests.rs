use std::io::{self, ErrorKind, Read};
use std::sync::atomic::AtomicBool;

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
    let wire = encode_masked_client_frame(true, WsOpcode::Text, [0x11, 0x22, 0x33, 0x44], payload);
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
