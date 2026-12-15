//! Bounded NDJSON and `Content-Length` wire framing helpers for [`crate::stdio_transport`].

use std::io::{self, BufRead, Write};

use crate::stdio_transport::{HARD_MAX_FRAME_BYTES, JsonRpcFraming};

const MAX_HEADER_LINE_BYTES: usize = 4096;
const MAX_HEADER_COUNT: usize = 32;
const MAX_OVERFLOW_HEADER_DRAIN_LINES: usize = 256;
const DRAIN_BUFFER_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WireFraming {
    NewlineDelimited,
    ContentLength,
}

pub(crate) enum FrameReadOutcome {
    Eof,
    Frame {
        payload: String,
        framing: WireFraming,
    },
    Oversized {
        framing: WireFraming,
    },
    InvalidHeader {
        framing: WireFraming,
        message: String,
    },
    InvalidUtf8 {
        framing: WireFraming,
    },
}

enum BoundedLine {
    Eof,
    Line(Vec<u8>),
    Oversized,
}

pub(crate) fn read_next_frame<R: BufRead>(
    reader: &mut R,
    mode: JsonRpcFraming,
    max_bytes: usize,
) -> Result<FrameReadOutcome, io::Error> {
    match mode {
        JsonRpcFraming::NewlineDelimited => read_line_or_auto_frame(reader, max_bytes, false),
        JsonRpcFraming::ContentLength => read_content_length_frame(reader, None, max_bytes),
        JsonRpcFraming::AutoDetect => read_line_or_auto_frame(reader, max_bytes, true),
    }
}

fn read_line_or_auto_frame<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    detect_headers: bool,
) -> Result<FrameReadOutcome, io::Error> {
    loop {
        match read_bounded_line(reader, max_bytes)? {
            BoundedLine::Eof => return Ok(FrameReadOutcome::Eof),
            BoundedLine::Oversized => {
                return Ok(FrameReadOutcome::Oversized {
                    framing: WireFraming::NewlineDelimited,
                });
            }
            BoundedLine::Line(bytes) => {
                if bytes.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                if detect_headers && looks_like_header_line(&bytes) {
                    return read_content_length_frame(reader, Some(bytes), max_bytes);
                }
                return match String::from_utf8(bytes) {
                    Ok(payload) => Ok(FrameReadOutcome::Frame {
                        payload,
                        framing: WireFraming::NewlineDelimited,
                    }),
                    Err(_) => Ok(FrameReadOutcome::InvalidUtf8 {
                        framing: WireFraming::NewlineDelimited,
                    }),
                };
            }
        }
    }
}

fn looks_like_header_line(line: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(line) else {
        return false;
    };
    let Some((name, _)) = text.split_once(':') else {
        return false;
    };
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("content-length") || trimmed.eq_ignore_ascii_case("content-type")
}

fn read_content_length_frame<R: BufRead>(
    reader: &mut R,
    first_header_line: Option<Vec<u8>>,
    max_bytes: usize,
) -> Result<FrameReadOutcome, io::Error> {
    let mut content_length: Option<usize> = None;
    let mut header_count: usize = 0;
    let mut pending_first = first_header_line;

    loop {
        let line_bytes = if let Some(first) = pending_first.take() {
            first
        } else {
            match read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
                BoundedLine::Eof => {
                    if header_count == 0 {
                        return Ok(FrameReadOutcome::Eof);
                    }
                    return Ok(FrameReadOutcome::InvalidHeader {
                        framing: WireFraming::ContentLength,
                        message: "Invalid Request: unexpected EOF while reading headers".to_owned(),
                    });
                }
                BoundedLine::Oversized => {
                    return Ok(FrameReadOutcome::Oversized {
                        framing: WireFraming::ContentLength,
                    });
                }
                BoundedLine::Line(bytes) => bytes,
            }
        };

        let trimmed_bytes = trim_crlf(&line_bytes);
        if trimmed_bytes.is_empty() {
            if header_count == 0 {
                continue;
            }
            break;
        }

        header_count = header_count.saturating_add(1);
        if header_count > MAX_HEADER_COUNT {
            drain_overflow_headers_and_body(reader, content_length)?;
            return Ok(FrameReadOutcome::Oversized {
                framing: WireFraming::ContentLength,
            });
        }

        let Ok(header_str) = std::str::from_utf8(trimmed_bytes) else {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: non-UTF-8 header line".to_owned(),
            });
        };

        let Some((name, value)) = header_str.split_once(':') else {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: malformed Content-Length header".to_owned(),
            });
        };

        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed_len = match value.trim().parse::<usize>() {
                Ok(len) => len,
                Err(_) => {
                    return Ok(FrameReadOutcome::InvalidHeader {
                        framing: WireFraming::ContentLength,
                        message: "Invalid Request: invalid Content-Length value".to_owned(),
                    });
                }
            };
            content_length = Some(parsed_len);
        }
    }

    let Some(length) = content_length else {
        return Ok(FrameReadOutcome::InvalidHeader {
            framing: WireFraming::ContentLength,
            message: "Invalid Request: missing Content-Length header".to_owned(),
        });
    };

    if length == 0 {
        return Ok(FrameReadOutcome::InvalidHeader {
            framing: WireFraming::ContentLength,
            message: "Invalid Request: Content-Length must be greater than zero".to_owned(),
        });
    }

    if length > max_bytes {
        drain_exact_or_eof(reader, length)?;
        return Ok(FrameReadOutcome::Oversized {
            framing: WireFraming::ContentLength,
        });
    }

    let mut body = vec![0u8; length];
    if let Err(err) = reader.read_exact(&mut body) {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            return Ok(FrameReadOutcome::InvalidHeader {
                framing: WireFraming::ContentLength,
                message: "Invalid Request: truncated Content-Length frame body".to_owned(),
            });
        }
        return Err(err);
    }

    match String::from_utf8(body) {
        Ok(payload) => Ok(FrameReadOutcome::Frame {
            payload,
            framing: WireFraming::ContentLength,
        }),
        Err(_) => Ok(FrameReadOutcome::InvalidUtf8 {
            framing: WireFraming::ContentLength,
        }),
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<BoundedLine, io::Error> {
    let mut buf = Vec::new();
    let mut saw_any = false;
    let mut oversized = false;
    let mut pending_cr = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if !saw_any {
                return Ok(BoundedLine::Eof);
            }
            if !oversized && pending_cr {
                if buf.len().saturating_add(1) > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.push(b'\r');
                }
            }
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }

        saw_any = true;
        let newline_pos = available.iter().position(|&b| b == b'\n');
        let (chunk, found_newline) = match newline_pos {
            Some(pos) => (&available[..=pos], true),
            None => (available, false),
        };
        let consume_len = chunk.len();

        if !oversized {
            if pending_cr {
                pending_cr = false;
                if !(found_newline && chunk == b"\n") {
                    if buf.len().saturating_add(1) > max_bytes {
                        oversized = true;
                        buf.clear();
                    } else {
                        buf.push(b'\r');
                    }
                }
            }

            if !oversized {
                let effective_chunk = if found_newline {
                    trim_crlf(chunk)
                } else if let Some(stripped) = chunk.strip_suffix(b"\r") {
                    pending_cr = true;
                    stripped
                } else {
                    chunk
                };
                if buf.len().saturating_add(effective_chunk.len()) > max_bytes {
                    oversized = true;
                    buf.clear();
                } else {
                    buf.extend_from_slice(effective_chunk);
                }
            }
        }

        reader.consume(consume_len);

        if found_newline {
            if oversized {
                return Ok(BoundedLine::Oversized);
            }
            return Ok(BoundedLine::Line(buf));
        }
    }
}

fn drain_overflow_headers_and_body<R: BufRead>(
    reader: &mut R,
    mut content_length: Option<usize>,
) -> Result<(), io::Error> {
    let mut drained_lines: usize = 0;
    let mut saw_header_end = false;
    while drained_lines < MAX_OVERFLOW_HEADER_DRAIN_LINES {
        drained_lines = drained_lines.saturating_add(1);
        match read_bounded_line(reader, MAX_HEADER_LINE_BYTES)? {
            BoundedLine::Eof => break,
            BoundedLine::Oversized => continue,
            BoundedLine::Line(bytes) => {
                let trimmed = trim_crlf(&bytes);
                if trimmed.is_empty() {
                    saw_header_end = true;
                    break;
                }
                if let Ok(header_str) = std::str::from_utf8(trimmed)
                    && let Some((name, value)) = header_str.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                    && let Ok(parsed_len) = value.trim().parse::<usize>()
                {
                    content_length = Some(parsed_len);
                }
            }
        }
    }
    if saw_header_end && let Some(length) = content_length {
        drain_exact_or_eof(reader, length.min(HARD_MAX_FRAME_BYTES))?;
    }
    Ok(())
}

fn drain_exact_or_eof<R: BufRead>(reader: &mut R, mut remaining: usize) -> Result<(), io::Error> {
    let mut scratch = [0u8; DRAIN_BUFFER_BYTES];
    while remaining > 0 {
        let to_read = remaining.min(scratch.len());
        let n = reader.read(&mut scratch[..to_read])?;
        if n == 0 {
            break;
        }
        remaining = remaining.saturating_sub(n);
    }
    Ok(())
}

fn trim_crlf(bytes: &[u8]) -> &[u8] {
    let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    bytes.strip_suffix(b"\r").unwrap_or(bytes)
}

pub(crate) fn write_frame<W: Write>(
    writer: &mut W,
    framing: WireFraming,
    json_payload: &str,
) -> Result<(), io::Error> {
    match framing {
        WireFraming::NewlineDelimited => {
            writer.write_all(json_payload.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        WireFraming::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", json_payload.len())?;
            writer.write_all(json_payload.as_bytes())?;
        }
    }
    writer.flush()
}
