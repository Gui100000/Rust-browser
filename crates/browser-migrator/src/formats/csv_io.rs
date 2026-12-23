use std::io::{self, Write};

use crate::portable::{MAX_PORTABLE_BUNDLE_BYTES, MigrationError};

pub(super) struct BoundedCsvWriter {
    buf: Vec<u8>,
    max_bytes: usize,
    exceeded: Option<usize>,
}

impl BoundedCsvWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
            exceeded: None,
        }
    }
}

impl Write for BoundedCsvWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let new_len = self.buf.len().saturating_add(data.len());
        if new_len > self.max_bytes {
            self.exceeded = Some(new_len);
            return Err(io::Error::other(
                "CSV export exceeds MAX_PORTABLE_BUNDLE_BYTES",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn new_bounded_csv_writer() -> ::csv::Writer<BoundedCsvWriter> {
    ::csv::WriterBuilder::new()
        .terminator(::csv::Terminator::CRLF)
        .from_writer(BoundedCsvWriter::new(MAX_PORTABLE_BUNDLE_BYTES))
}

pub(super) fn write_csv_record<I, T>(
    writer: &mut ::csv::Writer<BoundedCsvWriter>,
    record: I,
) -> Result<(), MigrationError>
where
    I: IntoIterator<Item = T>,
    T: AsRef<[u8]>,
{
    if writer.write_record(record).is_err() {
        if let Some(actual_bytes) = writer.get_ref().exceeded {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }
        return Err(MigrationError::Validation(
            "failed to serialize CSV record".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn finish_csv_writer(
    mut writer: ::csv::Writer<BoundedCsvWriter>,
) -> Result<String, MigrationError> {
    if writer.flush().is_err() {
        if let Some(actual_bytes) = writer.get_ref().exceeded {
            return Err(MigrationError::PayloadTooLarge {
                actual_bytes,
                max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
            });
        }
        return Err(MigrationError::Validation(
            "failed to flush CSV export".to_owned(),
        ));
    }

    let inner = match writer.into_inner() {
        Ok(inner) => inner,
        Err(err) => {
            if let Some(actual_bytes) = err.into_inner().get_ref().exceeded {
                return Err(MigrationError::PayloadTooLarge {
                    actual_bytes,
                    max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
                });
            }
            return Err(MigrationError::Validation(
                "failed to finalize CSV export".to_owned(),
            ));
        }
    };

    if let Some(actual_bytes) = inner.exceeded {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes,
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    String::from_utf8(inner.buf)
        .map_err(|_| MigrationError::Validation("CSV export produced invalid UTF-8".to_owned()))
}

pub(super) fn prepare_csv_input(input: &str) -> Result<&str, MigrationError> {
    if input.len() > MAX_PORTABLE_BUNDLE_BYTES {
        return Err(MigrationError::PayloadTooLarge {
            actual_bytes: input.len(),
            max_bytes: MAX_PORTABLE_BUNDLE_BYTES,
        });
    }

    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    if !stripped.is_empty() {
        validate_rfc4180_quotes(stripped)?;
    }
    Ok(stripped)
}

pub(super) fn new_csv_reader(input: &str) -> ::csv::Reader<&[u8]> {
    ::csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(input.as_bytes())
}

fn validate_rfc4180_quotes(input: &str) -> Result<(), MigrationError> {
    let mut in_quotes = false;
    let mut at_field_start = true;
    let mut just_closed_quote = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            }
            continue;
        }
        if just_closed_quote {
            match ch {
                ',' | '\r' | '\n' => {
                    just_closed_quote = false;
                    at_field_start = true;
                }
                _ => {
                    return Err(MigrationError::Validation(
                        "unexpected character after closing quote in CSV field".to_owned(),
                    ));
                }
            }
            continue;
        }
        match ch {
            '"' => {
                if at_field_start {
                    in_quotes = true;
                    at_field_start = false;
                } else {
                    return Err(MigrationError::Validation(
                        "unexpected quote inside unquoted CSV field".to_owned(),
                    ));
                }
            }
            ',' | '\r' | '\n' => {
                at_field_start = true;
            }
            _ => {
                at_field_start = false;
            }
        }
    }

    if in_quotes {
        return Err(MigrationError::Validation(
            "unterminated quoted field in CSV input".to_owned(),
        ));
    }
    Ok(())
}
