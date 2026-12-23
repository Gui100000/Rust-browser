//! HTTP/1.1 request serialization, status-line parsing, and bounded or chunked body readers.

mod body;
mod headers;
mod request;
mod response;

#[cfg(any(not(feature = "net"), test))]
pub(crate) use request::write_http1_request;
#[cfg(any(not(feature = "net"), test))]
pub(crate) use response::read_http1_response_with_stream;
#[cfg(test)]
pub(crate) use response::{MAX_INTERIM_RESPONSES, read_http1_response};
