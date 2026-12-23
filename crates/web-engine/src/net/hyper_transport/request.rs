//! Outbound HTTP/1.1 and HTTP/2 request construction with header validation and RFC 9113
//! connection-header filtering.

use std::collections::BTreeMap;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::Full;

use super::super::codec::validate_request_headers;
use super::super::url_util::ParsedHttpUrl;
use super::super::{DEFAULT_ACCEPT_LANGUAGE, HttpFetchError, HttpMethod};

pub(super) fn build_hyper_request(
    method: HttpMethod,
    parsed: &ParsedHttpUrl,
    user_agent: &str,
    extra_headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
    is_h2: bool,
) -> Result<Request<Full<Bytes>>, HttpFetchError> {
    validate_request_headers(parsed, user_agent, extra_headers)?;
    let redacted = parsed.redacted();
    let http_method = match method {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Delete => Method::DELETE,
    };

    let uri_str = if is_h2 {
        parsed.canonical_url.as_str()
    } else {
        parsed.request_target.as_str()
    };
    let uri: Uri = uri_str.parse().map_err(|err| HttpFetchError::InvalidUrl {
        redacted_url: redacted.clone(),
        reason: format!("invalid HTTP request URI: {err}"),
    })?;

    let mut builder = Request::builder().method(http_method).uri(uri);
    if !is_h2 {
        builder = builder.header(http::header::HOST, parsed.host_header());
    }

    let mut has_user_agent = false;
    let mut has_accept = false;
    let mut has_accept_language = false;
    let mut has_accept_encoding = false;
    let mut has_connection = false;

    for (name, value) in extra_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        // RFC 9113 §8.2.2 forbids connection-specific headers on HTTP/2.
        if is_h2
            && matches!(
                lower.as_str(),
                "connection" | "keep-alive" | "proxy-connection" | "upgrade"
            )
        {
            continue;
        }
        match lower.as_str() {
            "user-agent" => has_user_agent = true,
            "accept" => has_accept = true,
            "accept-language" => has_accept_language = true,
            "accept-encoding" => has_accept_encoding = true,
            "connection" => has_connection = true,
            _ => {}
        }
        let header_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted.clone(),
                reason: "request header contains forbidden characters".to_owned(),
            })?;
        let header_val =
            HeaderValue::from_str(value).map_err(|_| HttpFetchError::ProtocolError {
                redacted_url: redacted.clone(),
                reason: "request header contains forbidden characters".to_owned(),
            })?;
        builder = builder.header(header_name, header_val);
    }

    if !has_user_agent {
        builder = builder.header(http::header::USER_AGENT, user_agent);
    }
    if !has_accept {
        builder = builder.header(
            http::header::ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        );
    }
    if !has_accept_language {
        builder = builder.header(http::header::ACCEPT_LANGUAGE, DEFAULT_ACCEPT_LANGUAGE);
    }
    if !has_accept_encoding {
        builder = builder.header(http::header::ACCEPT_ENCODING, "gzip, deflate, br, zstd");
    }
    if !is_h2 && !has_connection {
        builder = builder.header(http::header::CONNECTION, "keep-alive");
    }

    let body_bytes = match body {
        Some(slice) => Bytes::copy_from_slice(slice),
        None => Bytes::new(),
    };
    builder
        .body(Full::new(body_bytes))
        .map_err(|err| HttpFetchError::ProtocolError {
            redacted_url: redacted,
            reason: format!("failed to construct HTTP request: {err}"),
        })
}
