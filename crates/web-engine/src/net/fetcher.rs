//! Synchronous HTTP/HTTPS fetcher trait and built-in offline/in-memory implementations.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{
    CookieJar, FetchCancellation, HttpFetchError, HttpRequest, HttpResponse, HttpResponseMetadata,
    redact_url_for_error,
};

/// Object-safe synchronous HTTP/HTTPS transport trait.
///
/// Available in all feature configurations (including `--no-default-features`) so engine logic and
/// deterministic test doubles remain decoupled from concrete TLS/network implementations.
pub trait HttpFetcher: Send + Sync {
    /// Executes an [`HttpRequest`] and returns the bounded, decoded [`HttpResponse`].
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError>;

    /// Executes an [`HttpRequest`] with cooperative [`FetchCancellation`].
    ///
    /// The default implementation checks cancellation before delegating to [`Self::fetch`] so
    /// existing test doubles compile without modification.
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        if cancellation.is_cancelled() {
            return Err(HttpFetchError::Cancelled {
                redacted_url: redact_url_for_error(&request.url),
            });
        }
        self.fetch(request)
    }

    /// Convenience helper issuing an HTTP `GET` request for `url`.
    fn get(&self, url: &str) -> Result<HttpResponse, HttpFetchError> {
        self.fetch(&HttpRequest::get(url))
    }

    /// Convenience helper issuing a cancellable HTTP `GET` request for `url`.
    fn get_cancellable(
        &self,
        url: &str,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.fetch_cancellable(&HttpRequest::get(url), cancellation)
    }

    /// Returns a shared reference to the attached [`CookieJar`], if any.
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        None
    }
}

impl<T: HttpFetcher + ?Sized> HttpFetcher for Arc<T> {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch(request)
    }
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch_cancellable(request, cancellation)
    }
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.as_ref().cookie_jar()
    }
}

impl<T: HttpFetcher + ?Sized> HttpFetcher for Box<T> {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch(request)
    }
    fn fetch_cancellable(
        &self,
        request: &HttpRequest,
        cancellation: &FetchCancellation,
    ) -> Result<HttpResponse, HttpFetchError> {
        self.as_ref().fetch_cancellable(request, cancellation)
    }
    fn cookie_jar(&self) -> Option<&Arc<CookieJar>> {
        self.as_ref().cookie_jar()
    }
}

/// Fail-closed [`HttpFetcher`] that rejects all outbound requests (default offline mode).
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledHttpFetcher;

impl HttpFetcher for DisabledHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        Err(HttpFetchError::Disabled {
            redacted_url: redact_url_for_error(&request.url),
        })
    }
}

/// Deterministic in-memory [`HttpFetcher`] for offline unit tests and reproducible fixtures.
#[derive(Debug, Clone, Default)]
pub struct InMemoryHttpFetcher {
    responses: BTreeMap<String, HttpResponse>,
}

impl InMemoryHttpFetcher {
    /// Creates an empty [`InMemoryHttpFetcher`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a canned [`HttpResponse`] for exact `url`.
    #[must_use]
    pub fn with_response(mut self, url: impl Into<String>, response: HttpResponse) -> Self {
        self.responses.insert(url.into(), response);
        self
    }

    /// Registers a canned `200 OK` `text/html; charset=utf-8` response for `url`.
    #[must_use]
    pub fn with_html(
        mut self,
        url: impl Into<String>,
        html: impl Into<String>,
        extra_headers: BTreeMap<String, String>,
    ) -> Self {
        let url_str = url.into();
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_owned(),
            "text/html; charset=utf-8".to_owned(),
        );
        for (k, v) in extra_headers {
            headers.insert(k.to_ascii_lowercase(), v);
        }
        let metadata = HttpResponseMetadata::from_headers(url_str.clone(), 200, headers);
        self.responses.insert(
            url_str,
            HttpResponse {
                metadata,
                body: html.into().into_bytes(),
            },
        );
        self
    }
}

impl HttpFetcher for InMemoryHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.responses
            .get(&request.url)
            .cloned()
            .ok_or_else(|| HttpFetchError::Io {
                redacted_url: redact_url_for_error(&request.url),
                reason: "no canned in-memory response registered for URL".to_owned(),
            })
    }
}
