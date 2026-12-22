//! Opt-in 100% Pure-Rust TLS configuration & handshake layer (ADR 0005).
//!
//! Uses `rustls` with `default-features = false` (`std`, `tls12`, `logging` — never `ring` or
//! `aws_lc_rs`), injects a Pure-Rust post-quantum [`rustls::crypto::CryptoProvider`] (defaulting
//! to `rustls_pq_rustcrypto::provider()`, supporting hybrid `X25519MLKEM768` and TLS 1.2
//! fallback), and verifies server certificates against Mozilla's CA root store
//! (`webpki_roots::TLS_SERVER_ROOTS`).

use std::net::TcpStream;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::HttpFetchError;

/// Returns the default 100% Pure-Rust post-quantum [`CryptoProvider`] backed by
/// `rustls-pq-rustcrypto` (supporting hybrid `X25519MLKEM768` key exchange and TLS 1.2 fallback).
///
/// Per `docs/adr/0005-tls-crypto-provider-policy.md`, this provider has zero C/assembly `-sys`
/// dependencies and is strictly opt-in behind the `net` Cargo feature.
#[must_use]
pub fn default_pure_rust_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_pq_rustcrypto::provider())
}

/// Builds a [`rustls::ClientConfig`] using the injected [`CryptoProvider`] and Pure-Rust
/// `webpki-roots` Mozilla CA certificates.
///
/// Enforces safe default TLS protocol versions (TLS 1.3 and TLS 1.2) and disables client
/// certificate authentication.
pub fn build_pure_rust_tls_config(
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>, HttpFetchError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| HttpFetchError::TlsError {
            redacted_url: "<tls-config>".to_owned(),
            reason: format!("failed to configure TLS protocol versions: {err}"),
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    // Negotiate HTTP/2 via ALPN with graceful fallback to HTTP/1.1.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(Arc::new(config))
}

/// Wraps an already-SSRF-validated [`TcpStream`] in a [`rustls::StreamOwned`] TLS session using
/// `host` for SNI and certificate hostname verification.
#[cfg_attr(feature = "net", allow(dead_code))]
pub(crate) fn connect_tls_stream(
    stream: TcpStream,
    host: &str,
    redacted_url: &str,
    tls_config: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, HttpFetchError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| HttpFetchError::TlsError {
            redacted_url: redacted_url.to_owned(),
            reason: "invalid TLS server name (SNI)".to_owned(),
        })?;
    let conn =
        ClientConnection::new(tls_config, server_name).map_err(|err| HttpFetchError::TlsError {
            redacted_url: redacted_url.to_owned(),
            reason: format!("failed to initialize TLS client connection: {err}"),
        })?;
    Ok(StreamOwned::new(conn, stream))
}
