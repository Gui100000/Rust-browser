//! Pure-Rust TLS crypto provider policy governance for `browser-app`.
//!
//! Encodes the architectural policy documented in `docs/adr/0005-tls-crypto-provider-policy.md`:
//!
//! - Default workspace and mobile (`--no-default-features`) builds use
//!   [`TlsProviderProfile::PureRustOfflineDefault`] with **zero** C/C++ `-sys` crates,
//!   preserving `deny.toml`'s ban on `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls`.
//! - Experimental Pure-Rust `rustls-rustcrypto` providers
//!   ([`TlsProviderProfile::PureRustRustCryptoExperimental`]) are **not** permitted in
//!   production releases until independently audited.
//! - External C/assembly post-quantum providers
//!   ([`TlsProviderProfile::AuditedPostQuantumExternal`], e.g. `aws-lc-rs` / `X25519MLKEM768`)
//!   are **not** permitted in default Pure-Rust production releases and remain banned in
//!   `deny.toml` unless granted an explicit opt-in ADR exception.
//!
//! # Example
//!
//! ```rust
//! use browser_app::TlsProviderProfile;
//!
//! let profile = TlsProviderProfile::default();
//! assert_eq!(profile, TlsProviderProfile::PureRustOfflineDefault);
//! assert!(profile.is_pure_rust());
//! assert!(!profile.supports_post_quantum_x25519mlkem768());
//! assert!(profile.is_production_release_allowed());
//! assert_eq!(profile.provider_name(), "pure-rust-offline-default");
//! ```

use serde::{Deserialize, Serialize};

/// Governs the active TLS cryptography provider profile for [`crate::BrowserApp`].
///
/// Reflects the December 2026 Pure-Rust vs. Post-Quantum TLS policy recorded in
/// `docs/adr/0005-tls-crypto-provider-policy.md`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsProviderProfile {
    /// Default zero-`-sys` Pure-Rust offline/local baseline (no external TLS crypto FFI).
    ///
    /// Preserves `deny.toml` bans on `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls`
    /// across Desktop, Android, and iOS builds.
    #[default]
    PureRustOfflineDefault,
    /// Experimental Pure-Rust `rustls` custom provider backed by `RustCrypto` (`rustls-rustcrypto`).
    ///
    /// Pure Rust with zero `-sys` crates, but unaudited for production TLS and lacking an
    /// audited Pure-Rust `X25519MLKEM768` hybrid key exchange; disallowed for production releases.
    PureRustRustCryptoExperimental,
    /// Audited external post-quantum TLS provider supporting hybrid `X25519MLKEM768`
    /// (for example, `aws-lc-rs` / `aws-lc-sys` behind a `rustls` custom-provider seam).
    ///
    /// Contains C/assembly FFI (`is_pure_rust() == false`) and is banned in default builds
    /// by `deny.toml` (`is_production_release_allowed() == false` without an explicit ADR
    /// exception).
    AuditedPostQuantumExternal,
}

impl TlsProviderProfile {
    /// Returns `true` when the opt-in Pure-Rust `net` TLS stack (`rustls` + `rustls-rustcrypto`
    /// + `webpki-roots`) is compiled into this binary.
    #[must_use]
    pub const fn is_live_tls_compiled() -> bool {
        cfg!(feature = "net")
    }

    /// Returns the [`TlsProviderProfile`] corresponding to the compiled-in `net` feature:
    /// - [`Self::PureRustRustCryptoExperimental`] when `feature = "net"` is enabled.
    /// - [`Self::PureRustOfflineDefault`] (fail-closed disabled state) when `feature = "net"` is
    ///   disabled.
    #[must_use]
    pub const fn compiled_net_profile() -> Self {
        #[cfg(feature = "net")]
        {
            Self::PureRustRustCryptoExperimental
        }
        #[cfg(not(feature = "net"))]
        {
            Self::PureRustOfflineDefault
        }
    }

    /// Returns `true` if live Pure-Rust HTTPS/TLS (`rustls-rustcrypto`) is both compiled in
    /// (`feature = "net"`) and active on this profile.
    ///
    /// Fails closed (`false`) whenever `feature = "net"` is disabled or the profile is offline.
    #[must_use]
    pub const fn live_tls_active(&self) -> bool {
        cfg!(feature = "net") && matches!(self, Self::PureRustRustCryptoExperimental)
    }

    /// Verifies that the compiled-in Pure-Rust `rustls-rustcrypto` provider can construct a
    /// valid `rustls::ClientConfig` with Mozilla `webpki-roots` CA certificates.
    ///
    /// # Errors
    /// Returns [`web_engine::HttpFetchError`] if TLS configuration construction fails.
    #[cfg(feature = "net")]
    pub fn verify_compiled_tls_provider() -> Result<(), web_engine::HttpFetchError> {
        let provider = web_engine::default_pure_rust_crypto_provider();
        let _config = web_engine::build_pure_rust_tls_config(provider)?;
        Ok(())
    }

    /// Returns `true` if this TLS provider profile is 100% Pure Rust with zero C/C++ `-sys`
    /// or assembly FFI crates.
    #[must_use]
    pub const fn is_pure_rust(&self) -> bool {
        match self {
            Self::PureRustOfflineDefault | Self::PureRustRustCryptoExperimental => true,
            Self::AuditedPostQuantumExternal => false,
        }
    }

    /// Returns `true` if this TLS provider profile supports hybrid post-quantum
    /// `X25519MLKEM768` key exchange.
    #[must_use]
    pub const fn supports_post_quantum_x25519mlkem768(&self) -> bool {
        match self {
            Self::PureRustOfflineDefault | Self::PureRustRustCryptoExperimental => false,
            Self::AuditedPostQuantumExternal => true,
        }
    }

    /// Returns `true` if this TLS provider profile is allowed in default Pure-Rust
    /// production releases under `deny.toml` and ADR 0005.
    #[must_use]
    pub const fn is_production_release_allowed(&self) -> bool {
        match self {
            Self::PureRustOfflineDefault => true,
            Self::PureRustRustCryptoExperimental | Self::AuditedPostQuantumExternal => false,
        }
    }

    /// Returns the stable machine-readable provider profile identifier.
    #[must_use]
    pub const fn provider_name(&self) -> &'static str {
        match self {
            Self::PureRustOfflineDefault => "pure-rust-offline-default",
            Self::PureRustRustCryptoExperimental => "pure-rust-rustcrypto-experimental",
            Self::AuditedPostQuantumExternal => "audited-post-quantum-external",
        }
    }

    /// Formats a human- and log-readable policy diagnostic summarizing Pure-Rust compliance,
    /// live TLS feature status, post-quantum `X25519MLKEM768` capability, production release
    /// eligibility, and `deny.toml` governance alignment.
    #[must_use]
    pub fn diagnostic(&self) -> String {
        let guidance = match self {
            Self::PureRustOfflineDefault => {
                "default zero-sys Pure-Rust baseline; preserves deny.toml bans on aws-lc-sys, ring, openssl-sys, and native-tls (see docs/adr/0005-tls-crypto-provider-policy.md)"
            }
            Self::PureRustRustCryptoExperimental => {
                "experimental Pure-Rust rustls-rustcrypto provider; unaudited and disallowed for production releases until an audited Pure-Rust X25519MLKEM768 provider matures"
            }
            Self::AuditedPostQuantumExternal => {
                "external C/assembly PQ provider (X25519MLKEM768); non-Pure-Rust and banned in default builds by deny.toml (aws-lc-sys/ring/openssl-sys/native-tls) without an opt-in ADR exception"
            }
        };
        format!(
            "tls_provider={} pure_rust={} live_tls_compiled={} live_tls_active={} post_quantum_x25519mlkem768={} production_release_allowed={} | {}",
            self.provider_name(),
            self.is_pure_rust(),
            Self::is_live_tls_compiled(),
            self.live_tls_active(),
            self.supports_post_quantum_x25519mlkem768(),
            self.is_production_release_allowed(),
            guidance,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_provider_profile_matrix_matches_adr_0005_policy() {
        let default_profile = TlsProviderProfile::default();
        assert_eq!(default_profile, TlsProviderProfile::PureRustOfflineDefault);
        assert!(default_profile.is_pure_rust());
        assert!(!default_profile.supports_post_quantum_x25519mlkem768());
        assert!(default_profile.is_production_release_allowed());
        assert_eq!(default_profile.provider_name(), "pure-rust-offline-default");

        let experimental = TlsProviderProfile::PureRustRustCryptoExperimental;
        assert!(experimental.is_pure_rust());
        assert!(!experimental.supports_post_quantum_x25519mlkem768());
        assert!(!experimental.is_production_release_allowed());
        assert_eq!(
            experimental.provider_name(),
            "pure-rust-rustcrypto-experimental"
        );

        let pq_external = TlsProviderProfile::AuditedPostQuantumExternal;
        assert!(!pq_external.is_pure_rust());
        assert!(pq_external.supports_post_quantum_x25519mlkem768());
        assert!(!pq_external.is_production_release_allowed());
        assert_eq!(pq_external.provider_name(), "audited-post-quantum-external");
    }

    #[test]
    fn tls_provider_diagnostics_report_policy_invariants() {
        let diag = TlsProviderProfile::PureRustOfflineDefault.diagnostic();
        assert!(diag.contains("tls_provider=pure-rust-offline-default"));
        assert!(diag.contains("pure_rust=true"));
        assert!(diag.contains("post_quantum_x25519mlkem768=false"));
        assert!(diag.contains("production_release_allowed=true"));
        assert!(diag.contains("aws-lc-sys"));
        assert!(diag.contains("0005-tls-crypto-provider-policy.md"));

        let exp_diag = TlsProviderProfile::PureRustRustCryptoExperimental.diagnostic();
        assert!(exp_diag.contains("pure_rust=true"));
        assert!(exp_diag.contains("production_release_allowed=false"));

        let pq_diag = TlsProviderProfile::AuditedPostQuantumExternal.diagnostic();
        assert!(pq_diag.contains("pure_rust=false"));
        assert!(pq_diag.contains("post_quantum_x25519mlkem768=true"));
        assert!(pq_diag.contains("production_release_allowed=false"));
    }

    #[test]
    fn tls_provider_net_feature_parity() {
        #[cfg(feature = "net")]
        {
            assert!(TlsProviderProfile::is_live_tls_compiled());
            assert_eq!(
                TlsProviderProfile::compiled_net_profile(),
                TlsProviderProfile::PureRustRustCryptoExperimental
            );
            assert!(!TlsProviderProfile::PureRustOfflineDefault.live_tls_active());
            assert!(TlsProviderProfile::PureRustRustCryptoExperimental.live_tls_active());
            assert!(!TlsProviderProfile::AuditedPostQuantumExternal.live_tls_active());
            assert!(TlsProviderProfile::verify_compiled_tls_provider().is_ok());
            assert!(
                TlsProviderProfile::PureRustRustCryptoExperimental
                    .diagnostic()
                    .contains("live_tls_compiled=true live_tls_active=true")
            );
        }
        #[cfg(not(feature = "net"))]
        {
            assert!(!TlsProviderProfile::is_live_tls_compiled());
            assert_eq!(
                TlsProviderProfile::compiled_net_profile(),
                TlsProviderProfile::PureRustOfflineDefault
            );
            assert!(!TlsProviderProfile::PureRustOfflineDefault.live_tls_active());
            assert!(!TlsProviderProfile::PureRustRustCryptoExperimental.live_tls_active());
            assert!(!TlsProviderProfile::AuditedPostQuantumExternal.live_tls_active());
            assert!(
                TlsProviderProfile::PureRustOfflineDefault
                    .diagnostic()
                    .contains("live_tls_compiled=false live_tls_active=false")
            );
        }
    }
}
