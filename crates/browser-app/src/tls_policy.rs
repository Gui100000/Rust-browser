//! Pure-Rust TLS crypto provider policy governance for `browser-app`.
//!
//! Encodes the architectural policy documented in `docs/adr/0005-tls-crypto-provider-policy.md`:
//!
//! - Default workspace and mobile (`--no-default-features`) builds use
//!   [`TlsProviderProfile::PureRustOfflineDefault`] with **zero** C/C++ `-sys` crates,
//!   preserving `deny.toml`'s ban on `aws-lc-sys`, `ring`, `openssl-sys`, and `native-tls`.
//! - Experimental Pure-Rust post-quantum `rustls-pq-rustcrypto` providers
//!   ([`TlsProviderProfile::PureRustRustCryptoExperimental`], supporting hybrid `X25519MLKEM768`
//!   and TLS 1.2 fallback) are **not** permitted in production releases until an independent
//!   third-party security audit satisfies ADR 0005 criterion 3.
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

use std::fmt;

use serde::{Deserialize, Serialize};

/// Release channel posture enforced by the ADR 0005 fail-closed runtime TLS guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsBuildChannel {
    /// Tagged production release channel: strictly enforces
    /// [`TlsProviderProfile::is_production_release_allowed`] and rejects unaudited
    /// experimental TLS providers.
    Production,
    /// Non-production channel (local development, CI, or prerelease testing): permits
    /// explicit runtime opt-in to [`TlsProviderProfile::PureRustRustCryptoExperimental`]
    /// when compiled with `feature = "net"`.
    NonProduction,
}

impl TlsBuildChannel {
    /// Resolves the compile-time build channel fail-closed.
    ///
    /// Inspects `RUST_BROWSER_BUILD_CHANNEL` when provided at compile time:
    /// - `"non-production"`, `"non_production"`, `"prerelease"`, `"dev"`, or `"development"`
    ///   select [`Self::NonProduction`].
    /// - `"production"`, `"release"`, `"stable"`, or any unrecognized value fail closed to
    ///   [`Self::Production`].
    /// - When unset, debug builds (`cfg!(debug_assertions)`) default to [`Self::NonProduction`]
    ///   and release builds fail closed to [`Self::Production`].
    #[must_use]
    pub const fn current() -> Self {
        match option_env!("RUST_BROWSER_BUILD_CHANNEL") {
            Some(raw) => Self::parse_compile_time(raw),
            None => {
                if cfg!(debug_assertions) {
                    Self::NonProduction
                } else {
                    Self::Production
                }
            }
        }
    }

    const fn parse_compile_time(raw: &str) -> Self {
        let bytes = raw.as_bytes();
        if Self::eq_ignore_ascii_case(bytes, b"non-production")
            || Self::eq_ignore_ascii_case(bytes, b"non_production")
            || Self::eq_ignore_ascii_case(bytes, b"prerelease")
            || Self::eq_ignore_ascii_case(bytes, b"dev")
            || Self::eq_ignore_ascii_case(bytes, b"development")
        {
            Self::NonProduction
        } else {
            Self::Production
        }
    }

    const fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut idx = 0;
        while idx < a.len() {
            if !a[idx].eq_ignore_ascii_case(&b[idx]) {
                return false;
            }
            idx += 1;
        }
        true
    }

    /// Returns `true` when this channel represents a production release build.
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }

    /// Returns the canonical snake-case identifier for audit logs and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Production => "production",
            Self::NonProduction => "non_production",
        }
    }
}

/// Explicit caller opt-in request for activating live Pure-Rust experimental TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExperimentalTlsOptIn {
    /// Target [`TlsProviderProfile`] requested by the caller.
    pub requested_profile: TlsProviderProfile,
    /// Explicit non-production acknowledgment from the caller or operator.
    pub explicit_non_production_opt_in: bool,
}

impl ExperimentalTlsOptIn {
    /// Creates an explicit opt-in request for a specific profile and acknowledgment flag.
    #[must_use]
    pub const fn new(
        requested_profile: TlsProviderProfile,
        explicit_non_production_opt_in: bool,
    ) -> Self {
        Self {
            requested_profile,
            explicit_non_production_opt_in,
        }
    }

    /// Creates an explicit non-production opt-in request for
    /// [`TlsProviderProfile::PureRustRustCryptoExperimental`].
    #[must_use]
    pub const fn pure_rust_experimental() -> Self {
        Self {
            requested_profile: TlsProviderProfile::PureRustRustCryptoExperimental,
            explicit_non_production_opt_in: true,
        }
    }
}

/// Fail-closed error returned when the ADR 0005 runtime TLS guard rejects live HTTPS activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsGuardError {
    /// The `net` Cargo feature is not compiled into this binary.
    NetFeatureDisabled,
    /// Live HTTPS attachment was attempted under [`TlsProviderProfile::PureRustOfflineDefault`].
    OfflineProfileRequested,
    /// The requested profile is not a 100% Pure-Rust provider.
    NonPureRustProfileDisallowed {
        /// The disallowed non-Pure-Rust profile.
        profile: TlsProviderProfile,
    },
    /// The caller did not supply explicit non-production opt-in.
    MissingExplicitOptIn {
        /// The requested experimental profile.
        profile: TlsProviderProfile,
    },
    /// The active build channel is production and the requested profile fails
    /// [`TlsProviderProfile::is_production_release_allowed`].
    ProductionReleaseDisallowed {
        /// The disallowed profile in production mode.
        profile: TlsProviderProfile,
    },
}

impl fmt::Display for TlsGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NetFeatureDisabled => write!(
                f,
                "Experimental Pure-Rust TLS is unavailable because this build was compiled without the 'net' networking feature. Remaining in offline mode (PureRustOfflineDefault)."
            ),
            Self::OfflineProfileRequested => write!(
                f,
                "Live HTTPS networking cannot be enabled under the offline TLS profile (PureRustOfflineDefault). Pass an explicit non-production opt-in for experimental TLS on a non-production build."
            ),
            Self::NonPureRustProfileDisallowed { profile } => write!(
                f,
                "TLS provider '{}' is not a Pure-Rust provider and is disallowed under ADR 0005. Remaining in offline mode (PureRustOfflineDefault).",
                profile.provider_name()
            ),
            Self::MissingExplicitOptIn { profile } => write!(
                f,
                "Experimental TLS provider '{}' requires explicit non-production opt-in before live HTTPS networking can be enabled. Remaining in offline mode (PureRustOfflineDefault).",
                profile.provider_name()
            ),
            Self::ProductionReleaseDisallowed { profile } => write!(
                f,
                "Experimental TLS provider '{}' is disabled in production releases under ADR 0005 because it has not completed an independent security audit. Remaining in offline mode (PureRustOfflineDefault).",
                profile.provider_name()
            ),
        }
    }
}

impl std::error::Error for TlsGuardError {}

/// Evaluates the ADR 0005 fail-closed runtime TLS guard before attaching a live
/// `PureRustHttpFetcher`.
///
/// # Errors
/// Returns [`TlsGuardError`] if the requested profile is offline, non-Pure-Rust, missing
/// explicit non-production opt-in, disallowed in production releases by
/// [`TlsProviderProfile::is_production_release_allowed`], or compiled without `feature = "net"`.
pub const fn evaluate_live_tls_guard(
    channel: TlsBuildChannel,
    opt_in: ExperimentalTlsOptIn,
) -> Result<TlsProviderProfile, TlsGuardError> {
    if matches!(
        opt_in.requested_profile,
        TlsProviderProfile::PureRustOfflineDefault
    ) {
        return Err(TlsGuardError::OfflineProfileRequested);
    }
    if !opt_in.requested_profile.is_pure_rust() {
        return Err(TlsGuardError::NonPureRustProfileDisallowed {
            profile: opt_in.requested_profile,
        });
    }
    if !opt_in.explicit_non_production_opt_in {
        return Err(TlsGuardError::MissingExplicitOptIn {
            profile: opt_in.requested_profile,
        });
    }
    if channel.is_production() && !opt_in.requested_profile.is_production_release_allowed() {
        return Err(TlsGuardError::ProductionReleaseDisallowed {
            profile: opt_in.requested_profile,
        });
    }
    if !TlsProviderProfile::is_live_tls_compiled() {
        return Err(TlsGuardError::NetFeatureDisabled);
    }
    Ok(opt_in.requested_profile)
}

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
    /// Experimental Pure-Rust post-quantum `rustls` custom provider backed by `RustCrypto`
    /// (`rustls-pq-rustcrypto`, supporting hybrid `X25519MLKEM768` and TLS 1.2 fallback).
    ///
    /// Pure Rust with zero `-sys` crates, but unaudited for production TLS; disallowed for
    /// production releases until an independent third-party security audit satisfies ADR 0005
    /// criterion 3.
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
    /// Returns `true` when the opt-in Pure-Rust `net` TLS stack (`rustls` +
    /// `rustls-pq-rustcrypto` + `webpki-roots`) is compiled into this binary.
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

    /// Returns `true` if live Pure-Rust post-quantum HTTPS/TLS (`rustls-pq-rustcrypto`) is both
    /// compiled in (`feature = "net"`) and active on this profile.
    ///
    /// Fails closed (`false`) whenever `feature = "net"` is disabled or the profile is offline.
    #[must_use]
    pub const fn live_tls_active(&self) -> bool {
        cfg!(feature = "net") && matches!(self, Self::PureRustRustCryptoExperimental)
    }

    /// Verifies that the compiled-in Pure-Rust `rustls-pq-rustcrypto` provider can construct a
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
            Self::PureRustOfflineDefault => false,
            Self::PureRustRustCryptoExperimental | Self::AuditedPostQuantumExternal => true,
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
                "experimental Pure-Rust post-quantum rustls-pq-rustcrypto provider (X25519MLKEM768 + TLS 1.2 fallback); unaudited and disallowed for production releases until an independent third-party security audit satisfies ADR 0005 criterion 3"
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
        assert!(experimental.supports_post_quantum_x25519mlkem768());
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
        assert!(exp_diag.contains("post_quantum_x25519mlkem768=true"));
        assert!(exp_diag.contains("production_release_allowed=false"));
        assert!(exp_diag.contains("rustls-pq-rustcrypto"));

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

    #[test]
    fn tls_build_channel_parsing_fails_closed_on_unknown_values() {
        assert_eq!(
            TlsBuildChannel::parse_compile_time("production"),
            TlsBuildChannel::Production
        );
        assert_eq!(
            TlsBuildChannel::parse_compile_time("release"),
            TlsBuildChannel::Production
        );
        assert_eq!(
            TlsBuildChannel::parse_compile_time("unknown-value"),
            TlsBuildChannel::Production
        );
        assert_eq!(
            TlsBuildChannel::parse_compile_time("non-production"),
            TlsBuildChannel::NonProduction
        );
        assert_eq!(
            TlsBuildChannel::parse_compile_time("prerelease"),
            TlsBuildChannel::NonProduction
        );
        assert_eq!(
            TlsBuildChannel::parse_compile_time("DEV"),
            TlsBuildChannel::NonProduction
        );
    }

    #[test]
    fn evaluate_live_tls_guard_enforces_adr_0005_fail_closed_matrix() {
        // Offline profile is always rejected even with explicit opt-in on non-production.
        assert_eq!(
            evaluate_live_tls_guard(
                TlsBuildChannel::NonProduction,
                ExperimentalTlsOptIn::new(TlsProviderProfile::PureRustOfflineDefault, true),
            ),
            Err(TlsGuardError::OfflineProfileRequested)
        );

        // Non-Pure-Rust external PQ profile is always rejected.
        assert_eq!(
            evaluate_live_tls_guard(
                TlsBuildChannel::NonProduction,
                ExperimentalTlsOptIn::new(TlsProviderProfile::AuditedPostQuantumExternal, true),
            ),
            Err(TlsGuardError::NonPureRustProfileDisallowed {
                profile: TlsProviderProfile::AuditedPostQuantumExternal,
            })
        );

        // Missing explicit opt-in is always rejected.
        assert_eq!(
            evaluate_live_tls_guard(
                TlsBuildChannel::NonProduction,
                ExperimentalTlsOptIn::new(
                    TlsProviderProfile::PureRustRustCryptoExperimental,
                    false
                ),
            ),
            Err(TlsGuardError::MissingExplicitOptIn {
                profile: TlsProviderProfile::PureRustRustCryptoExperimental,
            })
        );

        // Production channel rejects experimental TLS even with explicit opt-in.
        assert_eq!(
            evaluate_live_tls_guard(
                TlsBuildChannel::Production,
                ExperimentalTlsOptIn::pure_rust_experimental(),
            ),
            Err(TlsGuardError::ProductionReleaseDisallowed {
                profile: TlsProviderProfile::PureRustRustCryptoExperimental,
            })
        );

        // Non-production channel with explicit opt-in succeeds iff `net` feature is compiled.
        let res = evaluate_live_tls_guard(
            TlsBuildChannel::NonProduction,
            ExperimentalTlsOptIn::pure_rust_experimental(),
        );
        #[cfg(feature = "net")]
        assert_eq!(res, Ok(TlsProviderProfile::PureRustRustCryptoExperimental));
        #[cfg(not(feature = "net"))]
        assert_eq!(res, Err(TlsGuardError::NetFeatureDisabled));
    }
}
