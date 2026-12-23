//! HTTP transport, cookie jar, and ADR 0005 Pure-Rust TLS policy wiring for [`BrowserApp`].

use std::sync::Arc;

use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, AuditRecord, DEFAULT_RIGHTS_USER_AGENT,
    OfflineRightsFetcher, RightsPolicyEvaluator, TrustLevel,
};
use web_engine::{CookieJar, HttpFetcher};

use super::HttpRightsOriginFetcher;
#[cfg(feature = "net")]
use super::to_engine_navigation_policy;
use crate::BrowserApp;
use crate::tls_policy::{
    ExperimentalTlsOptIn, TlsBuildChannel, TlsGuardError, TlsProviderProfile,
    evaluate_live_tls_guard,
};

impl BrowserApp {
    /// Re-attaches the stored [`HttpFetcher`] (if any) to [`web_engine::PureRustWebEngine`] and
    /// attaches a live [`HttpRightsOriginFetcher`]-backed [`RightsPolicyEvaluator`] on the
    /// orchestrator.
    pub(crate) fn reattach_http_fetcher(&mut self) {
        if let Some(fetcher) = self.http_fetcher.as_ref() {
            let boxed: Box<dyn HttpFetcher> = Box::new(Arc::clone(fetcher));
            self.orchestrator.engine_mut().set_http_fetcher(Some(boxed));
            self.orchestrator
                .set_rights_evaluator(RightsPolicyEvaluator::new(
                    DEFAULT_RIGHTS_USER_AGENT,
                    Arc::new(HttpRightsOriginFetcher::new(Arc::clone(fetcher))),
                ));
        }
    }

    /// Attaches a custom or [`web_engine::PureRustHttpFetcher`] to the live
    /// [`web_engine::PureRustWebEngine`] so network navigations fetch real HTTP/HTTPS documents
    /// instead of synthetic fallback shells, and emits a compliance [`AuditRecord`].
    pub fn with_http_fetcher(&mut self, fetcher: Arc<dyn HttpFetcher>) -> &mut Self {
        self.http_fetcher = Some(fetcher);
        self.reattach_http_fetcher();
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "attached HttpFetcher transport to PureRustWebEngine",
        ));
        self
    }

    /// Builds the live Pure-Rust [`web_engine::PureRustHttpFetcher`] configured with the
    /// active [`browser_core::BrowserConfig::navigation`] policy and the shared [`CookieJar`].
    #[cfg(feature = "net")]
    #[must_use]
    pub(crate) fn build_live_http_fetcher(&self) -> web_engine::PureRustHttpFetcher {
        web_engine::PureRustHttpFetcher::new()
            .with_navigation_policy(to_engine_navigation_policy(&self.config.navigation))
            .with_cookie_jar(Arc::clone(&self.cookie_jar))
            .with_privacy_signals(self.privacy_signals.clone())
    }

    /// Activates experimental Pure-Rust post-quantum TLS (`rustls-pq-rustcrypto`, supporting
    /// hybrid `X25519MLKEM768` and TLS 1.2 fallback) and attaches
    /// [`web_engine::PureRustHttpFetcher`] after enforcing the ADR 0005 fail-closed guard,
    /// recording an [`AuditRecord`] for both allowed and denied attempts.
    ///
    /// # Errors
    /// Returns [`TlsGuardError`] if the ADR 0005 guard rejects activation or `feature = "net"` is off.
    pub fn try_enable_experimental_pure_rust_tls(
        &mut self,
        opt_in: ExperimentalTlsOptIn,
    ) -> Result<TlsProviderProfile, TlsGuardError> {
        match evaluate_live_tls_guard(self.tls_build_channel, opt_in) {
            Ok(profile) => {
                #[cfg(feature = "net")]
                {
                    let fetcher: Arc<dyn HttpFetcher> = Arc::new(self.build_live_http_fetcher());
                    self.http_fetcher = Some(fetcher);
                    self.reattach_http_fetcher();
                    self.tls_provider_profile = profile;
                    self.orchestrator.audit_sink().record(AuditRecord::new(
                        ActorIdentity::Human,
                        TrustLevel::TrustedSystem,
                        AuditEventKind::SensitiveAction,
                        AuditOutcome::Allowed,
                        format!(
                            "enabled experimental Pure-Rust TLS and attached PureRustHttpFetcher (profile={}, channel={}, explicit_opt_in={}, post_quantum_x25519mlkem768={}, production_release_allowed={})",
                            profile.provider_name(),
                            self.tls_build_channel.as_str(),
                            opt_in.explicit_non_production_opt_in,
                            profile.supports_post_quantum_x25519mlkem768(),
                            profile.is_production_release_allowed(),
                        ),
                    ));
                    Ok(profile)
                }
                #[cfg(not(feature = "net"))]
                {
                    let _ = profile;
                    let err = TlsGuardError::NetFeatureDisabled;
                    self.record_denied_tls_activation(opt_in, &err);
                    Err(err)
                }
            }
            Err(err) => {
                self.record_denied_tls_activation(opt_in, &err);
                Err(err)
            }
        }
    }

    fn record_denied_tls_activation(&self, opt_in: ExperimentalTlsOptIn, err: &TlsGuardError) {
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::SensitiveAction,
            AuditOutcome::Denied {
                reason: err.to_string(),
            },
            format!(
                "denied experimental TLS activation (requested_profile={}, channel={}, explicit_opt_in={}, production_release_allowed={})",
                opt_in.requested_profile.provider_name(),
                self.tls_build_channel.as_str(),
                opt_in.explicit_non_production_opt_in,
                opt_in.requested_profile.is_production_release_allowed(),
            ),
        ));
    }

    /// Builder wrapper around [`Self::try_enable_experimental_pure_rust_tls`] that enforces the
    /// ADR 0005 fail-closed runtime TLS guard before attaching a live
    /// [`web_engine::PureRustHttpFetcher`].
    ///
    /// # Errors
    /// Returns [`TlsGuardError`] if the ADR 0005 runtime guard rejects activation.
    pub fn with_live_http_fetcher(
        mut self,
        opt_in: ExperimentalTlsOptIn,
    ) -> Result<Self, TlsGuardError> {
        self.try_enable_experimental_pure_rust_tls(opt_in)?;
        Ok(self)
    }

    /// Detaches any configured [`HttpFetcher`] from [`web_engine::PureRustWebEngine`], restores
    /// [`OfflineRightsFetcher`] and [`TlsProviderProfile::PureRustOfflineDefault`], and records an
    /// [`AuditRecord`].
    pub fn clear_http_fetcher(&mut self) {
        self.orchestrator.engine_mut().set_http_fetcher(None);
        self.http_fetcher = None;
        self.tls_provider_profile = TlsProviderProfile::PureRustOfflineDefault;
        self.orchestrator
            .set_rights_evaluator(RightsPolicyEvaluator::new(
                DEFAULT_RIGHTS_USER_AGENT,
                Arc::new(OfflineRightsFetcher::new()),
            ));
        self.orchestrator.audit_sink().record(AuditRecord::new(
            ActorIdentity::Human,
            TrustLevel::TrustedSystem,
            AuditEventKind::Navigation,
            AuditOutcome::Allowed,
            "detached HttpFetcher transport from PureRustWebEngine (offline mode)",
        ));
    }

    /// Returns `true` when an [`HttpFetcher`] is currently attached to
    /// [`web_engine::PureRustWebEngine`].
    #[must_use]
    pub fn has_http_fetcher(&self) -> bool {
        self.orchestrator.engine().has_http_fetcher()
    }

    /// Returns a cloned handle to the configured [`HttpFetcher`], if any.
    #[must_use]
    pub fn http_fetcher(&self) -> Option<Arc<dyn HttpFetcher>> {
        self.http_fetcher.as_ref().map(Arc::clone)
    }

    /// Returns a shared handle to the application's RFC 6265 [`CookieJar`].
    #[must_use]
    pub fn cookie_jar(&self) -> Arc<CookieJar> {
        Arc::clone(&self.cookie_jar)
    }

    /// Overrides the reported [`TlsProviderProfile`] for policy inspection and testing
    /// (defaults to [`TlsProviderProfile::PureRustOfflineDefault`]).
    #[must_use]
    pub const fn with_tls_provider_profile(mut self, profile: TlsProviderProfile) -> Self {
        self.tls_provider_profile = profile;
        self
    }

    /// Configures the [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard
    /// (defaults to [`TlsBuildChannel::current`]).
    #[must_use]
    pub const fn with_tls_build_channel(mut self, channel: TlsBuildChannel) -> Self {
        self.tls_build_channel = channel;
        self
    }

    /// Updates the [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard.
    pub fn set_tls_build_channel(&mut self, channel: TlsBuildChannel) {
        self.tls_build_channel = channel;
    }

    /// Returns the active [`TlsBuildChannel`] enforced by the ADR 0005 runtime TLS guard.
    #[must_use]
    pub const fn tls_build_channel(&self) -> TlsBuildChannel {
        self.tls_build_channel
    }

    /// Returns the active Pure-Rust [`TlsProviderProfile`] (defaults to
    /// [`TlsProviderProfile::PureRustOfflineDefault`]).
    #[must_use]
    pub const fn tls_provider_profile(&self) -> TlsProviderProfile {
        self.tls_provider_profile
    }

    /// Returns a human- and log-readable diagnostic describing the active TLS crypto provider
    /// policy, Pure-Rust compliance, post-quantum `X25519MLKEM768` support, and `deny.toml`
    /// ban alignment.
    #[must_use]
    pub fn tls_policy_diagnostic(&self) -> String {
        self.tls_provider_profile.diagnostic()
    }
}
