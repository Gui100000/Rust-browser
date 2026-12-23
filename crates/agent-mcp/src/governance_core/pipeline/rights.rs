use browser_core::{
    ActorIdentity, AuditEventKind, AuditOutcome, ControlMode, DEFAULT_RIGHTS_USER_AGENT,
    RightsDecision, RightsMetadata, TabId, TrustLevel,
};
use file_normalizer::{DocumentNormalizer, HtmlNormalizer, NormalizationInput, NormalizerError};
use web_engine::backend::LoadedDocumentSnapshot;

use crate::protocol::AgentError;

use super::super::{GovernanceCore, GovernanceServices};

pub(super) fn record_rights_denied_audit(
    services: &GovernanceServices,
    tab_id: TabId,
    actor: &ActorIdentity,
    trust: TrustLevel,
    correlation_id: Option<&str>,
    url: &str,
    error: &AgentError,
) {
    services.record_audit(
        actor.clone(),
        trust,
        correlation_id,
        Some(tab_id),
        AuditEventKind::Navigation,
        AuditOutcome::Denied {
            reason: error.to_string(),
        },
        format!("rights policy blocked automated navigation to {url}"),
    );
}

impl GovernanceCore {
    /// Extracts page-level [`RightsMetadata`] from a live [`LoadedDocumentSnapshot`] using
    /// HTTP response headers (`X-Robots-Tag`, `TDM-Reservation`, `TDM-Policy`) and HTML `<meta>`
    /// directives.
    pub(crate) fn extract_page_rights_from_snapshot(
        &self,
        snapshot: Option<&LoadedDocumentSnapshot>,
    ) -> Option<RightsMetadata> {
        let snap = snapshot?;
        let input = NormalizationInput {
            source_uri: snap.final_url.clone(),
            mime_type: snap
                .content_type
                .clone()
                .unwrap_or_else(|| "text/html".to_owned()),
            content: snap.raw_html.clone(),
        };
        if let Ok(bundle) = self
            .normalizer
            .normalize_with_headers(&input, &snap.headers)
            && bundle.rights_metadata.is_some()
        {
            return bundle.rights_metadata;
        }
        match HtmlNormalizer.normalize_with_headers(&input, &snap.headers) {
            Ok(bundle) if bundle.rights_metadata.is_some() => bundle.rights_metadata,
            Err(NormalizerError::InvalidSourceUri(_)) => {
                let fallback_input = NormalizationInput {
                    source_uri: "https://local.invalid/".to_owned(),
                    mime_type: "text/html".to_owned(),
                    content: snap.raw_html.clone(),
                };
                HtmlNormalizer
                    .normalize_with_headers(&fallback_input, &snap.headers)
                    .ok()
                    .and_then(|bundle| bundle.rights_metadata)
                    .or_else(|| {
                        let meta = RightsMetadata::from_http_headers(
                            &snap.headers,
                            DEFAULT_RIGHTS_USER_AGENT,
                        );
                        (!meta.is_empty()).then_some(meta)
                    })
            }
            _ => {
                let meta =
                    RightsMetadata::from_http_headers(&snap.headers, DEFAULT_RIGHTS_USER_AGENT);
                (!meta.is_empty()).then_some(meta)
            }
        }
    }

    /// Enforces post-redirect and page-level [`RightsMetadata`] after a navigation completes,
    /// recording a denied [`browser_core::AuditRecord`] whenever automated ingestion is blocked.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn enforce_page_rights_after_navigation(
        &self,
        services: &GovernanceServices,
        tab_id: TabId,
        mode: ControlMode,
        expected_url: &str,
        current_url: &str,
        loaded_document: Option<&LoadedDocumentSnapshot>,
        actor: &ActorIdentity,
        trust: TrustLevel,
        correlation_id: Option<&str>,
    ) -> Result<RightsDecision, AgentError> {
        let page_rights = self.extract_page_rights_from_snapshot(loaded_document);
        if current_url != expected_url || page_rights.is_some() {
            match self.enforce_rights_policy(current_url, mode, page_rights.as_ref()) {
                Ok(decision) => return Ok(decision),
                Err(error) => {
                    record_rights_denied_audit(
                        services,
                        tab_id,
                        actor,
                        trust,
                        correlation_id,
                        current_url,
                        &error,
                    );
                    return Err(error);
                }
            }
        }
        Ok(RightsDecision::Allow)
    }
}
