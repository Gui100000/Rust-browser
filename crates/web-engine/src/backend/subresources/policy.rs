//! Security policy validation, HTTPS-downgrade checks, diagnostic recording, and
//! commit-time defense-in-depth filtering for fetched subresources.

use std::collections::HashSet;

use crate::adblock::ContentBlocker;
use crate::diagnostics::{CompatibilityDiagnostic, CompatibilitySeverity, WebFeatureCategory};
use crate::net::{HttpFetchError, redact_url_for_error};

use super::super::policy::ValidatedTarget;
use super::super::{EngineError, EngineNavigationPolicy, push_diagnostic_dedup};
use super::{FetchedSubresourceBundle, SubresourceKind};

pub(in crate::backend) fn validate_network_target(
    policy: &EngineNavigationPolicy,
    url: &str,
) -> Result<String, EngineError> {
    match policy.validate_url(url)? {
        ValidatedTarget::Network(net_url) => Ok(net_url),
        ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. } => {
            Err(EngineError::NavigationFailed {
                url: "<redacted>".to_owned(),
                reason: "fetch_and_load_url only accepts http:// and https:// URLs".to_owned(),
            })
        }
    }
}

pub(super) fn is_https_downgrade(
    policy: &EngineNavigationPolicy,
    origin_url: &str,
    target_url: &str,
) -> bool {
    policy.block_https_downgrades
        && origin_url.len() >= 8
        && origin_url[..8].eq_ignore_ascii_case("https://")
        && target_url.len() >= 7
        && target_url[..7].eq_ignore_ascii_case("http://")
}

pub(in crate::backend) fn validate_post_redirect_target(
    policy: &EngineNavigationPolicy,
    requested_url: &str,
    final_url: &str,
) -> Result<String, EngineError> {
    let validated_final_url = match policy.validate_url(final_url)? {
        ValidatedTarget::Network(net_url) => net_url,
        ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. } => {
            return Err(EngineError::NavigationFailed {
                url: redact_url_for_error(final_url),
                reason: "redirect final_url must remain an allowed http:// or https:// URL"
                    .to_owned(),
            });
        }
    };
    if is_https_downgrade(policy, requested_url, &validated_final_url) {
        return Err(EngineError::NavigationFailed {
            url: redact_url_for_error(&validated_final_url),
            reason: "HTTPS-to-HTTP downgrade redirect is blocked by navigation policy".to_owned(),
        });
    }
    Ok(validated_final_url)
}

pub(in crate::backend) fn cancelled_navigation_error(url: &str) -> EngineError {
    let redacted_url = redact_url_for_error(url);
    EngineError::NavigationFailed {
        url: redacted_url.clone(),
        reason: HttpFetchError::Cancelled { redacted_url }.to_string(),
    }
}

pub(super) fn has_non_network_scheme(raw: &str) -> bool {
    if let Some((scheme, _)) = raw.split_once(':')
        && !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        && !raw.starts_with('/')
    {
        return !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https");
    }
    false
}

pub(super) fn record_subresource_diagnostic(
    diagnostics: &mut Vec<CompatibilityDiagnostic>,
    feature: impl Into<String>,
    message: impl Into<String>,
) {
    push_diagnostic_dedup(
        diagnostics,
        CompatibilityDiagnostic {
            category: WebFeatureCategory::LegacyWebApi,
            severity: CompatibilitySeverity::Warning,
            feature: feature.into(),
            message: message.into(),
        },
    );
}

pub(super) fn validate_subresource_url(
    policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_url: &str,
    target_url: &str,
    kind: SubresourceKind,
) -> Result<String, String> {
    let validated = match policy.validate_url(target_url) {
        Ok(ValidatedTarget::Network(net_url)) => net_url,
        Ok(ValidatedTarget::AboutBlank | ValidatedTarget::LocalFile { .. }) => {
            return Err("subresource URL must use http:// or https://".to_owned());
        }
        Err(err) => return Err(err.to_string()),
    };
    if is_https_downgrade(policy, document_url, &validated) {
        return Err("HTTPS-to-HTTP subresource downgrade blocked by navigation policy".to_owned());
    }
    if let Some(blocker) = content_blocker {
        let decision = blocker.check_request(&validated, document_url, kind.adblock_request_type());
        if decision.blocked {
            return Err(format!(
                "blocked by content blocker ({})",
                decision.matched_filter.unwrap_or_else(|| "rule".to_owned())
            ));
        }
    }
    Ok(validated)
}

/// Defense-in-depth re-validation of a [`FetchedSubresourceBundle`] on commit against the active
/// [`EngineNavigationPolicy`] and optional [`ContentBlocker`], filtering out any disallowed items.
pub(in crate::backend) fn filter_subresource_bundle_for_commit(
    bundle: FetchedSubresourceBundle,
    navigation_policy: &EngineNavigationPolicy,
    content_blocker: Option<&dyn ContentBlocker>,
    document_final_url: &str,
) -> FetchedSubresourceBundle {
    let mut filtered = FetchedSubresourceBundle {
        diagnostics: bundle.diagnostics,
        skipped_count: bundle.skipped_count,
        ..FetchedSubresourceBundle::default()
    };
    let mut counted_assets: HashSet<(SubresourceKind, String)> = HashSet::new();

    for (node_id, (url, css)) in bundle.stylesheets {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &url,
            SubresourceKind::Stylesheet,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Stylesheet, url.clone())) {
                filtered.total_bytes_fetched =
                    filtered.total_bytes_fetched.saturating_add(css.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.stylesheets.insert(node_id, (url, css));
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    for (node_id, (url, js)) in bundle.scripts {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &url,
            SubresourceKind::Script,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Script, url.clone())) {
                filtered.total_bytes_fetched =
                    filtered.total_bytes_fetched.saturating_add(js.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.scripts.insert(node_id, (url, js));
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    for (node_id, asset) in bundle.images {
        if validate_subresource_url(
            navigation_policy,
            content_blocker,
            document_final_url,
            &asset.url,
            SubresourceKind::Image,
        )
        .is_ok()
        {
            if counted_assets.insert((SubresourceKind::Image, asset.url.clone())) {
                filtered.total_bytes_fetched = filtered
                    .total_bytes_fetched
                    .saturating_add(asset.bytes.len());
                filtered.fetched_count = filtered.fetched_count.saturating_add(1);
            }
            filtered.images.insert(node_id, asset);
        } else {
            filtered.skipped_count = filtered.skipped_count.saturating_add(1);
        }
    }

    filtered
}
