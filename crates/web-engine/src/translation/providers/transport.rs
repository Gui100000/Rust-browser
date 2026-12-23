//! Shared HTTP transport validation, authenticated JSON POST, and segment assembly helpers.

use std::collections::BTreeMap;
use std::net::IpAddr;

use crate::backend::{EngineError, WebEngineError};
use crate::net::{
    HttpFetcher, HttpRequest, HttpResponse, HttpScheme, ParsedHttpUrl, redact_url_for_error,
};

use super::super::{TranslatedSegment, TranslationSegment};
use super::credentials::{TranslationCredentialProvider, zeroize_string};

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn validate_endpoint_scheme(
    endpoint_url: &str,
    allow_http: bool,
) -> Result<(), WebEngineError> {
    let redacted = redact_url_for_error(endpoint_url);
    let parsed = ParsedHttpUrl::parse(endpoint_url).map_err(|_| {
        EngineError::TranslationError(format!(
            "translation provider endpoint must be a valid https:// URL ({redacted})"
        ))
    })?;

    match parsed.scheme {
        HttpScheme::Https => Ok(()),
        HttpScheme::Http if allow_http && is_loopback_host(&parsed.host) => Ok(()),
        HttpScheme::Http if allow_http => Err(EngineError::TranslationError(format!(
            "translation provider http:// endpoint is only allowed for loopback hosts; use https:// ({redacted})"
        ))),
        HttpScheme::Http => Err(EngineError::TranslationError(format!(
            "translation provider endpoint must use https:// ({redacted})"
        ))),
    }
}

pub(super) fn execute_authenticated_json_post(
    fetcher: &dyn HttpFetcher,
    endpoint_url: &str,
    payload_json: String,
    extra_headers: BTreeMap<String, String>,
    credentials: Option<&dyn TranslationCredentialProvider>,
) -> Result<HttpResponse, WebEngineError> {
    let mut request =
        HttpRequest::post(endpoint_url, "application/json", payload_json.into_bytes())
            .with_header("Accept", "application/json");
    for (k, v) in extra_headers {
        request.headers.insert(k, v);
    }

    let mut injected_auth_key: Option<String> = None;
    if let Some(provider) = credentials {
        provider.with_auth_header(&mut |name, value| {
            request.headers.insert(name.to_owned(), value.to_owned());
            request.mark_header_sensitive(name);
            injected_auth_key = Some(name.to_owned());
        })?;
    }

    let fetch_result = fetcher.fetch(&request);

    // Immediately zeroize the injected authentication header value from the temporary request.
    if let Some(ref key) = injected_auth_key
        && let Some(secret_val) = request.headers.remove(key)
    {
        zeroize_string(secret_val);
    }

    let response = fetch_result.map_err(|err| {
        EngineError::TranslationError(format!("translation HTTP request failed: {err}"))
    })?;

    if !(200..300).contains(&response.metadata.status_code) {
        return Err(EngineError::TranslationError(format!(
            "translation provider returned HTTP {} ({})",
            response.metadata.status_code,
            redact_url_for_error(endpoint_url)
        )));
    }

    Ok(response)
}

pub(super) fn verbatim_results(
    segments: &[TranslationSegment],
    source_lang: &str,
    target_lang: &str,
) -> Vec<TranslatedSegment> {
    segments
        .iter()
        .map(|seg| TranslatedSegment {
            node_id: seg.node_id,
            source_language: source_lang.to_owned(),
            target_language: target_lang.to_owned(),
            original_text: seg.original_text.clone(),
            translated_text: seg.original_text.clone(),
            preserved_verbatim: true,
        })
        .collect()
}

pub(super) fn assemble_translated_segments(
    segments: &[TranslationSegment],
    translated_map: &BTreeMap<u64, String>,
    source_lang: &str,
    target_lang: &str,
) -> Result<Vec<TranslatedSegment>, WebEngineError> {
    let mut results = Vec::with_capacity(segments.len());
    for seg in segments {
        if !seg.translatable {
            results.push(TranslatedSegment {
                node_id: seg.node_id,
                source_language: source_lang.to_owned(),
                target_language: target_lang.to_owned(),
                original_text: seg.original_text.clone(),
                translated_text: seg.original_text.clone(),
                preserved_verbatim: true,
            });
        } else {
            let translated = translated_map.get(&seg.node_id).ok_or_else(|| {
                EngineError::TranslationError(format!(
                    "missing translated text for node_id {}",
                    seg.node_id
                ))
            })?;
            results.push(TranslatedSegment {
                node_id: seg.node_id,
                source_language: source_lang.to_owned(),
                target_language: target_lang.to_owned(),
                original_text: seg.original_text.clone(),
                translated_text: translated.clone(),
                preserved_verbatim: false,
            });
        }
    }
    Ok(results)
}
