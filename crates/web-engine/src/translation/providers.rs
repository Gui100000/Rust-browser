//! Live [`PageTranslator`] providers over `Arc<dyn HttpFetcher>` with zeroizing credentials.
//!
//! Provides:
//! - [`ZeroizingSecret`] and [`TranslationCredentialProvider`] (plus [`CallbackCredentialProvider`]
//!   and [`ZeroizingHeaderCredential`]) for injecting `Authorization` / `x-api-key` headers without
//!   retaining secret bytes in memory or leaking secrets into logs or `Debug` output.
//! - [`ByokLlmPageTranslator`] supporting OpenAI-compatible and Anthropic-compatible HTTPS JSON
//!   chat endpoints.
//! - [`HttpTranslationApiProvider`] supporting structured REST translation APIs (LibreTranslate
//!   and DeepL-compatible JSON endpoints).
//! - [`FallbackPageTranslator`] chaining a primary live provider with [`DictionaryPageTranslator`]
//!   when fallback is explicitly enabled (failing closed when disabled).

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};
use crate::net::{HttpFetcher, HttpRequest, HttpScheme, ParsedHttpUrl, redact_url_for_error};

use super::json_codec::{JsonValue, parse_json, push_json_string};
use super::language::{detect_language_heuristic, resolve_source_language};
use super::{
    DictionaryPageTranslator, PageTranslator, TranslatedSegment, TranslationSegment,
    TranslationTargetLanguage,
};

/// Default maximum number of translatable segments sent per HTTP request batch.
pub const DEFAULT_PROVIDER_BATCH_SIZE: usize = 64;

/// Default `max_tokens` parameter for BYOK LLM translation requests.
pub const DEFAULT_LLM_MAX_TOKENS: u32 = 4_096;

/// Pure-Rust zeroizing secret byte container (`#![forbid(unsafe_code)]`).
///
/// Overwrites all owned secret bytes with `0u8` on [`Drop`] (prevented from dead-store
/// elimination via [`std::hint::black_box`]) and always redacts its [`fmt::Debug`] output.
pub struct ZeroizingSecret {
    bytes: Vec<u8>,
}

impl ZeroizingSecret {
    /// Wraps an owned UTF-8 secret string; its underlying bytes are zeroized on drop.
    #[must_use]
    pub fn new(secret: String) -> Self {
        Self {
            bytes: secret.into_bytes(),
        }
    }

    /// Borrows the secret as a UTF-8 string slice for immediate scoped use.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([REDACTED])")
    }
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    std::hint::black_box(bytes);
}

fn zeroize_string(s: String) {
    let mut bytes = s.into_bytes();
    zeroize_bytes(&mut bytes);
}

/// Scoped, zeroizing credential provider callback trait for live HTTP/LLM translation providers.
///
/// Decouples `crates/web-engine` from any external vault crate (zero dependency on `browser-core`)
/// while allowing callers to inject `Authorization` / `x-api-key` headers on demand without
/// retaining plaintext credentials in provider structs or logs.
pub trait TranslationCredentialProvider: Send + Sync {
    /// Invokes `apply_header(header_name, header_value)` with the ephemeral authentication header.
    ///
    /// Implementations should zeroize any temporary secret buffers immediately after `apply_header`
    /// returns.
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError>;
}

type CredentialFactoryFn =
    dyn Fn() -> Result<(String, ZeroizingSecret), WebEngineError> + Send + Sync;

/// Callback-based [`TranslationCredentialProvider`] that fetches ephemeral credentials on demand
/// (e.g., from an OS keyring or encrypted vault) and zeroizes the [`ZeroizingSecret`] immediately
/// after each request header is constructed.
pub struct CallbackCredentialProvider {
    factory: Box<CredentialFactoryFn>,
}

impl CallbackCredentialProvider {
    /// Creates a [`CallbackCredentialProvider`] from a `Send + Sync` closure returning
    /// `(header_name, ZeroizingSecret)`.
    #[must_use]
    pub fn new<F>(factory: F) -> Self
    where
        F: Fn() -> Result<(String, ZeroizingSecret), WebEngineError> + Send + Sync + 'static,
    {
        Self {
            factory: Box::new(factory),
        }
    }
}

impl fmt::Debug for CallbackCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CallbackCredentialProvider([REDACTED])")
    }
}

impl TranslationCredentialProvider for CallbackCredentialProvider {
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError> {
        let (header_name, secret) = (self.factory)()?;
        if !header_name.is_empty() && !secret.is_empty() {
            apply_header(&header_name, secret.as_str());
        }
        // `secret` is dropped and zeroized here.
        Ok(())
    }
}

/// Self-zeroizing static header credential (redacted [`fmt::Debug`], zeroed on [`Drop`]).
pub struct ZeroizingHeaderCredential {
    header_name: String,
    header_value: ZeroizingSecret,
}

impl ZeroizingHeaderCredential {
    /// Creates an `Authorization: Bearer <token>` credential.
    #[must_use]
    pub fn bearer(token: impl Into<String>) -> Self {
        let mut raw = token.into();
        let value = format!("Bearer {raw}");
        zeroize_string(std::mem::take(&mut raw));
        Self {
            header_name: "Authorization".to_owned(),
            header_value: ZeroizingSecret::new(value),
        }
    }

    /// Creates a custom API key header credential (e.g. `("x-api-key", key)` or
    /// `("Authorization", "DeepL-Auth-Key ...")`).
    #[must_use]
    pub fn header(header_name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            header_name: header_name.into(),
            header_value: ZeroizingSecret::new(value.into()),
        }
    }
}

impl fmt::Debug for ZeroizingHeaderCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ZeroizingHeaderCredential")
            .field("header_name", &self.header_name)
            .field("header_value", &"[REDACTED]")
            .finish()
    }
}

impl TranslationCredentialProvider for ZeroizingHeaderCredential {
    fn with_auth_header(
        &self,
        apply_header: &mut dyn FnMut(&str, &str),
    ) -> Result<(), WebEngineError> {
        if !self.header_name.is_empty() && !self.header_value.is_empty() {
            apply_header(&self.header_name, self.header_value.as_str());
        }
        Ok(())
    }
}

/// Supported JSON API protocols for [`ByokLlmPageTranslator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmApiProtocol {
    /// OpenAI-compatible Chat Completions endpoint (`/v1/chat/completions`).
    #[default]
    OpenAiCompatible,
    /// Anthropic-compatible Messages endpoint (`/v1/messages`).
    AnthropicCompatible,
}

/// Configuration for [`ByokLlmPageTranslator`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByokLlmTranslatorConfig {
    /// Target HTTPS endpoint URL (e.g. `https://api.openai.com/v1/chat/completions`).
    pub endpoint_url: String,
    /// Wire protocol format (`OpenAiCompatible` or `AnthropicCompatible`).
    pub protocol: LlmApiProtocol,
    /// Model identifier sent in the JSON payload (e.g. `"gpt-4o-mini"`, `"claude-3-5-haiku-latest"`).
    pub model: String,
    /// Maximum output tokens requested per batch.
    pub max_tokens: u32,
    /// Maximum translatable segments batched into a single HTTP request.
    pub max_segments_per_request: usize,
    /// When `false` (default), non-`https://` endpoints are rejected fail-closed.
    pub allow_http_for_local_endpoint: bool,
}

impl ByokLlmTranslatorConfig {
    /// Creates an OpenAI-compatible [`ByokLlmTranslatorConfig`] with fail-closed HTTPS enforcement.
    #[must_use]
    pub fn openai_compatible(endpoint_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            protocol: LlmApiProtocol::OpenAiCompatible,
            model: model.into(),
            max_tokens: DEFAULT_LLM_MAX_TOKENS,
            max_segments_per_request: DEFAULT_PROVIDER_BATCH_SIZE,
            allow_http_for_local_endpoint: false,
        }
    }

    /// Creates an Anthropic-compatible [`ByokLlmTranslatorConfig`] with fail-closed HTTPS enforcement.
    #[must_use]
    pub fn anthropic_compatible(endpoint_url: impl Into<String>, model: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            protocol: LlmApiProtocol::AnthropicCompatible,
            model: model.into(),
            max_tokens: DEFAULT_LLM_MAX_TOKENS,
            max_segments_per_request: DEFAULT_PROVIDER_BATCH_SIZE,
            allow_http_for_local_endpoint: false,
        }
    }
}

/// Live Bring-Your-Own-Key (BYOK) LLM [`PageTranslator`] operating over `Arc<dyn HttpFetcher>`.
///
/// Supports both OpenAI-compatible and Anthropic-compatible HTTPS JSON endpoints, preserves
/// non-translatable code/URL segments locally without sending them to the LLM, and injects
/// ephemeral authentication headers via [`TranslationCredentialProvider`].
pub struct ByokLlmPageTranslator {
    fetcher: Arc<dyn HttpFetcher>,
    config: ByokLlmTranslatorConfig,
    credentials: Option<Arc<dyn TranslationCredentialProvider>>,
}

impl fmt::Debug for ByokLlmPageTranslator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ByokLlmPageTranslator")
            .field(
                "endpoint_url",
                &redact_url_for_error(&self.config.endpoint_url),
            )
            .field("protocol", &self.config.protocol)
            .field("model", &self.config.model)
            .field("has_credentials", &self.credentials.is_some())
            .finish()
    }
}

impl ByokLlmPageTranslator {
    /// Creates a new [`ByokLlmPageTranslator`] backed by `fetcher` and `config`.
    #[must_use]
    pub fn new(fetcher: Arc<dyn HttpFetcher>, config: ByokLlmTranslatorConfig) -> Self {
        Self {
            fetcher,
            config,
            credentials: None,
        }
    }

    /// Attaches a zeroizing [`TranslationCredentialProvider`] for request authentication.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Arc<dyn TranslationCredentialProvider>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    fn translate_chunk(
        &self,
        chunk: &[&TranslationSegment],
        source_lang: &str,
        target_lang: &str,
    ) -> Result<BTreeMap<u64, String>, WebEngineError> {
        validate_endpoint_scheme(
            &self.config.endpoint_url,
            self.config.allow_http_for_local_endpoint,
        )?;

        let payload_json = build_llm_request_json(&self.config, chunk, source_lang, target_lang);
        let mut extra_headers = BTreeMap::new();
        if self.config.protocol == LlmApiProtocol::AnthropicCompatible {
            extra_headers.insert("anthropic-version".to_owned(), "2023-06-01".to_owned());
        }

        let response = execute_authenticated_json_post(
            self.fetcher.as_ref(),
            &self.config.endpoint_url,
            payload_json,
            extra_headers,
            self.credentials.as_deref(),
        )?;

        let parsed = parse_json(&response.body_text_lossy())?;
        let content_text = match self.config.protocol {
            LlmApiProtocol::OpenAiCompatible => parsed
                .get("choices")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("message"))
                .and_then(|m| m.get("content"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    EngineError::TranslationError(
                        "OpenAI-compatible response missing choices[0].message.content".to_owned(),
                    )
                })?,
            LlmApiProtocol::AnthropicCompatible => parsed
                .get("content")
                .and_then(JsonValue::as_array)
                .and_then(|arr| arr.first())
                .and_then(|c| c.get("text"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    EngineError::TranslationError(
                        "Anthropic-compatible response missing content[0].text".to_owned(),
                    )
                })?,
        };

        parse_llm_segment_translations(content_text, chunk)
    }
}

impl PageTranslator for ByokLlmPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        let source_lang =
            resolve_source_language(segments, source_lang_hint, |s| self.detect_language(s));
        let target_str = target_lang.as_str().to_owned();
        let same_language = source_lang.eq_ignore_ascii_case(&target_str);

        if same_language {
            return Ok(verbatim_results(segments, &source_lang, &target_str));
        }

        let translatable: Vec<&TranslationSegment> =
            segments.iter().filter(|s| s.translatable).collect();
        if translatable.is_empty() {
            return Ok(verbatim_results(segments, &source_lang, &target_str));
        }

        let batch_size = self.config.max_segments_per_request.max(1);
        let mut translated_map: BTreeMap<u64, String> = BTreeMap::new();
        for chunk in translatable.chunks(batch_size) {
            let chunk_map = self.translate_chunk(chunk, &source_lang, &target_str)?;
            translated_map.extend(chunk_map);
        }

        assemble_translated_segments(segments, &translated_map, &source_lang, &target_str)
    }

    fn detect_language(&self, sample: &str) -> String {
        detect_language_heuristic(sample)
    }
}

/// Supported structured REST translation API formats for [`HttpTranslationApiProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationApiFormat {
    /// LibreTranslate-compatible JSON endpoint (`{"q": [...], "source": ..., "target": ...}`).
    #[default]
    LibreTranslate,
    /// DeepL-compatible JSON endpoint (`{"text": [...], "target_lang": ...}`).
    DeepL,
}

/// Configuration for [`HttpTranslationApiProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTranslationApiConfig {
    /// Target HTTPS endpoint URL (e.g. `https://api-free.deepl.com/v2/translate`).
    pub endpoint_url: String,
    /// Structured REST translation API format (`LibreTranslate` or `DeepL`).
    pub format: TranslationApiFormat,
    /// Maximum translatable segments batched into a single HTTP request.
    pub max_segments_per_request: usize,
    /// When `false` (default), non-`https://` endpoints are rejected fail-closed.
    pub allow_http_for_local_endpoint: bool,
}

impl HttpTranslationApiConfig {
    /// Creates a LibreTranslate-compatible [`HttpTranslationApiConfig`].
    #[must_use]
    pub fn libre_translate(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            format: TranslationApiFormat::LibreTranslate,
            max_segments_per_request: DEFAULT_PROVIDER_BATCH_SIZE,
            allow_http_for_local_endpoint: false,
        }
    }

    /// Creates a DeepL-compatible [`HttpTranslationApiConfig`].
    #[must_use]
    pub fn deepl(endpoint_url: impl Into<String>) -> Self {
        Self {
            endpoint_url: endpoint_url.into(),
            format: TranslationApiFormat::DeepL,
            max_segments_per_request: DEFAULT_PROVIDER_BATCH_SIZE,
            allow_http_for_local_endpoint: false,
        }
    }
}

/// Live structured REST [`PageTranslator`] (LibreTranslate / DeepL-compatible) operating over
/// `Arc<dyn HttpFetcher>` with zeroizing credentials.
pub struct HttpTranslationApiProvider {
    fetcher: Arc<dyn HttpFetcher>,
    config: HttpTranslationApiConfig,
    credentials: Option<Arc<dyn TranslationCredentialProvider>>,
}

impl fmt::Debug for HttpTranslationApiProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTranslationApiProvider")
            .field(
                "endpoint_url",
                &redact_url_for_error(&self.config.endpoint_url),
            )
            .field("format", &self.config.format)
            .field("has_credentials", &self.credentials.is_some())
            .finish()
    }
}

impl HttpTranslationApiProvider {
    /// Creates a new [`HttpTranslationApiProvider`] backed by `fetcher` and `config`.
    #[must_use]
    pub fn new(fetcher: Arc<dyn HttpFetcher>, config: HttpTranslationApiConfig) -> Self {
        Self {
            fetcher,
            config,
            credentials: None,
        }
    }

    /// Attaches a zeroizing [`TranslationCredentialProvider`] for request authentication.
    #[must_use]
    pub fn with_credentials(mut self, credentials: Arc<dyn TranslationCredentialProvider>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    fn translate_chunk(
        &self,
        chunk: &[&TranslationSegment],
        source_lang: &str,
        target_lang: &str,
    ) -> Result<BTreeMap<u64, String>, WebEngineError> {
        validate_endpoint_scheme(
            &self.config.endpoint_url,
            self.config.allow_http_for_local_endpoint,
        )?;

        let payload_json =
            build_rest_api_request_json(&self.config, chunk, source_lang, target_lang);
        let response = execute_authenticated_json_post(
            self.fetcher.as_ref(),
            &self.config.endpoint_url,
            payload_json,
            BTreeMap::new(),
            self.credentials.as_deref(),
        )?;

        let parsed = parse_json(&response.body_text_lossy())?;
        let translated_texts: Vec<String> = match self.config.format {
            TranslationApiFormat::LibreTranslate => {
                let field = parsed.get("translatedText").ok_or_else(|| {
                    EngineError::TranslationError(
                        "LibreTranslate response missing 'translatedText' field".to_owned(),
                    )
                })?;
                if let Some(arr) = field.as_array() {
                    arr.iter()
                        .map(|v| {
                            v.as_str().map(str::to_owned).ok_or_else(|| {
                                EngineError::TranslationError(
                                    "LibreTranslate 'translatedText' array contains non-string element"
                                        .to_owned(),
                                )
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?
                } else if let Some(single) = field.as_str() {
                    vec![single.to_owned()]
                } else {
                    return Err(EngineError::TranslationError(
                        "LibreTranslate 'translatedText' must be a string or array of strings"
                            .to_owned(),
                    ));
                }
            }
            TranslationApiFormat::DeepL => {
                let arr = parsed
                    .get("translations")
                    .and_then(JsonValue::as_array)
                    .ok_or_else(|| {
                        EngineError::TranslationError(
                            "DeepL response missing 'translations' array".to_owned(),
                        )
                    })?;
                arr.iter()
                    .map(|item| {
                        item.get("text")
                            .and_then(JsonValue::as_str)
                            .map(str::to_owned)
                            .ok_or_else(|| {
                                EngineError::TranslationError(
                                    "DeepL translation item missing 'text' field".to_owned(),
                                )
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?
            }
        };

        if translated_texts.len() != chunk.len() {
            return Err(EngineError::TranslationError(format!(
                "translation API returned {} texts for {} input segments",
                translated_texts.len(),
                chunk.len()
            )));
        }

        let mut map = BTreeMap::new();
        for (seg, text) in chunk.iter().zip(translated_texts) {
            map.insert(seg.node_id, text);
        }
        Ok(map)
    }
}

impl PageTranslator for HttpTranslationApiProvider {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        let source_lang =
            resolve_source_language(segments, source_lang_hint, |s| self.detect_language(s));
        let target_str = target_lang.as_str().to_owned();
        let same_language = source_lang.eq_ignore_ascii_case(&target_str);

        if same_language {
            return Ok(verbatim_results(segments, &source_lang, &target_str));
        }

        let translatable: Vec<&TranslationSegment> =
            segments.iter().filter(|s| s.translatable).collect();
        if translatable.is_empty() {
            return Ok(verbatim_results(segments, &source_lang, &target_str));
        }

        let batch_size = self.config.max_segments_per_request.max(1);
        let mut translated_map: BTreeMap<u64, String> = BTreeMap::new();
        for chunk in translatable.chunks(batch_size) {
            let chunk_map = self.translate_chunk(chunk, &source_lang, &target_str)?;
            translated_map.extend(chunk_map);
        }

        assemble_translated_segments(segments, &translated_map, &source_lang, &target_str)
    }

    fn detect_language(&self, sample: &str) -> String {
        detect_language_heuristic(sample)
    }
}

/// Resilient [`PageTranslator`] chaining a primary live provider with a local
/// [`DictionaryPageTranslator`] when fallback is explicitly enabled, and failing closed when
/// disabled.
pub struct FallbackPageTranslator {
    primary: Box<dyn PageTranslator>,
    fallback: DictionaryPageTranslator,
    fallback_enabled: bool,
}

impl fmt::Debug for FallbackPageTranslator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackPageTranslator")
            .field("fallback_enabled", &self.fallback_enabled)
            .finish()
    }
}

impl FallbackPageTranslator {
    /// Creates a [`FallbackPageTranslator`] using `primary` and the built-in
    /// [`DictionaryPageTranslator::with_builtin_glossary`] fallback.
    ///
    /// When `fallback_enabled` is `false`, any error from `primary` is propagated fail-closed.
    #[must_use]
    pub fn new(primary: Box<dyn PageTranslator>, fallback_enabled: bool) -> Self {
        Self {
            primary,
            fallback: DictionaryPageTranslator::with_builtin_glossary(),
            fallback_enabled,
        }
    }

    /// Creates a [`FallbackPageTranslator`] with a custom [`DictionaryPageTranslator`].
    #[must_use]
    pub fn with_dictionary(
        primary: Box<dyn PageTranslator>,
        fallback: DictionaryPageTranslator,
        fallback_enabled: bool,
    ) -> Self {
        Self {
            primary,
            fallback,
            fallback_enabled,
        }
    }

    /// Returns `true` when fallback to [`DictionaryPageTranslator`] is enabled.
    #[must_use]
    pub const fn is_fallback_enabled(&self) -> bool {
        self.fallback_enabled
    }
}

impl PageTranslator for FallbackPageTranslator {
    fn translate_batch(
        &self,
        segments: &[TranslationSegment],
        source_lang_hint: Option<&str>,
        target_lang: &TranslationTargetLanguage,
    ) -> Result<Vec<TranslatedSegment>, WebEngineError> {
        match self
            .primary
            .translate_batch(segments, source_lang_hint, target_lang)
        {
            Ok(result) => Ok(result),
            Err(_) if self.fallback_enabled => {
                self.fallback
                    .translate_batch(segments, source_lang_hint, target_lang)
            }
            Err(err) => Err(err),
        }
    }

    fn detect_language(&self, sample: &str) -> String {
        self.primary.detect_language(sample)
    }
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_endpoint_scheme(endpoint_url: &str, allow_http: bool) -> Result<(), WebEngineError> {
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

fn execute_authenticated_json_post(
    fetcher: &dyn HttpFetcher,
    endpoint_url: &str,
    payload_json: String,
    extra_headers: BTreeMap<String, String>,
    credentials: Option<&dyn TranslationCredentialProvider>,
) -> Result<crate::net::HttpResponse, WebEngineError> {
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

fn build_llm_request_json(
    config: &ByokLlmTranslatorConfig,
    chunk: &[&TranslationSegment],
    source_lang: &str,
    target_lang: &str,
) -> String {
    let system_prompt = format!(
        "Translate each item's 'text' field from '{source_lang}' into BCP-47 language '{target_lang}'. \
         Return ONLY a valid JSON array of objects with the exact schema [{{\"id\": <integer>, \"text\": \"<translated>\"}}]. \
         Do not add commentary or markdown."
    );

    let mut user_payload = String::from("[");
    for (idx, seg) in chunk.iter().enumerate() {
        if idx > 0 {
            user_payload.push(',');
        }
        user_payload.push_str("{\"id\":");
        user_payload.push_str(&seg.node_id.to_string());
        user_payload.push_str(",\"text\":");
        push_json_string(&mut user_payload, &seg.original_text);
        user_payload.push('}');
    }
    user_payload.push(']');

    let mut out = String::with_capacity(user_payload.len() + 256);
    match config.protocol {
        LlmApiProtocol::OpenAiCompatible => {
            out.push_str("{\"model\":");
            push_json_string(&mut out, &config.model);
            out.push_str(",\"temperature\":0,\"max_tokens\":");
            out.push_str(&config.max_tokens.to_string());
            out.push_str(",\"messages\":[{\"role\":\"system\",\"content\":");
            push_json_string(&mut out, &system_prompt);
            out.push_str("},{\"role\":\"user\",\"content\":");
            push_json_string(&mut out, &user_payload);
            out.push_str("}]}");
        }
        LlmApiProtocol::AnthropicCompatible => {
            out.push_str("{\"model\":");
            push_json_string(&mut out, &config.model);
            out.push_str(",\"max_tokens\":");
            out.push_str(&config.max_tokens.to_string());
            out.push_str(",\"system\":");
            push_json_string(&mut out, &system_prompt);
            out.push_str(",\"messages\":[{\"role\":\"user\",\"content\":");
            push_json_string(&mut out, &user_payload);
            out.push_str("}]}");
        }
    }
    out
}

fn build_rest_api_request_json(
    config: &HttpTranslationApiConfig,
    chunk: &[&TranslationSegment],
    source_lang: &str,
    target_lang: &str,
) -> String {
    let mut out = String::with_capacity(256);
    match config.format {
        TranslationApiFormat::LibreTranslate => {
            out.push_str("{\"q\":[");
            for (idx, seg) in chunk.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(&mut out, &seg.original_text);
            }
            out.push_str("],\"source\":");
            let source_val = if source_lang == "und" {
                "auto"
            } else {
                source_lang
            };
            push_json_string(&mut out, source_val);
            out.push_str(",\"target\":");
            push_json_string(&mut out, target_lang);
            out.push_str(",\"format\":\"text\"}");
        }
        TranslationApiFormat::DeepL => {
            out.push_str("{\"text\":[");
            for (idx, seg) in chunk.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_json_string(&mut out, &seg.original_text);
            }
            out.push_str("],\"target_lang\":");
            push_json_string(&mut out, &target_lang.to_ascii_uppercase());
            if source_lang != "und" {
                out.push_str(",\"source_lang\":");
                push_json_string(&mut out, &source_lang.to_ascii_uppercase());
            }
            out.push('}');
        }
    }
    out
}

fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let after_lang = match after_open.find('\n') {
            Some(idx) => &after_open[idx + 1..],
            None => after_open,
        };
        if let Some(inner) = after_lang.strip_suffix("```") {
            return inner.trim();
        }
    }
    trimmed
}

fn parse_llm_segment_translations(
    content_text: &str,
    chunk: &[&TranslationSegment],
) -> Result<BTreeMap<u64, String>, WebEngineError> {
    let cleaned = strip_markdown_json_fence(content_text);
    let value = parse_json(cleaned)?;
    let items = value.as_array().ok_or_else(|| {
        EngineError::TranslationError(
            "LLM translation content must be a JSON array of {id, text} objects".to_owned(),
        )
    })?;

    let mut map = BTreeMap::new();
    for item in items {
        let id = item.get("id").and_then(JsonValue::as_u64).ok_or_else(|| {
            EngineError::TranslationError("LLM translation item missing numeric 'id'".to_owned())
        })?;
        let text = item
            .get("text")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                EngineError::TranslationError(
                    "LLM translation item missing string 'text'".to_owned(),
                )
            })?;
        map.insert(id, text.to_owned());
    }

    for seg in chunk {
        if !map.contains_key(&seg.node_id) {
            return Err(EngineError::TranslationError(format!(
                "LLM translation response omitted segment node_id {}",
                seg.node_id
            )));
        }
    }

    Ok(map)
}

fn verbatim_results(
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

fn assemble_translated_segments(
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
