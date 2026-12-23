//! Bring-Your-Own-Key (BYOK) LLM [`PageTranslator`] provider (OpenAI / Anthropic-compatible).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::backend::{EngineError, WebEngineError};
use crate::net::{HttpFetcher, redact_url_for_error};

use super::super::json_codec::{JsonValue, parse_json};
use super::super::language::{detect_language_heuristic, resolve_source_language};
use super::super::{
    PageTranslator, TranslatedSegment, TranslationSegment, TranslationTargetLanguage,
};
use super::credentials::TranslationCredentialProvider;
use super::transport::{
    assemble_translated_segments, execute_authenticated_json_post, validate_endpoint_scheme,
    verbatim_results,
};
use super::{DEFAULT_LLM_MAX_TOKENS, DEFAULT_PROVIDER_BATCH_SIZE};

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

        let payload_json = build_llm_request_json(&self.config, chunk, source_lang, target_lang)?;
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

fn build_llm_request_json(
    config: &ByokLlmTranslatorConfig,
    chunk: &[&TranslationSegment],
    source_lang: &str,
    target_lang: &str,
) -> Result<String, WebEngineError> {
    let system_prompt = format!(
        "Translate each item's 'text' field from '{source_lang}' into BCP-47 language '{target_lang}'. \
         Return ONLY a valid JSON array of objects with the exact schema [{{\"id\": <integer>, \"text\": \"<translated>\"}}]. \
         Do not add commentary or markdown."
    );

    let segment_items: Vec<serde_json::Value> = chunk
        .iter()
        .map(|seg| serde_json::json!({ "id": seg.node_id, "text": seg.original_text }))
        .collect();
    let user_payload = serde_json::to_string(&segment_items).map_err(|err| {
        EngineError::TranslationError(format!("failed to encode LLM translation segments: {err}"))
    })?;

    let payload = match config.protocol {
        LlmApiProtocol::OpenAiCompatible => serde_json::json!({
            "model": config.model,
            "temperature": 0,
            "max_tokens": config.max_tokens,
            "messages": [
                { "role": "system", "content": system_prompt },
                { "role": "user", "content": user_payload },
            ],
        }),
        LlmApiProtocol::AnthropicCompatible => serde_json::json!({
            "model": config.model,
            "max_tokens": config.max_tokens,
            "system": system_prompt,
            "messages": [
                { "role": "user", "content": user_payload },
            ],
        }),
    };
    serde_json::to_string(&payload).map_err(|err| {
        EngineError::TranslationError(format!("failed to encode LLM translation request: {err}"))
    })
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
