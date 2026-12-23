//! Structured REST HTTP [`PageTranslator`] provider (LibreTranslate / DeepL-compatible).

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
use super::DEFAULT_PROVIDER_BATCH_SIZE;
use super::credentials::TranslationCredentialProvider;
use super::transport::{
    assemble_translated_segments, execute_authenticated_json_post, validate_endpoint_scheme,
    verbatim_results,
};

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
            build_rest_api_request_json(&self.config, chunk, source_lang, target_lang)?;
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

fn build_rest_api_request_json(
    config: &HttpTranslationApiConfig,
    chunk: &[&TranslationSegment],
    source_lang: &str,
    target_lang: &str,
) -> Result<String, WebEngineError> {
    let texts: Vec<&str> = chunk.iter().map(|seg| seg.original_text.as_str()).collect();
    let payload = match config.format {
        TranslationApiFormat::LibreTranslate => serde_json::json!({
            "q": texts,
            "source": if source_lang == "und" { "auto" } else { source_lang },
            "target": target_lang,
            "format": "text",
        }),
        TranslationApiFormat::DeepL => {
            let mut obj = serde_json::Map::new();
            obj.insert("text".to_owned(), serde_json::json!(texts));
            obj.insert(
                "target_lang".to_owned(),
                serde_json::Value::String(target_lang.to_ascii_uppercase()),
            );
            if source_lang != "und" {
                obj.insert(
                    "source_lang".to_owned(),
                    serde_json::Value::String(source_lang.to_ascii_uppercase()),
                );
            }
            serde_json::Value::Object(obj)
        }
    };
    serde_json::to_string(&payload).map_err(|err| {
        EngineError::TranslationError(format!("failed to encode REST translation request: {err}"))
    })
}
