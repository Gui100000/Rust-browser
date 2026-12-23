//! Live [`super::PageTranslator`] providers over `Arc<dyn HttpFetcher>` with zeroizing
//! credentials.
//!
//! Provides:
//! - [`ZeroizingSecret`] and [`TranslationCredentialProvider`] (plus [`CallbackCredentialProvider`]
//!   and [`ZeroizingHeaderCredential`]) for injecting `Authorization` / `x-api-key` headers without
//!   retaining secret bytes in memory or leaking secrets into logs or `Debug` output.
//! - [`ByokLlmPageTranslator`] supporting OpenAI-compatible and Anthropic-compatible HTTPS JSON
//!   chat endpoints.
//! - [`HttpTranslationApiProvider`] supporting structured REST translation APIs (LibreTranslate
//!   and DeepL-compatible JSON endpoints).
//! - [`FallbackPageTranslator`] chaining a primary live provider with
//!   [`super::DictionaryPageTranslator`] when fallback is explicitly enabled (failing closed when
//!   disabled).

mod credentials;
mod fallback;
mod http_api;
mod llm;
mod transport;

pub use self::credentials::{
    CallbackCredentialProvider, TranslationCredentialProvider, ZeroizingHeaderCredential,
    ZeroizingSecret,
};
pub use self::fallback::FallbackPageTranslator;
pub use self::http_api::{
    HttpTranslationApiConfig, HttpTranslationApiProvider, TranslationApiFormat,
};
pub use self::llm::{ByokLlmPageTranslator, ByokLlmTranslatorConfig, LlmApiProtocol};

/// Default maximum number of translatable segments sent per HTTP request batch.
pub const DEFAULT_PROVIDER_BATCH_SIZE: usize = 64;

/// Default `max_tokens` parameter for BYOK LLM translation requests.
pub const DEFAULT_LLM_MAX_TOKENS: u32 = 4_096;
