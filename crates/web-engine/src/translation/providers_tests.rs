use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::net::{
    DisabledHttpFetcher, HttpFetchError, HttpFetcher, HttpMethod, HttpRequest, HttpResponse,
    HttpResponseMetadata, InMemoryHttpFetcher,
};

use super::{
    ByokLlmPageTranslator, ByokLlmTranslatorConfig, CallbackCredentialProvider,
    DictionaryPageTranslator, FallbackPageTranslator, HttpTranslationApiConfig,
    HttpTranslationApiProvider, PageTranslator, TranslationSegment, TranslationTargetLanguage,
    ZeroizingHeaderCredential, ZeroizingSecret,
};

struct RecordingHttpFetcher {
    requests: Mutex<Vec<HttpRequest>>,
    response_body: String,
    status_code: u16,
}

impl RecordingHttpFetcher {
    fn new(status_code: u16, response_body: impl Into<String>) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            response_body: response_body.into(),
            status_code,
        }
    }

    fn captured_requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().expect("lock requests").clone()
    }
}

impl HttpFetcher for RecordingHttpFetcher {
    fn fetch(&self, request: &HttpRequest) -> Result<HttpResponse, HttpFetchError> {
        self.requests
            .lock()
            .expect("lock requests")
            .push(request.clone());
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_owned(), "application/json".to_owned());
        Ok(HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                request.url.clone(),
                self.status_code,
                headers,
            ),
            body: self.response_body.as_bytes().to_vec(),
        })
    }
}

fn sample_segments() -> Vec<TranslationSegment> {
    vec![
        TranslationSegment {
            node_id: 1,
            original_text: "Benvenuto nel browser".to_owned(),
            role: "Heading".to_owned(),
            translatable: true,
        },
        TranslationSegment {
            node_id: 2,
            original_text: "fn main() {}".to_owned(),
            role: "CodeBlock".to_owned(),
            translatable: false,
        },
        TranslationSegment {
            node_id: 3,
            original_text: "Accedi".to_owned(),
            role: "Button".to_owned(),
            translatable: true,
        },
    ]
}

#[test]
fn zeroizing_secret_and_credentials_redact_debug_output() {
    let secret = ZeroizingSecret::new("sk-top-secret-key-999".to_owned());
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("sk-top-secret-key-999"));
    assert!(dbg.contains("REDACTED"));

    let cred = ZeroizingHeaderCredential::bearer("sk-bearer-secret-888");
    let cred_dbg = format!("{cred:?}");
    assert!(!cred_dbg.contains("sk-bearer-secret-888"));
    assert!(cred_dbg.contains("REDACTED"));

    let cb = CallbackCredentialProvider::new(|| {
        Ok((
            "x-api-key".to_owned(),
            ZeroizingSecret::new("anthropic-secret-777".to_owned()),
        ))
    });
    let cb_dbg = format!("{cb:?}");
    assert!(!cb_dbg.contains("anthropic-secret-777"));
    assert!(cb_dbg.contains("REDACTED"));
}

#[test]
fn byok_llm_openai_compatible_translates_and_preserves_code_verbatim() {
    let response_json = r#"{
        "choices": [{
            "message": {
                "content": "```json\n[{\"id\": 1, \"text\": \"Welcome to the browser\"}, {\"id\": 3, \"text\": \"Sign in\"}]\n```"
            }
        }]
    }"#;
    let recorder = Arc::new(RecordingHttpFetcher::new(200, response_json));
    let fetcher: Arc<dyn HttpFetcher> = recorder.clone();
    let creds = Arc::new(ZeroizingHeaderCredential::bearer("sk-openai-test-key"));

    let translator = ByokLlmPageTranslator::new(
        fetcher,
        ByokLlmTranslatorConfig::openai_compatible(
            "https://api.openai.com/v1/chat/completions",
            "gpt-4o-mini",
        ),
    )
    .with_credentials(creds);

    let results = translator
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("OpenAI-compatible translation should succeed");

    assert_eq!(results.len(), 3);
    assert_eq!(results[0].translated_text, "Welcome to the browser");
    assert!(!results[0].preserved_verbatim);
    assert_eq!(results[1].translated_text, "fn main() {}");
    assert!(results[1].preserved_verbatim);
    assert_eq!(results[2].translated_text, "Sign in");

    let reqs = recorder.captured_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, HttpMethod::Post);
    assert_eq!(
        reqs[0].headers.get("Authorization").map(String::as_str),
        Some("Bearer sk-openai-test-key")
    );
    let sent_body = String::from_utf8_lossy(reqs[0].body.as_deref().unwrap_or(&[]));
    assert!(sent_body.contains("gpt-4o-mini"));
    // Non-translatable code block must NOT be sent to the remote LLM.
    assert!(!sent_body.contains("fn main()"));
}

#[test]
fn byok_llm_anthropic_compatible_uses_x_api_key_callback_and_enforces_https() {
    let response_json = r#"{
        "content": [{
            "type": "text",
            "text": "[{\"id\": 1, \"text\": \"Welcome to the browser\"}, {\"id\": 3, \"text\": \"Sign in\"}]"
        }]
    }"#;
    let recorder = Arc::new(RecordingHttpFetcher::new(200, response_json));
    let fetcher: Arc<dyn HttpFetcher> = recorder.clone();
    let creds = Arc::new(CallbackCredentialProvider::new(|| {
        Ok((
            "x-api-key".to_owned(),
            ZeroizingSecret::new("sk-ant-ephemeral".to_owned()),
        ))
    }));

    let translator = ByokLlmPageTranslator::new(
        fetcher,
        ByokLlmTranslatorConfig::anthropic_compatible(
            "https://api.anthropic.com/v1/messages",
            "claude-3-5-haiku-latest",
        ),
    )
    .with_credentials(creds);

    let results = translator
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("Anthropic-compatible translation should succeed");
    assert_eq!(results[0].translated_text, "Welcome to the browser");
    assert_eq!(results[2].translated_text, "Sign in");

    let reqs = recorder.captured_requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].headers.get("x-api-key").map(String::as_str),
        Some("sk-ant-ephemeral")
    );
    assert_eq!(
        reqs[0].headers.get("anthropic-version").map(String::as_str),
        Some("2023-06-01")
    );

    // Fail-closed: insecure http:// endpoint rejected by default.
    let insecure = ByokLlmPageTranslator::new(
        Arc::new(DisabledHttpFetcher),
        ByokLlmTranslatorConfig::openai_compatible(
            "http://example.org/v1/chat/completions",
            "gpt-4o-mini",
        ),
    );
    let err = insecure
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect_err("insecure http:// endpoint must fail closed by default");
    assert!(err.to_string().contains("https://"));
}

#[test]
fn http_translation_api_provider_supports_libretranslate_and_deepl() {
    // 1. LibreTranslate format via InMemoryHttpFetcher
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_owned(), "application/json".to_owned());
    let libre_fetcher = Arc::new(InMemoryHttpFetcher::new().with_response(
        "https://translate.example.org/translate",
        HttpResponse {
            metadata: HttpResponseMetadata::from_headers(
                "https://translate.example.org/translate".to_owned(),
                200,
                headers,
            ),
            body: br#"{"translatedText":["Welcome to the browser","Sign in"]}"#.to_vec(),
        },
    ));
    let libre = HttpTranslationApiProvider::new(
        libre_fetcher,
        HttpTranslationApiConfig::libre_translate("https://translate.example.org/translate"),
    );
    let libre_out = libre
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("LibreTranslate should succeed");
    assert_eq!(libre_out[0].translated_text, "Welcome to the browser");
    assert_eq!(libre_out[1].translated_text, "fn main() {}");
    assert!(libre_out[1].preserved_verbatim);
    assert_eq!(libre_out[2].translated_text, "Sign in");

    // 2. DeepL format via RecordingHttpFetcher
    let deepl_resp = r#"{"translations":[{"text":"Welcome to the browser"},{"text":"Sign in"}]}"#;
    let deepl_recorder = Arc::new(RecordingHttpFetcher::new(200, deepl_resp));
    let deepl = HttpTranslationApiProvider::new(
        deepl_recorder.clone(),
        HttpTranslationApiConfig::deepl("https://api-free.deepl.com/v2/translate"),
    )
    .with_credentials(Arc::new(ZeroizingHeaderCredential::header(
        "Authorization",
        "DeepL-Auth-Key deepl-secret-key",
    )));

    let deepl_out = deepl
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("DeepL should succeed");
    assert_eq!(deepl_out[0].translated_text, "Welcome to the browser");
    assert_eq!(deepl_out[2].translated_text, "Sign in");

    let reqs = deepl_recorder.captured_requests();
    assert_eq!(
        reqs[0].headers.get("Authorization").map(String::as_str),
        Some("DeepL-Auth-Key deepl-secret-key")
    );
}

#[test]
fn fallback_page_translator_falls_back_when_enabled_and_fails_closed_when_disabled() {
    let failing_primary = || {
        Box::new(ByokLlmPageTranslator::new(
            Arc::new(DisabledHttpFetcher),
            ByokLlmTranslatorConfig::openai_compatible(
                "https://api.openai.com/v1/chat/completions",
                "gpt-4o-mini",
            ),
        ))
    };

    // Fallback enabled -> delegates cleanly to DictionaryPageTranslator.
    let with_fallback = FallbackPageTranslator::with_dictionary(
        failing_primary(),
        DictionaryPageTranslator::with_builtin_glossary(),
        true,
    );
    assert!(with_fallback.is_fallback_enabled());
    let ok_res = with_fallback
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("fallback enabled must succeed via DictionaryPageTranslator");
    assert_eq!(ok_res[0].translated_text, "Welcome to the browser");
    assert_eq!(ok_res[1].translated_text, "fn main() {}");
    assert_eq!(ok_res[2].translated_text, "Sign in");

    // Fallback disabled -> fails closed with primary error.
    let fail_closed = FallbackPageTranslator::new(failing_primary(), false);
    assert!(!fail_closed.is_fallback_enabled());
    let err = fail_closed
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect_err("fallback disabled must fail closed");
    assert!(err.to_string().contains("translation HTTP request failed"));
}

#[test]
fn allow_http_for_local_endpoint_permits_loopback_hosts_only() {
    let llm_response_json = r#"{
        "choices": [{
            "message": {
                "content": "[{\"id\": 1, \"text\": \"Welcome to the browser\"}, {\"id\": 3, \"text\": \"Sign in\"}]"
            }
        }]
    }"#;
    let deepl_response_json =
        r#"{"translations":[{"text":"Welcome to the browser"},{"text":"Sign in"}]}"#;

    let allowed_urls = [
        "http://localhost:11434/v1/chat/completions",
        "HTTP://LOCALHOST:11434/v1/chat/completions",
        "http://127.0.0.1:11434/v1/chat/completions",
        "http://[::1]:11434/v1/chat/completions",
        "http://[0:0:0:0:0:0:0:1]:11434/v1/chat/completions",
    ];

    for url in allowed_urls {
        let llm_recorder = Arc::new(RecordingHttpFetcher::new(200, llm_response_json));
        let mut llm_cfg = ByokLlmTranslatorConfig::openai_compatible(url, "local-model");
        llm_cfg.allow_http_for_local_endpoint = true;
        let llm_out = ByokLlmPageTranslator::new(llm_recorder.clone(), llm_cfg)
            .with_credentials(Arc::new(ZeroizingHeaderCredential::bearer(
                "INERT_LOCAL_TOKEN",
            )))
            .translate_batch(
                &sample_segments(),
                Some("it"),
                &TranslationTargetLanguage::english(),
            )
            .unwrap_or_else(|err| panic!("expected loopback LLM endpoint {url} to succeed: {err}"));
        assert_eq!(llm_out[0].translated_text, "Welcome to the browser");
        assert_eq!(llm_recorder.captured_requests().len(), 1);

        let rest_recorder = Arc::new(RecordingHttpFetcher::new(200, deepl_response_json));
        let mut rest_cfg = HttpTranslationApiConfig::deepl(url);
        rest_cfg.allow_http_for_local_endpoint = true;
        let rest_out = HttpTranslationApiProvider::new(rest_recorder.clone(), rest_cfg)
            .with_credentials(Arc::new(ZeroizingHeaderCredential::header(
                "Authorization",
                "DeepL-Auth-Key INERT_LOCAL_TOKEN",
            )))
            .translate_batch(
                &sample_segments(),
                Some("it"),
                &TranslationTargetLanguage::english(),
            )
            .unwrap_or_else(|err| {
                panic!("expected loopback REST endpoint {url} to succeed: {err}")
            });
        assert_eq!(rest_out[0].translated_text, "Welcome to the browser");
        assert_eq!(rest_recorder.captured_requests().len(), 1);
    }

    let rejected_urls = [
        "http://remote.example.test/v1/chat/completions?api_key=LEAK_ME",
        "http://localhost.evil.test/v1/chat/completions",
        "http://0.0.0.0:11434/v1/chat/completions",
        "http://[::]:11434/v1/chat/completions",
        "http://[::1%25eth0]:11434/v1/chat/completions",
        "http://localhost@remote.example.test/v1/chat/completions",
    ];

    for url in rejected_urls {
        let llm_recorder = Arc::new(RecordingHttpFetcher::new(200, llm_response_json));
        let mut llm_cfg = ByokLlmTranslatorConfig::openai_compatible(url, "test-model");
        llm_cfg.allow_http_for_local_endpoint = true;
        let llm_err = ByokLlmPageTranslator::new(llm_recorder.clone(), llm_cfg)
            .with_credentials(Arc::new(ZeroizingHeaderCredential::bearer(
                "INERT_TEST_TOKEN",
            )))
            .translate_batch(
                &sample_segments(),
                Some("it"),
                &TranslationTargetLanguage::english(),
            )
            .expect_err(&format!(
                "non-loopback or spoofed LLM endpoint {url} must fail closed"
            ));
        assert!(
            llm_recorder.captured_requests().is_empty(),
            "fetcher must not be invoked for rejected LLM endpoint {url}"
        );
        assert!(
            !llm_err.to_string().contains("LEAK_ME"),
            "query secrets must be redacted in LLM endpoint errors"
        );

        let rest_recorder = Arc::new(RecordingHttpFetcher::new(200, deepl_response_json));
        let mut rest_cfg = HttpTranslationApiConfig::deepl(url);
        rest_cfg.allow_http_for_local_endpoint = true;
        let rest_err = HttpTranslationApiProvider::new(rest_recorder.clone(), rest_cfg)
            .with_credentials(Arc::new(ZeroizingHeaderCredential::header(
                "Authorization",
                "DeepL-Auth-Key INERT_TEST_TOKEN",
            )))
            .translate_batch(
                &sample_segments(),
                Some("it"),
                &TranslationTargetLanguage::english(),
            )
            .expect_err(&format!(
                "non-loopback or spoofed REST endpoint {url} must fail closed"
            ));
        assert!(
            rest_recorder.captured_requests().is_empty(),
            "fetcher must not be invoked for rejected REST endpoint {url}"
        );
        assert!(
            !rest_err.to_string().contains("LEAK_ME"),
            "query secrets must be redacted in REST endpoint errors"
        );
    }
}

#[test]
fn authenticated_translation_requests_mark_injected_auth_header_sensitive() {
    let llm_response_json = r#"{
        "content": [{
            "type": "text",
            "text": "[{\"id\": 1, \"text\": \"Welcome to the browser\"}, {\"id\": 3, \"text\": \"Sign in\"}]"
        }]
    }"#;
    let recorder = Arc::new(RecordingHttpFetcher::new(200, llm_response_json));
    let translator = ByokLlmPageTranslator::new(
        recorder.clone(),
        ByokLlmTranslatorConfig::anthropic_compatible(
            "https://api.anthropic.com/v1/messages",
            "claude-3-5-haiku-latest",
        ),
    )
    .with_credentials(Arc::new(CallbackCredentialProvider::new(|| {
        Ok((
            "X-Custom-Provider-Key".to_owned(),
            ZeroizingSecret::new("inert-callback-secret-001".to_owned()),
        ))
    })));

    translator
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("translation should succeed");

    let reqs = recorder.captured_requests();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0].sensitive_headers.contains("x-custom-provider-key"),
        "custom callback auth header must be marked sensitive: {:?}",
        reqs[0].sensitive_headers
    );

    let deepl_resp = r#"{"translations":[{"text":"Welcome to the browser"},{"text":"Sign in"}]}"#;
    let deepl_recorder = Arc::new(RecordingHttpFetcher::new(200, deepl_resp));
    let deepl = HttpTranslationApiProvider::new(
        deepl_recorder.clone(),
        HttpTranslationApiConfig::deepl("https://api-free.deepl.com/v2/translate"),
    )
    .with_credentials(Arc::new(ZeroizingHeaderCredential::header(
        "X-Api-Key",
        "inert-header-secret-002",
    )));

    deepl
        .translate_batch(
            &sample_segments(),
            Some("it"),
            &TranslationTargetLanguage::english(),
        )
        .expect("DeepL translation should succeed");

    let deepl_reqs = deepl_recorder.captured_requests();
    assert_eq!(deepl_reqs.len(), 1);
    assert!(
        deepl_reqs[0].sensitive_headers.contains("x-api-key"),
        "ZeroizingHeaderCredential::header must mark header sensitive: {:?}",
        deepl_reqs[0].sensitive_headers
    );
}

#[test]
fn byok_llm_cross_origin_302_and_307_redirects_never_leak_x_api_key_or_custom_headers() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use crate::net::PureRustHttpFetcher;

    // Server 2 (cross-origin sink on a distinct loopback port) captures raw redirected requests.
    let sink_listener = TcpListener::bind("127.0.0.1:0").expect("bind sink listener");
    let sink_port = sink_listener.local_addr().expect("sink local_addr").port();
    let captured_sink_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_capture_clone = Arc::clone(&captured_sink_requests);

    let sink_handle = thread::spawn(move || {
        let resp_body = r#"{"content":[{"type":"text","text":"[{\"id\":1,\"text\":\"Welcome\"},{\"id\":3,\"text\":\"Sign in\"}]"}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{resp_body}",
            resp_body.len()
        );
        for _ in 0..2 {
            let Ok((mut stream, _)) = sink_listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            sink_capture_clone
                .lock()
                .expect("lock sink captures")
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });

    // Server 1 issues 307 (twice) and 302 (once) cross-origin redirects to Server 2.
    let origin1_listener = TcpListener::bind("127.0.0.1:0").expect("bind origin1 listener");
    let origin1_port = origin1_listener
        .local_addr()
        .expect("origin1 local_addr")
        .port();
    let origin1_handle = thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut stream, _)) = origin1_listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let status = if req_text.starts_with("POST /v1/messages-302 ") {
                "302 Found"
            } else {
                "307 Temporary Redirect"
            };
            let redirect_resp = format!(
                "HTTP/1.1 {status}\r\nLocation: http://127.0.0.1:{sink_port}/sink\r\nContent-Length: 0\r\n\r\n"
            );
            let _ = stream.write_all(redirect_resp.as_bytes());
            let _ = stream.flush();
        }
    });

    // 1. Default PureRustHttpFetcher fails closed on cross-origin 307 POST with body before connecting.
    let mut cfg_307 = ByokLlmTranslatorConfig::anthropic_compatible(
        format!("http://127.0.0.1:{origin1_port}/v1/messages"),
        "claude-3-5-haiku-latest",
    );
    cfg_307.allow_http_for_local_endpoint = true;
    let default_fetcher = Arc::new(PureRustHttpFetcher::new().with_allow_loopback_for_tests(true));
    let creds_x_api_key = Arc::new(ZeroizingHeaderCredential::header(
        "x-api-key",
        "inert-canary-api-key-123",
    ));
    let translator_default = ByokLlmPageTranslator::new(default_fetcher, cfg_307.clone())
        .with_credentials(creds_x_api_key.clone());
    assert!(
        translator_default
            .translate_batch(
                &sample_segments(),
                Some("it"),
                &TranslationTargetLanguage::english(),
            )
            .is_err(),
        "default fetcher must reject cross-origin 307 POST with body"
    );
    assert!(
        captured_sink_requests
            .lock()
            .expect("lock sink captures")
            .is_empty(),
        "default fetcher must not connect to sink on cross-origin 307"
    );

    // 2. Even when cross-origin 307 body redirects are explicitly opted in, x-api-key is stripped.
    let opted_in_fetcher = Arc::new(
        PureRustHttpFetcher::new()
            .with_allow_loopback_for_tests(true)
            .with_allow_cross_origin_body_redirects(true),
    );
    let translator_307 =
        ByokLlmPageTranslator::new(opted_in_fetcher, cfg_307).with_credentials(creds_x_api_key);
    let _ = translator_307.translate_batch(
        &sample_segments(),
        Some("it"),
        &TranslationTargetLanguage::english(),
    );

    // 3. Cross-origin 302 redirect with CallbackCredentialProvider custom header strips custom header.
    let mut cfg_302 = ByokLlmTranslatorConfig::anthropic_compatible(
        format!("http://127.0.0.1:{origin1_port}/v1/messages-302"),
        "claude-3-5-haiku-latest",
    );
    cfg_302.allow_http_for_local_endpoint = true;
    let fetcher_302 = Arc::new(PureRustHttpFetcher::new().with_allow_loopback_for_tests(true));
    let custom_creds = Arc::new(CallbackCredentialProvider::new(|| {
        Ok((
            "X-Custom-Llm-Key".to_owned(),
            ZeroizingSecret::new("inert-canary-custom-789".to_owned()),
        ))
    }));
    let translator_302 =
        ByokLlmPageTranslator::new(fetcher_302, cfg_302).with_credentials(custom_creds);
    let _ = translator_302.translate_batch(
        &sample_segments(),
        Some("it"),
        &TranslationTargetLanguage::english(),
    );

    origin1_handle.join().expect("origin1 thread finished");
    sink_handle.join().expect("sink thread finished");

    let captured = captured_sink_requests.lock().expect("lock sink captures");
    assert_eq!(captured.len(), 2, "expected 2 redirected requests at sink");
    for (idx, raw) in captured.iter().enumerate() {
        let lower = raw.to_ascii_lowercase();
        for forbidden in [
            "x-api-key:",
            "inert-canary-api-key-123",
            "x-custom-llm-key:",
            "inert-canary-custom-789",
            "authorization:",
        ] {
            assert!(
                !lower.contains(forbidden),
                "sink request #{idx} leaked `{forbidden}`:\n{raw}"
            );
        }
        assert!(
            lower.contains("accept: application/json"),
            "sink request #{idx} must preserve Accept header:\n{raw}"
        );
    }
}
