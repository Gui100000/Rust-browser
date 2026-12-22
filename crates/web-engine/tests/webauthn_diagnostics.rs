//! Integration tests for WebAuthn / Passkeys compatibility diagnostics in `web-engine`.

use web_engine::{
    CompatibilityAnalyzer, CompatibilitySeverity, DomDocument, PureRustWebEngine, WebEngineBackend,
    WebFeatureCategory,
};

#[test]
fn analyze_document_detects_navigator_credentials_with_handoff_guidance() {
    let html = r#"<html><head><script>
        async function loginWithPasskey() {
            const assertion = await navigator.credentials.get({
                publicKey: { challenge: new Uint8Array(32) }
            });
            return assertion;
        }
    </script></head><body><button>Sign in</button></body></html>"#;

    let doc = DomDocument::parse_html(html);
    let diags = CompatibilityAnalyzer::analyze_document(&doc);

    let webauthn_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.category == WebFeatureCategory::WebAuthn)
        .collect();
    assert_eq!(webauthn_diags.len(), 1);
    assert_eq!(
        webauthn_diags[0].severity,
        CompatibilitySeverity::Unsupported
    );
    assert_eq!(webauthn_diags[0].feature, "navigator.credentials");
    assert!(
        webauthn_diags[0].message.contains("not yet enabled"),
        "expected plain-language unsupported notice, got: {}",
        webauthn_diags[0].message
    );
    assert!(
        webauthn_diags[0].message.contains("alternative sign-in")
            && webauthn_diags[0].message.contains("hand off"),
        "expected human-handoff guidance, got: {}",
        webauthn_diags[0].message
    );
}

#[test]
fn analyze_document_detects_public_key_credential_and_deduplicates_across_scripts() {
    let html = r#"<html><head>
        <script>
            if (typeof PublicKeyCredential !== "undefined") {
                PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
            }
        </script>
        <script>
            navigator.credentials.create({ publicKey: {} });
            PublicKeyCredential.isConditionalMediationAvailable();
        </script>
    </head><body></body></html>"#;

    let doc = DomDocument::parse_html(html);
    let diags = CompatibilityAnalyzer::analyze_document(&doc);

    let webauthn_diags: Vec<_> = diags
        .iter()
        .filter(|d| d.category == WebFeatureCategory::WebAuthn)
        .collect();
    assert_eq!(
        webauthn_diags.len(),
        2,
        "expected deduplicated diagnostics for both navigator.credentials and PublicKeyCredential, got {webauthn_diags:?}"
    );
    assert!(
        webauthn_diags
            .iter()
            .all(|d| d.severity == CompatibilitySeverity::Unsupported)
    );
    assert!(
        webauthn_diags
            .iter()
            .any(|d| d.feature == "navigator.credentials")
    );
    assert!(
        webauthn_diags
            .iter()
            .any(|d| d.feature == "PublicKeyCredential")
    );
}

#[test]
fn analyze_document_has_no_false_positives_on_ordinary_scripts() {
    let html = r#"<html><head><script>
        async function submitPasswordLogin(username, password) {
            const response = await fetch("/api/login", {
                method: "POST",
                credentials: "include",
                body: JSON.stringify({ username, password }),
            });
            console.log(navigator.userAgent, response.status);
        }
        const publicKey = "not-a-webauthn-api";
    </script></head><body><form><input name="email" /></form></body></html>"#;

    let doc = DomDocument::parse_html(html);
    let diags = CompatibilityAnalyzer::analyze_document(&doc);

    assert!(
        !diags
            .iter()
            .any(|d| d.category == WebFeatureCategory::WebAuthn),
        "ordinary login script must not emit WebAuthn diagnostics, got {diags:?}"
    );
}

#[test]
fn pure_rust_web_engine_surfaces_webauthn_diagnostics_on_load_html() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://auth.example.com/login",
        r#"<html><body>
            <h1>Sign in</h1>
            <script>navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });</script>
        </body></html>"#,
    );

    let diags = engine.diagnostics();
    assert!(
        diags.iter().any(|d| {
            d.category == WebFeatureCategory::WebAuthn
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "navigator.credentials"
        }),
        "expected PureRustWebEngine to expose WebAuthn diagnostic, got {diags:?}"
    );
}

#[test]
fn pure_rust_web_engine_reflects_live_webauthn_host_in_diagnostics() {
    use std::sync::Arc;
    use web_engine::js::{
        DisabledJsWebAuthnHost, JsWebAuthnAssertionRequest, JsWebAuthnAssertionResponse,
        JsWebAuthnCreationRequest, JsWebAuthnCreationResponse, JsWebAuthnError, JsWebAuthnHost,
    };

    struct LiveStubHost;
    impl JsWebAuthnHost for LiveStubHost {
        fn is_available(&self) -> bool {
            true
        }
        fn create_credential(
            &self,
            _req: &JsWebAuthnCreationRequest,
        ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
            Err(JsWebAuthnError::not_allowed("stub"))
        }
        fn get_assertion(
            &self,
            _req: &JsWebAuthnAssertionRequest,
        ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
            Err(JsWebAuthnError::not_allowed("stub"))
        }
    }

    let html = r#"<html><body>
        <script>navigator.credentials.get({ publicKey: { challenge: new Uint8Array(16) } });</script>
    </body></html>"#;

    let mut engine = PureRustWebEngine::new().with_webauthn_host(Arc::new(LiveStubHost));
    assert!(engine.webauthn_available());
    engine.load_html("https://auth.example.com/login", html);
    assert!(
        engine.diagnostics().iter().any(|d| {
            d.category == WebFeatureCategory::WebAuthn
                && d.severity == CompatibilitySeverity::Info
                && d.feature == "navigator.credentials"
        }),
        "expected Info diagnostic when live WebAuthn host is attached, got {:?}",
        engine.diagnostics()
    );

    engine.set_webauthn_host(Some(Arc::new(DisabledJsWebAuthnHost)));
    assert!(!engine.webauthn_available());
    engine.load_html("https://auth.example.com/login", html);
    assert!(
        engine.diagnostics().iter().any(|d| {
            d.category == WebFeatureCategory::WebAuthn
                && d.severity == CompatibilitySeverity::Unsupported
                && d.feature == "navigator.credentials"
        }),
        "expected Unsupported diagnostic when disabled host is attached, got {:?}",
        engine.diagnostics()
    );
}
