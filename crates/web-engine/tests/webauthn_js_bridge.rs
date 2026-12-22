//! Integration tests for the taint-gated WebAuthn JavaScript bridge (`navigator.credentials` and
//! `PublicKeyCredential`) in `web-engine`.

#![cfg(feature = "js")]

use std::sync::Arc;

use web_engine::js::{
    BoaJsRuntime, JsPageContext, JsRuntime, JsWebAuthnAssertionRequest,
    JsWebAuthnAssertionResponse, JsWebAuthnCreationRequest, JsWebAuthnCreationResponse,
    JsWebAuthnError, JsWebAuthnHost,
};

struct StubLiveWebAuthnHost;

impl JsWebAuthnHost for StubLiveWebAuthnHost {
    fn is_available(&self) -> bool {
        true
    }

    fn create_credential(
        &self,
        request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        assert_eq!(request.rp_id, "example.com");
        assert_eq!(request.origin, "https://auth.example.com");
        assert_eq!(request.user_name, "alice@example.com");
        Ok(JsWebAuthnCreationResponse {
            credential_id: vec![1, 2, 3, 4, 5, 6, 7, 8],
            client_data_json: br#"{"type":"webauthn.create","origin":"https://auth.example.com"}"#
                .to_vec(),
            attestation_object: vec![0xA1, 0x01, 0x02],
        })
    }

    fn get_assertion(
        &self,
        request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        assert_eq!(request.rp_id, "example.com");
        assert_eq!(request.origin, "https://auth.example.com");
        Ok(JsWebAuthnAssertionResponse {
            credential_id: vec![1, 2, 3, 4, 5, 6, 7, 8],
            client_data_json: br#"{"type":"webauthn.get","origin":"https://auth.example.com"}"#
                .to_vec(),
            authenticator_data: vec![0x55; 37],
            signature: vec![0x99; 64],
            user_handle: Some(b"user-42".to_vec()),
        })
    }
}

struct DenyingWebAuthnHost {
    require_handoff: bool,
}

impl JsWebAuthnHost for DenyingWebAuthnHost {
    fn is_available(&self) -> bool {
        true
    }

    fn create_credential(
        &self,
        _request: &JsWebAuthnCreationRequest,
    ) -> Result<JsWebAuthnCreationResponse, JsWebAuthnError> {
        if self.require_handoff {
            Err(JsWebAuthnError::human_approval_required(
                "Human approval is required to create a passkey.",
            ))
        } else {
            Err(JsWebAuthnError::not_allowed(
                "Untrusted web content cannot access passkeys.",
            ))
        }
    }

    fn get_assertion(
        &self,
        _request: &JsWebAuthnAssertionRequest,
    ) -> Result<JsWebAuthnAssertionResponse, JsWebAuthnError> {
        if self.require_handoff {
            Err(JsWebAuthnError::human_approval_required(
                "Human approval is required to sign in with a passkey.",
            ))
        } else {
            Err(JsWebAuthnError::not_allowed(
                "Untrusted web content cannot access passkeys.",
            ))
        }
    }
}

fn auth_page() -> JsPageContext {
    JsPageContext {
        url: "https://auth.example.com/login".to_owned(),
        title: "Sign in".to_owned(),
        ..JsPageContext::default()
    }
}

#[test]
fn disabled_runtime_exposes_webauthn_apis_without_reference_error() {
    let mut rt = BoaJsRuntime::new();
    let page = auth_page();

    rt.eval(
        r#"
        globalThis.__uvpaa = "pending";
        PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
            .then(v => { globalThis.__uvpaa = String(v); });
        "#,
        &page,
    )
    .expect("PublicKeyCredential must not throw ReferenceError");
    let available = rt
        .eval("globalThis.__uvpaa", &page)
        .expect("read settled uvpaa");
    assert_eq!(available, "false");

    rt.eval(
        r#"
        globalThis.__err = "";
        navigator.credentials.get({
            publicKey: {
                challenge: new Uint8Array(16),
                rpId: "example.com"
            }
        }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
        "#,
        &page,
    )
    .expect("navigator.credentials.get must return a rejected Promise");
    let rejected = rt
        .eval("globalThis.__err", &page)
        .expect("read settled rejection");
    assert_eq!(rejected, "NotSupportedError:unsupported");
}

#[test]
fn live_host_callback_resolves_create_get_and_uvpaa() {
    let mut rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(StubLiveWebAuthnHost));
    let page = auth_page();

    rt.eval(
        r#"
        globalThis.__uvpaa = "";
        PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()
            .then(v => { globalThis.__uvpaa = String(v); });
        "#,
        &page,
    )
    .expect("uvpaa");
    let uvpaa = rt
        .eval("globalThis.__uvpaa", &page)
        .expect("read settled uvpaa");
    assert_eq!(uvpaa, "true");

    rt.eval(
        r#"
        globalThis.__created = "";
        navigator.credentials.create({
            publicKey: {
                rp: { id: "example.com", name: "Example" },
                user: {
                    id: new Uint8Array([10, 20, 30]),
                    name: "alice@example.com",
                    displayName: "Alice"
                },
                challenge: new Uint8Array(16)
            }
        }).then(cred => {
            globalThis.__created = cred.type + ":" + cred.rawId.length + ":" + cred.response.attestationObject.length;
        });
        "#,
        &page,
    )
    .expect("create");
    let created = rt
        .eval("globalThis.__created", &page)
        .expect("read settled creation");
    assert_eq!(created, "public-key:8:3");

    rt.eval(
        r#"
        globalThis.__asserted = "";
        navigator.credentials.get({
            publicKey: {
                rpId: "example.com",
                challenge: new Uint8Array(16),
                allowCredentials: [{ type: "public-key", id: new Uint8Array([1,2,3,4,5,6,7,8]) }]
            }
        }).then(cred => {
            globalThis.__asserted = cred.type + ":" + cred.response.authenticatorData.length + ":" + cred.response.signature.length + ":" + cred.response.userHandle.length;
        });
        "#,
        &page,
    )
    .expect("get");
    let asserted = rt
        .eval("globalThis.__asserted", &page)
        .expect("read settled assertion");
    assert_eq!(asserted, "public-key:37:64:7");
}

#[test]
fn taint_denied_and_human_handoff_return_structured_rejections() {
    let page = auth_page();

    let mut denied_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(DenyingWebAuthnHost {
        require_handoff: false,
    }));
    denied_rt
        .eval(
            r#"
            globalThis.__denied = "";
            navigator.credentials.get({
                publicKey: { challenge: new Uint8Array(16) }
            }).catch(e => { globalThis.__denied = e.name + ":" + e.code; });
            "#,
            &page,
        )
        .expect("taint denied");
    let denied = denied_rt
        .eval("globalThis.__denied", &page)
        .expect("read settled taint denial");
    assert_eq!(denied, "NotAllowedError:taint_denied");

    let mut handoff_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(DenyingWebAuthnHost {
        require_handoff: true,
    }));
    handoff_rt
        .eval(
            r#"
            globalThis.__handoff = "";
            navigator.credentials.create({
                publicKey: {
                    rp: { id: "example.com" },
                    user: { id: new Uint8Array([1, 2]), name: "alice", displayName: "Alice" },
                    challenge: new Uint8Array(16)
                }
            }).catch(e => { globalThis.__handoff = e.name + ":" + e.code; });
            "#,
            &page,
        )
        .expect("human handoff");
    let handoff = handoff_rt
        .eval("globalThis.__handoff", &page)
        .expect("read settled handoff");
    assert_eq!(handoff, "NotAllowedError:human_approval_required");
}
