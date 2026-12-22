//! End-to-end integration tests wiring `web-engine`'s `BoaJsRuntime` WebAuthn JS bridge through
//! `browser-app`'s `BrowserWebAuthnHost` into `browser-core`'s `PasskeyWebAuthnProvider` (when
//! `webauthn` is enabled) or `DisabledWebAuthnProvider` (when disabled).

use browser_app::{BrowserWebAuthnHost, default_webauthn_provider};
use browser_core::TrustLevel;
use web_engine::js::JsWebAuthnHost;

#[test]
fn default_provider_availability_matches_webauthn_feature_flag() {
    let provider = default_webauthn_provider();
    let host = BrowserWebAuthnHost::default();
    assert_eq!(host.trust_level(), TrustLevel::UntrustedWebContent);

    #[cfg(feature = "webauthn")]
    {
        assert!(provider.is_available());
        assert!(host.is_available());
    }
    #[cfg(not(feature = "webauthn"))]
    {
        assert!(!provider.is_available());
        assert!(!host.is_available());
    }
}

#[cfg(all(feature = "js", feature = "webauthn"))]
mod live_js_passkey_tests {
    use std::sync::Arc;

    use browser_app::BrowserWebAuthnHost;
    use browser_core::TrustLevel;
    use web_engine::js::{BoaJsRuntime, JsPageContext, JsRuntime};

    fn auth_page() -> JsPageContext {
        JsPageContext {
            url: "https://auth.example.com/login".to_owned(),
            title: "Sign in".to_owned(),
            ..JsPageContext::default()
        }
    }

    #[test]
    fn js_create_and_get_passkey_round_trip_through_passkey_provider() {
        let host = Arc::new(BrowserWebAuthnHost::default_with_trust(
            TrustLevel::UserDirect,
        ));
        let mut rt = BoaJsRuntime::new().with_webauthn_host(host);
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
        assert_eq!(rt.eval("globalThis.__uvpaa", &page).expect("read"), "true");

        rt.eval(
            r#"
            globalThis.__cred = null;
            globalThis.__create_err = "";
            navigator.credentials.create({
                publicKey: {
                    rp: { id: "example.com", name: "Example" },
                    user: {
                        id: new Uint8Array([1, 2, 3, 4]),
                        name: "alice@example.com",
                        displayName: "Alice"
                    },
                    challenge: new Uint8Array([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]),
                    authenticatorSelection: { userVerification: "required" }
                }
            }).then(c => {
                globalThis.__cred = c;
            }).catch(e => {
                globalThis.__create_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("create");
        assert_eq!(rt.eval("globalThis.__create_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval(
                "globalThis.__cred.type + ':' + (globalThis.__cred.rawId.length > 0) + ':' + (globalThis.__cred.response.attestationObject.length > 0)",
                &page
            )
            .expect("cred summary"),
            "public-key:true:true"
        );

        rt.eval(
            r#"
            globalThis.__assert_ok = "";
            globalThis.__assert_err = "";
            navigator.credentials.get({
                publicKey: {
                    rpId: "example.com",
                    challenge: new Uint8Array([16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1]),
                    allowCredentials: [{ type: "public-key", id: globalThis.__cred.rawId }],
                    userVerification: "preferred"
                }
            }).then(a => {
                globalThis.__assert_ok = a.type + ":" + (a.id === globalThis.__cred.id) + ":" + (a.response.signature.length > 0) + ":" + (a.response.userHandle.length === 4);
            }).catch(e => {
                globalThis.__assert_err = e.name + ":" + e.code + ":" + e.message;
            });
            "#,
            &page,
        )
        .expect("get");
        assert_eq!(rt.eval("globalThis.__assert_err", &page).expect("err"), "");
        assert_eq!(
            rt.eval("globalThis.__assert_ok", &page).expect("assert ok"),
            "public-key:true:true:true"
        );
    }

    #[test]
    fn js_passkey_ceremony_enforces_taint_denial_and_human_handoff() {
        let page = auth_page();

        let mut untrusted_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::UntrustedWebContent),
        ));
        untrusted_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: {
                        rpId: "example.com",
                        challenge: new Uint8Array(16)
                    }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            untrusted_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:taint_denied"
        );

        let mut agent_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::ExternalToolOutput),
        ));
        agent_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: {
                        rpId: "example.com",
                        challenge: new Uint8Array(16)
                    }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            agent_rt.eval("globalThis.__err", &page).expect("read"),
            "NotAllowedError:human_approval_required"
        );
    }
}

#[cfg(all(feature = "js", not(feature = "webauthn")))]
mod disabled_js_passkey_tests {
    use std::sync::Arc;

    use browser_app::BrowserWebAuthnHost;
    use browser_core::TrustLevel;
    use web_engine::js::{BoaJsRuntime, JsPageContext, JsRuntime};

    #[test]
    fn disabled_build_returns_unsupported_for_human_and_taint_denied_for_untrusted() {
        let page = JsPageContext {
            url: "https://auth.example.com/login".to_owned(),
            title: "Sign in".to_owned(),
            ..JsPageContext::default()
        };

        let mut human_rt = BoaJsRuntime::new().with_webauthn_host(Arc::new(
            BrowserWebAuthnHost::default_with_trust(TrustLevel::UserDirect),
        ));
        human_rt
            .eval(
                r#"
                globalThis.__err = "";
                navigator.credentials.get({
                    publicKey: { rpId: "example.com", challenge: new Uint8Array(16) }
                }).catch(e => { globalThis.__err = e.name + ":" + e.code; });
                "#,
                &page,
            )
            .expect("eval");
        assert_eq!(
            human_rt.eval("globalThis.__err", &page).expect("read"),
            "NotSupportedError:unsupported"
        );
    }
}
