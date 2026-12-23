//! Thread-local active WebAuthn host and document origin state for `boa_engine` workers.

use std::cell::RefCell;
use std::sync::Arc;

use url::Url;

use super::types::JsWebAuthnHost;

#[derive(Default)]
struct ActiveWebAuthnState {
    host: Option<Arc<dyn JsWebAuthnHost>>,
    origin: String,
    default_rp_id: String,
}

thread_local! {
    static ACTIVE_WEBAUTHN: RefCell<ActiveWebAuthnState> = RefCell::new(ActiveWebAuthnState::default());
}

pub(in crate::js) fn set_active_webauthn_host(host: Option<Arc<dyn JsWebAuthnHost>>) {
    ACTIVE_WEBAUTHN.with(|state| {
        state.borrow_mut().host = host;
    });
}

pub(in crate::js) fn set_active_webauthn_origin(page_url: &str) {
    let (origin, default_rp_id) = match Url::parse(page_url) {
        Ok(parsed) => {
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            let origin = match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None if !host.is_empty() => format!("{}://{host}", parsed.scheme()),
                None => page_url.to_owned(),
            };
            (origin, host)
        }
        Err(_) => (page_url.to_owned(), String::new()),
    };
    ACTIVE_WEBAUTHN.with(|state| {
        let mut guard = state.borrow_mut();
        guard.origin = origin;
        guard.default_rp_id = default_rp_id;
    });
}

pub(super) fn current_host() -> Option<Arc<dyn JsWebAuthnHost>> {
    ACTIVE_WEBAUTHN.with(|state| state.borrow().host.clone())
}

pub(super) fn current_origin_and_rp() -> (String, String) {
    ACTIVE_WEBAUTHN.with(|state| {
        let guard = state.borrow();
        (guard.origin.clone(), guard.default_rp_id.clone())
    })
}
