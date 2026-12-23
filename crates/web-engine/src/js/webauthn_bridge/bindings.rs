//! JavaScript `navigator.credentials` and `PublicKeyCredential` bindings for `boa_engine`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use boa_engine::object::ObjectInitializer;
use boa_engine::object::builtins::{JsPromise, JsUint8Array};
use boa_engine::property::{Attribute, PropertyDescriptor};
use boa_engine::{
    Context, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    js_string,
};

use super::parsing::{parse_assertion_request, parse_creation_request};
use super::state::current_host;
use super::types::{DisabledJsWebAuthnHost, JsWebAuthnError, JsWebAuthnHost};
use crate::backend::EngineError;

fn rejected_webauthn_promise(err: &JsWebAuthnError, ctx: &mut Context) -> JsResult<JsValue> {
    let js_err = JsNativeError::error()
        .with_message(err.message.clone())
        .into_opaque(ctx);
    let _ = js_err.set(
        js_string!("name"),
        JsValue::from(JsString::from(err.kind.js_error_name())),
        false,
        ctx,
    );
    let _ = js_err.set(
        js_string!("code"),
        JsValue::from(JsString::from(err.kind.js_error_code())),
        false,
        ctx,
    );
    let promise = JsPromise::reject(JsError::from_opaque(js_err.into()), ctx)?;
    Ok(promise.into())
}

fn host_credentials_create(
    _this: &JsValue,
    args: &[JsValue],
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let request = match parse_creation_request(args, ctx) {
        Ok(req) => req,
        Err(err) => return rejected_webauthn_promise(&err, ctx),
    };

    let response = match current_host() {
        Some(host) => host.create_credential(&request),
        None => DisabledJsWebAuthnHost.create_credential(&request),
    };

    match response {
        Ok(created) => {
            let id_b64 = URL_SAFE_NO_PAD.encode(&created.credential_id);
            let raw_id = JsUint8Array::from_iter(created.credential_id.iter().copied(), ctx)?;
            let client_data_json =
                JsUint8Array::from_iter(created.client_data_json.iter().copied(), ctx)?;
            let attestation_object =
                JsUint8Array::from_iter(created.attestation_object.iter().copied(), ctx)?;

            let readonly = Attribute::READONLY | Attribute::ENUMERABLE;
            let resp_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("clientDataJSON"),
                    JsValue::from(client_data_json),
                    readonly,
                )
                .property(
                    js_string!("attestationObject"),
                    JsValue::from(attestation_object),
                    readonly,
                )
                .build();
            let cred_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("type"),
                    JsValue::from(js_string!("public-key")),
                    readonly,
                )
                .property(
                    js_string!("id"),
                    JsValue::from(JsString::from(id_b64)),
                    readonly,
                )
                .property(js_string!("rawId"), JsValue::from(raw_id), readonly)
                .property(js_string!("response"), JsValue::from(resp_obj), readonly)
                .build();
            Ok(JsPromise::resolve(JsValue::from(cred_obj), ctx)?.into())
        }
        Err(err) => rejected_webauthn_promise(&err, ctx),
    }
}

fn host_credentials_get(_this: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let request = match parse_assertion_request(args, ctx) {
        Ok(req) => req,
        Err(err) => return rejected_webauthn_promise(&err, ctx),
    };

    let response = match current_host() {
        Some(host) => host.get_assertion(&request),
        None => DisabledJsWebAuthnHost.get_assertion(&request),
    };

    match response {
        Ok(asserted) => {
            let id_b64 = URL_SAFE_NO_PAD.encode(&asserted.credential_id);
            let raw_id = JsUint8Array::from_iter(asserted.credential_id.iter().copied(), ctx)?;
            let client_data_json =
                JsUint8Array::from_iter(asserted.client_data_json.iter().copied(), ctx)?;
            let authenticator_data =
                JsUint8Array::from_iter(asserted.authenticator_data.iter().copied(), ctx)?;
            let signature = JsUint8Array::from_iter(asserted.signature.iter().copied(), ctx)?;
            let user_handle = match &asserted.user_handle {
                Some(handle) => {
                    JsValue::from(JsUint8Array::from_iter(handle.iter().copied(), ctx)?)
                }
                None => JsValue::null(),
            };

            let readonly = Attribute::READONLY | Attribute::ENUMERABLE;
            let resp_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("clientDataJSON"),
                    JsValue::from(client_data_json),
                    readonly,
                )
                .property(
                    js_string!("authenticatorData"),
                    JsValue::from(authenticator_data),
                    readonly,
                )
                .property(js_string!("signature"), JsValue::from(signature), readonly)
                .property(js_string!("userHandle"), user_handle, readonly)
                .build();
            let cred_obj = ObjectInitializer::new(ctx)
                .property(
                    js_string!("type"),
                    JsValue::from(js_string!("public-key")),
                    readonly,
                )
                .property(
                    js_string!("id"),
                    JsValue::from(JsString::from(id_b64)),
                    readonly,
                )
                .property(js_string!("rawId"), JsValue::from(raw_id), readonly)
                .property(js_string!("response"), JsValue::from(resp_obj), readonly)
                .build();
            Ok(JsPromise::resolve(JsValue::from(cred_obj), ctx)?.into())
        }
        Err(err) => rejected_webauthn_promise(&err, ctx),
    }
}

fn host_is_uvpaa(_this: &JsValue, _args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let available = current_host().is_some_and(|host| host.is_available());
    Ok(JsPromise::resolve(JsValue::from(available), ctx)?.into())
}

/// Builds the `navigator.credentials` object exposing `create()` and `get()`.
pub(in crate::js) fn build_navigator_credentials(context: &mut Context) -> JsObject {
    ObjectInitializer::new(context)
        .function(
            NativeFunction::from_fn_ptr(host_credentials_create),
            js_string!("create"),
            1,
        )
        .function(
            NativeFunction::from_fn_ptr(host_credentials_get),
            js_string!("get"),
            1,
        )
        .build()
}

/// Registers the global `PublicKeyCredential` object exposing
/// `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()`.
pub(in crate::js) fn register_public_key_credential_global(
    context: &mut Context,
) -> Result<(), EngineError> {
    let pkc = ObjectInitializer::new(context)
        .function(
            NativeFunction::from_fn_ptr(host_is_uvpaa),
            js_string!("isUserVerifyingPlatformAuthenticatorAvailable"),
            0,
        )
        .build();
    let desc = PropertyDescriptor::builder()
        .value(pkc)
        .writable(true)
        .enumerable(false)
        .configurable(true)
        .build();
    context
        .global_object()
        .define_property_or_throw(js_string!("PublicKeyCredential"), desc, context)
        .map_err(|e| EngineError::ScriptError(format!("WebAuthn bootstrap failed: {e}")))?;
    Ok(())
}
