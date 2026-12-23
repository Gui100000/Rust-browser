//! Bounded JavaScript WebAuthn request option parsing and buffer extraction.

use boa_engine::object::builtins::{JsArray, JsArrayBuffer, JsDataView, JsTypedArray};
use boa_engine::{Context, JsArgs, JsObject, JsString, JsValue, js_string};

use super::state::current_origin_and_rp;
use super::types::{
    JsWebAuthnAssertionRequest, JsWebAuthnCreationRequest, JsWebAuthnError, JsWebAuthnErrorKind,
};

const MAX_JS_WEBAUTHN_BUFFER_BYTES: usize = 1024;
const MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS: usize = 64;
const MAX_JS_WEBAUTHN_TEXT_LEN: usize = 256;

fn extract_bounded_buffer(
    val: &JsValue,
    field: &str,
    ctx: &mut Context,
) -> Result<Vec<u8>, JsWebAuthnError> {
    let Some(obj) = val.as_object() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' must be an ArrayBuffer or TypedArray."),
        ));
    };

    if let Ok(typed) = JsTypedArray::from_object(obj.clone()) {
        let off = typed.byte_offset(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid TypedArray offset."),
            )
        })?;
        let len = typed.byte_length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid TypedArray length."),
            )
        })?;
        if len > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        let buf_val = typed.buffer(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' buffer is unavailable."),
            )
        })?;
        return copy_buffer_slice(&buf_val, off, len, field);
    }

    if let Ok(buf) = JsArrayBuffer::from_object(obj.clone()) {
        let Some(data) = buf.data() else {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' ArrayBuffer is detached."),
            ));
        };
        if data.len() > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        return Ok(data.to_vec());
    }

    if let Ok(view) = JsDataView::from_object(obj) {
        let off = view.byte_offset(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid DataView offset."),
            )
        })? as usize;
        let len = view.byte_length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' has an invalid DataView length."),
            )
        })? as usize;
        if len > MAX_JS_WEBAUTHN_BUFFER_BYTES {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn '{field}' exceeds the {MAX_JS_WEBAUTHN_BUFFER_BYTES}-byte limit."
                ),
            ));
        }
        let buf_val = view.buffer(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn '{field}' DataView buffer is unavailable."),
            )
        })?;
        return copy_buffer_slice(&buf_val, off, len, field);
    }

    Err(JsWebAuthnError::new(
        JsWebAuthnErrorKind::InvalidState,
        format!("WebAuthn '{field}' must be an ArrayBuffer or ArrayBufferView."),
    ))
}

fn copy_buffer_slice(
    buf_val: &JsValue,
    offset: usize,
    len: usize,
    field: &str,
) -> Result<Vec<u8>, JsWebAuthnError> {
    let Some(obj) = buf_val.as_object() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' backing buffer is invalid."),
        ));
    };
    let buf = JsArrayBuffer::from_object(obj).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' backing buffer is not an ArrayBuffer."),
        )
    })?;
    let Some(data) = buf.data() else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' ArrayBuffer is detached."),
        ));
    };
    let Some(end) = offset.checked_add(len) else {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' buffer slice bounds overflow."),
        ));
    };
    data.get(offset..end).map(<[u8]>::to_vec).ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn '{field}' buffer slice is out of bounds."),
        )
    })
}

fn read_optional_string(
    obj: &JsObject,
    key: &str,
    ctx: &mut Context,
) -> Result<Option<String>, JsWebAuthnError> {
    let val = obj.get(JsString::from(key), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("Failed to read WebAuthn property '{key}'."),
        )
    })?;
    if val.is_null_or_undefined() {
        return Ok(None);
    }
    let s = val
        .to_string(ctx)
        .map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!("WebAuthn property '{key}' could not be converted to a string."),
            )
        })?
        .to_std_string_escaped();
    if s.len() > MAX_JS_WEBAUTHN_TEXT_LEN {
        return Err(JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            format!("WebAuthn property '{key}' exceeds maximum allowed length."),
        ));
    }
    Ok(Some(s))
}

pub(super) fn parse_creation_request(
    args: &[JsValue],
    ctx: &mut Context,
) -> Result<JsWebAuthnCreationRequest, JsWebAuthnError> {
    let options = args.get_or_undefined(0).as_object().ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "navigator.credentials.create() requires an options object with publicKey.",
        )
    })?;
    let public_key = options
        .get(js_string!("publicKey"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::NotSupported,
                "Only publicKey (WebAuthn) credential creation is supported.",
            )
        })?;

    let (origin, default_rp_id) = current_origin_and_rp();

    let rp_id = public_key
        .get(js_string!("rp"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .and_then(|rp| read_optional_string(&rp, "id", ctx).ok().flatten())
        .unwrap_or(default_rp_id);

    let challenge_val = public_key.get(js_string!("challenge"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn creation options require a 'challenge' buffer.",
        )
    })?;
    let challenge = extract_bounded_buffer(&challenge_val, "challenge", ctx)?;

    let user = public_key
        .get(js_string!("user"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn creation options require a 'user' object.",
            )
        })?;
    let user_id_val = user.get(js_string!("id"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn 'user.id' is required.",
        )
    })?;
    let user_handle = extract_bounded_buffer(&user_id_val, "user.id", ctx)?;
    let user_name = read_optional_string(&user, "name", ctx)?.unwrap_or_default();
    let user_display_name =
        read_optional_string(&user, "displayName", ctx)?.unwrap_or_else(|| user_name.clone());

    let user_verification = public_key
        .get(js_string!("authenticatorSelection"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .and_then(|sel| {
            read_optional_string(&sel, "userVerification", ctx)
                .ok()
                .flatten()
        })
        .unwrap_or_else(|| "preferred".to_owned());

    Ok(JsWebAuthnCreationRequest {
        rp_id,
        origin,
        challenge,
        user_handle,
        user_name,
        user_display_name,
        user_verification,
    })
}

pub(super) fn parse_assertion_request(
    args: &[JsValue],
    ctx: &mut Context,
) -> Result<JsWebAuthnAssertionRequest, JsWebAuthnError> {
    let options = args.get_or_undefined(0).as_object().ok_or_else(|| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "navigator.credentials.get() requires an options object with publicKey.",
        )
    })?;
    let public_key = options
        .get(js_string!("publicKey"), ctx)
        .ok()
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::NotSupported,
                "Only publicKey (WebAuthn) credential assertions are supported.",
            )
        })?;

    let (origin, default_rp_id) = current_origin_and_rp();
    let rp_id = read_optional_string(&public_key, "rpId", ctx)?.unwrap_or(default_rp_id);

    let challenge_val = public_key.get(js_string!("challenge"), ctx).map_err(|_| {
        JsWebAuthnError::new(
            JsWebAuthnErrorKind::InvalidState,
            "WebAuthn assertion options require a 'challenge' buffer.",
        )
    })?;
    let challenge = extract_bounded_buffer(&challenge_val, "challenge", ctx)?;

    let mut allow_credential_ids = Vec::new();
    if let Ok(allow_val) = public_key.get(js_string!("allowCredentials"), ctx)
        && !allow_val.is_null_or_undefined()
    {
        let allow_obj = allow_val.as_object().ok_or_else(|| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn 'allowCredentials' must be an array.",
            )
        })?;
        let arr = JsArray::from_object(allow_obj).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "WebAuthn 'allowCredentials' must be an array.",
            )
        })?;
        let len = arr.length(ctx).map_err(|_| {
            JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                "Failed to read 'allowCredentials' length.",
            )
        })? as usize;
        if len > MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS {
            return Err(JsWebAuthnError::new(
                JsWebAuthnErrorKind::InvalidState,
                format!(
                    "WebAuthn 'allowCredentials' exceeds the maximum of {MAX_JS_WEBAUTHN_ALLOW_CREDENTIALS} entries."
                ),
            ));
        }
        for idx in 0..len {
            let entry = arr
                .get(idx, ctx)
                .ok()
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    JsWebAuthnError::new(
                        JsWebAuthnErrorKind::InvalidState,
                        "Each entry in 'allowCredentials' must be a descriptor object.",
                    )
                })?;
            let id_val = entry.get(js_string!("id"), ctx).map_err(|_| {
                JsWebAuthnError::new(
                    JsWebAuthnErrorKind::InvalidState,
                    "Each entry in 'allowCredentials' requires an 'id' buffer.",
                )
            })?;
            allow_credential_ids.push(extract_bounded_buffer(&id_val, "allowCredentials.id", ctx)?);
        }
    }

    let user_verification = read_optional_string(&public_key, "userVerification", ctx)?
        .unwrap_or_else(|| "preferred".to_owned());

    Ok(JsWebAuthnAssertionRequest {
        rp_id,
        origin,
        challenge,
        allow_credential_ids,
        user_verification,
    })
}
