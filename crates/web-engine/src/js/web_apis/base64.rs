//! WHATWG `atob` and `btoa` Base64 global bindings for `boa_engine`.

use base64::Engine as _;
use base64::alphabet::STANDARD as BASE64_STANDARD_ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use boa_engine::{Context, JsArgs, JsResult, JsString, JsValue, NativeFunction, js_string};

use super::{bootstrap_err, check_budget, invalid_char_err, require_args};
use crate::backend::EngineError;

const WHATWG_BASE64_DECODER: GeneralPurpose = GeneralPurpose::new(
    &BASE64_STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

fn host_btoa(args: &[JsValue], max: usize, ctx: &mut Context) -> JsResult<JsValue> {
    require_args(args, 1, "btoa")?;
    let js_str = args.get_or_undefined(0).to_string(ctx)?;
    check_budget(js_str.len(), max, "btoa")?;

    let mut bytes = Vec::with_capacity(js_str.len());
    for unit in js_str.iter() {
        if unit > 0x00FF {
            return Err(invalid_char_err(
                "The string to be encoded contains characters outside of the Latin1 range.",
                ctx,
            ));
        }
        bytes.push(unit as u8);
    }

    check_budget(bytes.len().div_ceil(3).saturating_mul(4), max, "btoa")?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Ok(JsValue::from(JsString::from(encoded.as_str())))
}

fn host_atob(args: &[JsValue], max: usize, ctx: &mut Context) -> JsResult<JsValue> {
    const BAD_B64: &str = "The string to be decoded is not correctly encoded.";
    require_args(args, 1, "atob")?;
    let js_str = args.get_or_undefined(0).to_string(ctx)?;
    check_budget(js_str.len(), max, "atob")?;

    let mut cleaned = Vec::with_capacity(js_str.len());
    for unit in js_str.iter() {
        if matches!(unit, 0x09 | 0x0A | 0x0C | 0x0D | 0x20) {
            continue;
        }
        if unit > 0x7F {
            return Err(invalid_char_err(BAD_B64, ctx));
        }
        cleaned.push(unit as u8);
    }

    if cleaned.len().is_multiple_of(4) {
        for _ in 0..2 {
            if cleaned.last() == Some(&b'=') {
                cleaned.pop();
            }
        }
    }
    let valid_chars = cleaned
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if cleaned.len() % 4 == 1 || !valid_chars {
        return Err(invalid_char_err(BAD_B64, ctx));
    }

    let decoded = WHATWG_BASE64_DECODER
        .decode(&cleaned)
        .map_err(|_| invalid_char_err(BAD_B64, ctx))?;
    check_budget(decoded.len(), max, "atob")?;

    let utf16: Vec<u16> = decoded.into_iter().map(u16::from).collect();
    Ok(JsValue::from(JsString::from(utf16.as_slice())))
}

pub(super) fn register_base64_globals(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
    let btoa_fn = NativeFunction::from_copy_closure(move |_, a, c| host_btoa(a, max, c));
    let atob_fn = NativeFunction::from_copy_closure(move |_, a, c| host_atob(a, max, c));
    ctx.register_global_builtin_callable(js_string!("btoa"), 1, btoa_fn)
        .map_err(bootstrap_err)?;
    ctx.register_global_builtin_callable(js_string!("atob"), 1, atob_fn)
        .map_err(bootstrap_err)?;
    Ok(())
}
