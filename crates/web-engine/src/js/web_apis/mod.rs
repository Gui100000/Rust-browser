//! Pure-Rust WHATWG Web Platform globals for `boa_engine`.
//!
//! Registers `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `atob`, and `btoa`
//! backed by workspace-locked `url`, `encoding_rs`, and `base64` crates while enforcing
//! [`JsExecutionLimits`] byte bounds and `#![forbid(unsafe_code)]`.

mod base64;
mod text_decoder;
mod text_encoder;
mod url;
mod url_search_params;

use boa_engine::object::builtins::JsFunction;
use boa_engine::object::{ConstructorBuilder, FunctionObjectBuilder, NativeObject};
use boa_engine::property::Attribute;
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    js_string,
};

use super::JsExecutionLimits;
use crate::backend::EngineError;

const ACCESSOR_ATTR: Attribute = Attribute::ENUMERABLE.union(Attribute::CONFIGURABLE);
const GLOBAL_CTOR_ATTR: Attribute = Attribute::WRITABLE.union(Attribute::CONFIGURABLE);

/// Registers standard WHATWG Web Platform globals (`URL`, `URLSearchParams`, `TextEncoder`,
/// `TextDecoder`, `atob`, `btoa`) on `context` with input/output bounds derived from `limits`.
pub(super) fn register_web_api_globals(
    context: &mut Context,
    limits: JsExecutionLimits,
) -> Result<(), EngineError> {
    let max_bytes = limits.clamped().max_output_bytes;
    let params_proto = url_search_params::register_url_search_params(context, max_bytes)?;
    url::register_url(context, params_proto, max_bytes)?;
    text_encoder::register_text_encoder(context, max_bytes)?;
    text_decoder::register_text_decoder(context, max_bytes)?;
    base64::register_base64_globals(context, max_bytes)?;
    Ok(())
}

fn bootstrap_err(err: JsError) -> EngineError {
    EngineError::ScriptError(format!("Web API bootstrap failed: {err}"))
}

fn type_err(msg: impl Into<String>) -> JsError {
    JsNativeError::typ().with_message(msg.into()).into()
}

fn range_err(msg: impl Into<String>) -> JsError {
    JsNativeError::range().with_message(msg.into()).into()
}

fn js_str(s: &str) -> JsValue {
    JsValue::from(JsString::from(s))
}

fn check_budget(len: usize, max_bytes: usize, api: &str) -> JsResult<()> {
    if len > max_bytes {
        Err(range_err(format!("{api} exceeds {max_bytes}-byte limit")))
    } else {
        Ok(())
    }
}

fn invalid_char_err(message: &str, ctx: &mut Context) -> JsError {
    let err = JsNativeError::error()
        .with_message(message.to_owned())
        .into_opaque(ctx);
    let _ = err.set(
        js_string!("name"),
        js_str("InvalidCharacterError"),
        false,
        ctx,
    );
    JsError::from_opaque(err.into())
}

fn require_ctor_proto(new_target: &JsValue, name: &str, ctx: &mut Context) -> JsResult<JsObject> {
    let ctor = new_target
        .as_object()
        .filter(JsObject::is_constructor)
        .ok_or_else(|| type_err(format!("Failed to construct '{name}': use 'new'")))?;
    let fallback = ctx.intrinsics().constructors().object().prototype();
    Ok(ctor
        .get(js_string!("prototype"), ctx)?
        .as_object()
        .unwrap_or(fallback))
}

fn make_accessor(ctx: &mut Context, name: &str, len: usize, func: NativeFunction) -> JsFunction {
    FunctionObjectBuilder::new(ctx.realm(), func)
        .name(name)
        .length(len)
        .constructor(false)
        .build()
}

fn add_getter(b: &mut ConstructorBuilder<'_>, name: &str, func: NativeFunction) {
    let g = make_accessor(b.context(), &format!("get {name}"), 0, func);
    b.accessor(JsString::from(name), Some(g), None, ACCESSOR_ATTR);
}

fn add_rw_accessor(
    b: &mut ConstructorBuilder<'_>,
    name: &str,
    get: NativeFunction,
    set: NativeFunction,
) {
    let g = make_accessor(b.context(), &format!("get {name}"), 0, get);
    let s = make_accessor(b.context(), &format!("set {name}"), 1, set);
    b.accessor(JsString::from(name), Some(g), Some(s), ACCESSOR_ATTR);
}

fn arg_str(args: &[JsValue], idx: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(idx)
        .to_string(ctx)?
        .to_std_string_lossy())
}

fn opt_arg_str(args: &[JsValue], idx: usize, ctx: &mut Context) -> JsResult<Option<String>> {
    if args.len() > idx && !args.get_or_undefined(idx).is_undefined() {
        Ok(Some(arg_str(args, idx, ctx)?))
    } else {
        Ok(None)
    }
}

fn require_args(args: &[JsValue], min: usize, api: &str) -> JsResult<()> {
    if args.len() < min {
        Err(type_err(format!(
            "{api} requires at least {min} argument(s)"
        )))
    } else {
        Ok(())
    }
}

fn register_global_ctor(ctx: &mut Context, name: &str, ctor: JsObject) -> Result<(), EngineError> {
    ctx.register_global_property(JsString::from(name), ctor, GLOBAL_CTOR_ATTR)
        .map_err(bootstrap_err)
}

fn with_native_ref<T: NativeObject, R>(
    this: &JsValue,
    name: &str,
    f: impl FnOnce(&T) -> JsResult<R>,
) -> JsResult<R> {
    let err = || type_err(format!("Illegal invocation on {name}"));
    let obj = this.as_object().ok_or_else(err)?;
    let data = obj.downcast_ref::<T>().ok_or_else(err)?;
    f(&data)
}
