//! Pure-Rust WHATWG Web Platform globals for `boa_engine`.
//!
//! Registers `URL`, `URLSearchParams`, `TextEncoder`, `TextDecoder`, `atob`, and `btoa`
//! backed by workspace-locked `url`, `encoding_rs`, and `base64` crates while enforcing
//! [`JsExecutionLimits`] byte bounds and `#![forbid(unsafe_code)]`.

use base64::Engine as _;
use base64::alphabet::STANDARD as BASE64_STANDARD_ALPHABET;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use boa_engine::object::builtins::{
    JsArray, JsArrayBuffer, JsDataView, JsFunction, JsTypedArray, JsUint8Array,
};
use boa_engine::object::{
    ConstructorBuilder, FunctionObjectBuilder, NativeObject, ObjectInitializer,
};
use boa_engine::property::{Attribute, PropertyKey};
use boa_engine::{
    Context, JsArgs, JsError, JsNativeError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    js_string,
};
use encoding_rs::{CoderResult, DecoderResult, Encoding, REPLACEMENT, UTF_8, UTF_16BE, UTF_16LE};
use url::{Url, form_urlencoded};

use super::JsExecutionLimits;
use crate::backend::EngineError;

type UrlData = (String, JsObject);
type ParamsData = (Vec<(String, String)>, Option<JsObject>);
type EncoderData = [u8; 0];
type DecoderData = (String, bool, bool);

const ACCESSOR_ATTR: Attribute = Attribute::ENUMERABLE.union(Attribute::CONFIGURABLE);
const GLOBAL_CTOR_ATTR: Attribute = Attribute::WRITABLE.union(Attribute::CONFIGURABLE);

const WHATWG_BASE64_DECODER: GeneralPurpose = GeneralPurpose::new(
    &BASE64_STANDARD_ALPHABET,
    GeneralPurposeConfig::new()
        .with_decode_allow_trailing_bits(true)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Registers standard WHATWG Web Platform globals (`URL`, `URLSearchParams`, `TextEncoder`,
/// `TextDecoder`, `atob`, `btoa`) on `context` with input/output bounds derived from `limits`.
pub(super) fn register_web_api_globals(
    context: &mut Context,
    limits: JsExecutionLimits,
) -> Result<(), EngineError> {
    let max_bytes = limits.clamped().max_output_bytes;
    let params_proto = register_url_search_params(context, max_bytes)?;
    register_url(context, params_proto, max_bytes)?;
    register_text_encoder(context, max_bytes)?;
    register_text_decoder(context, max_bytes)?;
    register_base64_globals(context, max_bytes)?;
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

// === URLSearchParams ===

fn pairs_byte_size(pairs: &[(String, String)]) -> usize {
    pairs.iter().fold(0usize, |acc, (k, v)| {
        acc.saturating_add(k.len()).saturating_add(v.len())
    })
}

fn serialize_search_params(pairs: &[(String, String)], max_bytes: usize) -> JsResult<String> {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    let encoded = ser.finish();
    check_budget(encoded.len(), max_bytes, "URLSearchParams")?;
    Ok(encoded)
}

fn sync_owning_url(
    owner: Option<&JsObject>,
    pairs: &[(String, String)],
    max_bytes: usize,
) -> JsResult<()> {
    let Some(url_obj) = owner else {
        return Ok(());
    };
    let serialized = serialize_search_params(pairs, max_bytes)?;
    let mut url_data = url_obj
        .downcast_mut::<UrlData>()
        .ok_or_else(|| type_err("Illegal invocation on URLSearchParams owner"))?;
    let mut parsed = Url::parse(&url_data.0).map_err(|_| type_err("Invalid internal URL state"))?;
    parsed.set_query((!pairs.is_empty()).then_some(serialized.as_str()));
    let updated = parsed.to_string();
    check_budget(updated.len(), max_bytes, "URL")?;
    url_data.0 = updated;
    Ok(())
}

fn with_params_ref<R>(
    this: &JsValue,
    f: impl FnOnce(&[(String, String)]) -> JsResult<R>,
) -> JsResult<R> {
    with_native_ref::<ParamsData, R>(this, "URLSearchParams", |d| f(&d.0))
}

fn with_params_mut(
    this: &JsValue,
    max_bytes: usize,
    f: impl FnOnce(&mut Vec<(String, String)>) -> JsResult<()>,
) -> JsResult<JsValue> {
    let err = || type_err("Illegal invocation on URLSearchParams");
    let obj = this.as_object().ok_or_else(err)?;
    let (owner, snapshot) = {
        let mut data = obj.downcast_mut::<ParamsData>().ok_or_else(err)?;
        f(&mut data.0)?;
        check_budget(pairs_byte_size(&data.0), max_bytes, "URLSearchParams")?;
        (data.1.clone(), data.0.clone())
    };
    sync_owning_url(owner.as_ref(), &snapshot, max_bytes)?;
    Ok(JsValue::undefined())
}

fn parse_search_params_init(
    init: &JsValue,
    max_bytes: usize,
    ctx: &mut Context,
) -> JsResult<Vec<(String, String)>> {
    if init.is_undefined() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    let mut total = 0usize;
    let mut push = |k: String, v: String| -> JsResult<()> {
        total = total.saturating_add(k.len()).saturating_add(v.len());
        check_budget(total, max_bytes, "URLSearchParams")?;
        pairs.push((k, v));
        Ok(())
    };

    if let Some(obj) = init.as_object() {
        if let Some(existing) = obj.downcast_ref::<ParamsData>() {
            check_budget(pairs_byte_size(&existing.0), max_bytes, "URLSearchParams")?;
            return Ok(existing.0.clone());
        }
        if obj.is_array() {
            let array = JsArray::from_object(obj)?;
            for i in 0..array.length(ctx)? {
                let pair = array
                    .get(i, ctx)?
                    .as_object()
                    .ok_or_else(|| type_err("URLSearchParams entry must be a [key, value] pair"))?;
                if pair.get(js_string!("length"), ctx)?.to_u32(ctx)? != 2 {
                    return Err(type_err("URLSearchParams pair must have 2 elements"));
                }
                push(
                    pair.get(0, ctx)?.to_string(ctx)?.to_std_string_lossy(),
                    pair.get(1, ctx)?.to_string(ctx)?.to_std_string_lossy(),
                )?;
            }
            return Ok(pairs);
        }
        for key in obj.own_property_keys(ctx)? {
            let is_enum = obj
                .borrow()
                .properties()
                .get(&key)
                .and_then(|d| d.enumerable())
                .unwrap_or(true);
            if !is_enum {
                continue;
            }
            let k = match &key {
                PropertyKey::String(s) => s.to_std_string_lossy(),
                PropertyKey::Index(idx) => idx.get().to_string(),
                PropertyKey::Symbol(_) => continue,
            };
            let v = obj.get(key, ctx)?.to_string(ctx)?.to_std_string_lossy();
            push(k, v)?;
        }
        return Ok(pairs);
    }

    let js_str = init.to_string(ctx)?;
    check_budget(js_str.len(), max_bytes, "URLSearchParams")?;
    let raw = js_str.to_std_string_lossy();
    let trimmed = raw.strip_prefix('?').unwrap_or(&raw);
    for (k, v) in form_urlencoded::parse(trimmed.as_bytes()) {
        push(k.into_owned(), v.into_owned())?;
    }
    Ok(pairs)
}

fn sp_append(t: &JsValue, a: &[JsValue], max: usize, c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 2, "URLSearchParams.append")?;
    let (k, v) = (arg_str(a, 0, c)?, arg_str(a, 1, c)?);
    with_params_mut(t, max, |p| {
        p.push((k, v));
        Ok(())
    })
}

fn sp_delete(t: &JsValue, a: &[JsValue], max: usize, c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 1, "URLSearchParams.delete")?;
    let (name, filter) = (arg_str(a, 0, c)?, opt_arg_str(a, 1, c)?);
    with_params_mut(t, max, |p| {
        match filter {
            Some(val) => p.retain(|(k, v)| !(k == &name && v == &val)),
            None => p.retain(|(k, _)| k != &name),
        }
        Ok(())
    })
}

fn sp_get(t: &JsValue, a: &[JsValue], c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 1, "URLSearchParams.get")?;
    let name = arg_str(a, 0, c)?;
    with_params_ref(t, |p| {
        Ok(p.iter()
            .find(|(k, _)| k == &name)
            .map_or_else(JsValue::null, |(_, v)| js_str(v)))
    })
}

fn sp_get_all(t: &JsValue, a: &[JsValue], c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 1, "URLSearchParams.getAll")?;
    let name = arg_str(a, 0, c)?;
    let matches = with_params_ref(t, |p| {
        Ok(p.iter()
            .filter(|(k, _)| k == &name)
            .map(|(_, v)| js_str(v))
            .collect::<Vec<_>>())
    })?;
    Ok(JsArray::from_iter(matches, c).into())
}

fn sp_has(t: &JsValue, a: &[JsValue], c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 1, "URLSearchParams.has")?;
    let (name, filter) = (arg_str(a, 0, c)?, opt_arg_str(a, 1, c)?);
    with_params_ref(t, |p| {
        let hit = match filter {
            Some(val) => p.iter().any(|(k, v)| k == &name && v == &val),
            None => p.iter().any(|(k, _)| k == &name),
        };
        Ok(JsValue::from(hit))
    })
}

fn sp_set(t: &JsValue, a: &[JsValue], max: usize, c: &mut Context) -> JsResult<JsValue> {
    require_args(a, 2, "URLSearchParams.set")?;
    let (name, value) = (arg_str(a, 0, c)?, arg_str(a, 1, c)?);
    with_params_mut(t, max, |p| {
        let mut replaced = false;
        p.retain_mut(|(k, v)| {
            if *k != name {
                return true;
            }
            if !replaced {
                v.clone_from(&value);
                replaced = true;
                return true;
            }
            false
        });
        if !replaced {
            p.push((name, value));
        }
        Ok(())
    })
}

fn sp_sort(t: &JsValue, max: usize) -> JsResult<JsValue> {
    with_params_mut(t, max, |p| {
        p.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
        Ok(())
    })
}

fn sp_to_string(t: &JsValue, max: usize) -> JsResult<JsValue> {
    with_params_ref(t, |p| Ok(js_str(&serialize_search_params(p, max)?)))
}

fn register_url_search_params(ctx: &mut Context, max: usize) -> Result<JsObject, EngineError> {
    let ctor = NativeFunction::from_copy_closure(move |nt, a, c| {
        let proto = require_ctor_proto(nt, "URLSearchParams", c)?;
        let pairs = parse_search_params_init(a.get_or_undefined(0), max, c)?;
        Ok(JsObject::from_proto_and_data(proto, (pairs, None::<JsObject>)).into())
    });

    let mut b = ConstructorBuilder::new(ctx, ctor);
    b.name("URLSearchParams").length(0);
    let get_size = NativeFunction::from_fn_ptr(|t, _, _| {
        with_params_ref(t, |p| Ok(JsValue::from(p.len() as u32)))
    });
    add_getter(&mut b, "size", get_size);
    b.method(
        NativeFunction::from_copy_closure(move |t, a, c| sp_append(t, a, max, c)),
        js_string!("append"),
        2,
    )
    .method(
        NativeFunction::from_copy_closure(move |t, a, c| sp_delete(t, a, max, c)),
        js_string!("delete"),
        1,
    )
    .method(NativeFunction::from_fn_ptr(sp_get), js_string!("get"), 1)
    .method(
        NativeFunction::from_fn_ptr(sp_get_all),
        js_string!("getAll"),
        1,
    )
    .method(NativeFunction::from_fn_ptr(sp_has), js_string!("has"), 1)
    .method(
        NativeFunction::from_copy_closure(move |t, a, c| sp_set(t, a, max, c)),
        js_string!("set"),
        2,
    )
    .method(
        NativeFunction::from_copy_closure(move |t, _, _| sp_sort(t, max)),
        js_string!("sort"),
        0,
    )
    .method(
        NativeFunction::from_copy_closure(move |t, _, _| sp_to_string(t, max)),
        js_string!("toString"),
        0,
    );

    let std_ctor = b.build();
    let proto = std_ctor.prototype();
    register_global_ctor(ctx, "URLSearchParams", std_ctor.constructor())?;
    Ok(proto)
}

// === URL ===

fn parse_url_this(this: &JsValue) -> JsResult<Url> {
    with_native_ref::<UrlData, Url>(this, "URL", |d| {
        Url::parse(&d.0).map_err(|_| type_err("Invalid internal URL state"))
    })
}

fn update_url_and_params(obj: &JsObject, parsed: &Url, max_bytes: usize) -> JsResult<()> {
    let serialized = parsed.to_string();
    check_budget(serialized.len(), max_bytes, "URL")?;
    let new_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let params_obj = {
        let mut data = obj
            .downcast_mut::<UrlData>()
            .ok_or_else(|| type_err("Illegal invocation on URL"))?;
        data.0 = serialized;
        data.1.clone()
    };
    if let Some(mut params_data) = params_obj.downcast_mut::<ParamsData>() {
        params_data.0 = new_pairs;
    }
    Ok(())
}

fn url_construct(
    new_target: &JsValue,
    args: &[JsValue],
    params_proto: &JsObject,
    max_bytes: usize,
    ctx: &mut Context,
) -> JsResult<JsValue> {
    let url_proto = require_ctor_proto(new_target, "URL", ctx)?;
    require_args(args, 1, "URL")?;
    let input_js = args.get_or_undefined(0).to_string(ctx)?;
    check_budget(input_js.len(), max_bytes, "URL")?;
    let input = input_js.to_std_string_lossy();

    let parsed = if args.len() >= 2 && !args.get_or_undefined(1).is_undefined() {
        let base_js = args.get_or_undefined(1).to_string(ctx)?;
        check_budget(base_js.len(), max_bytes, "URL")?;
        let base_url =
            Url::parse(&base_js.to_std_string_lossy()).map_err(|_| type_err("Invalid base URL"))?;
        base_url.join(&input).map_err(|_| type_err("Invalid URL"))?
    } else {
        Url::parse(&input).map_err(|_| type_err("Invalid URL"))?
    };

    let href = parsed.to_string();
    check_budget(href.len(), max_bytes, "URL")?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    check_budget(pairs_byte_size(&pairs), max_bytes, "URLSearchParams")?;

    let params_obj = JsObject::from_proto_and_data(params_proto.clone(), (pairs, None::<JsObject>));
    let url_obj = JsObject::from_proto_and_data(url_proto, (href, params_obj.clone()));
    if let Some(mut params_data) = params_obj.downcast_mut::<ParamsData>() {
        params_data.1 = Some(url_obj.clone());
    }
    Ok(url_obj.into())
}

fn url_set_field(
    t: &JsValue,
    a: &[JsValue],
    max: usize,
    c: &mut Context,
    is_href: bool,
) -> JsResult<JsValue> {
    let obj = t
        .as_object()
        .ok_or_else(|| type_err("Illegal invocation on URL"))?;
    let raw = a.get_or_undefined(0).to_string(c)?;
    check_budget(raw.len(), max, "URL")?;
    let raw_str = raw.to_std_string_lossy();
    let parsed = if is_href {
        Url::parse(&raw_str).map_err(|_| type_err("Invalid URL"))?
    } else {
        let stripped = raw_str.strip_prefix('?').unwrap_or(&raw_str);
        let mut u = parse_url_this(t)?;
        u.set_query((!stripped.is_empty()).then_some(stripped));
        u
    };
    update_url_and_params(&obj, &parsed, max)?;
    Ok(JsValue::undefined())
}

fn register_url(ctx: &mut Context, params_proto: JsObject, max: usize) -> Result<(), EngineError> {
    let ctor = NativeFunction::from_copy_closure_with_captures(
        move |nt, a, cap, c| url_construct(nt, a, cap, max, c),
        params_proto,
    );
    let to_href = NativeFunction::from_fn_ptr(|t, _, _| Ok(js_str(parse_url_this(t)?.as_str())));

    let mut b = ConstructorBuilder::new(ctx, ctor);
    b.name("URL")
        .length(1)
        .method(to_href.clone(), js_string!("toString"), 0)
        .method(to_href.clone(), js_string!("toJSON"), 0);

    let set_href =
        NativeFunction::from_copy_closure(move |t, a, c| url_set_field(t, a, max, c, true));
    let set_search =
        NativeFunction::from_copy_closure(move |t, a, c| url_set_field(t, a, max, c, false));
    let get_search = NativeFunction::from_fn_ptr(|t, _, _| {
        let u = parse_url_this(t)?;
        let s = u
            .query()
            .filter(|q| !q.is_empty())
            .map_or_else(String::new, |q| format!("?{q}"));
        Ok(js_str(&s))
    });
    let get_params = NativeFunction::from_fn_ptr(|t, _, _| {
        with_native_ref::<UrlData, JsValue>(t, "URL", |d| Ok(d.1.clone().into()))
    });
    add_rw_accessor(&mut b, "href", to_href, set_href);
    add_rw_accessor(&mut b, "search", get_search, set_search);
    add_getter(&mut b, "searchParams", get_params);

    type UrlGetterSpec = (&'static str, fn(&Url) -> String);
    let specs: [UrlGetterSpec; 9] = [
        ("origin", |u| u.origin().ascii_serialization()),
        ("protocol", |u| format!("{}:", u.scheme())),
        ("username", |u| u.username().to_owned()),
        ("password", |u| u.password().unwrap_or_default().to_owned()),
        ("host", |u| match u.port() {
            Some(p) => format!("{}:{p}", u.host_str().unwrap_or_default()),
            None => u.host_str().unwrap_or_default().to_owned(),
        }),
        ("hostname", |u| u.host_str().unwrap_or_default().to_owned()),
        ("port", |u| {
            u.port().map_or_else(String::new, |p| p.to_string())
        }),
        ("pathname", |u| u.path().to_owned()),
        ("hash", |u| {
            u.fragment()
                .filter(|f| !f.is_empty())
                .map_or_else(String::new, |f| format!("#{f}"))
        }),
    ];
    for (name, extract) in specs {
        let getter = NativeFunction::from_copy_closure(move |t, _, _| {
            Ok(js_str(&extract(&parse_url_this(t)?)))
        });
        add_getter(&mut b, name, getter);
    }

    let std_ctor = b.build();
    register_global_ctor(ctx, "URL", std_ctor.constructor())
}

// === TextEncoder ===

fn require_text_encoder(this: &JsValue) -> JsResult<()> {
    with_native_ref::<EncoderData, ()>(this, "TextEncoder", |_| Ok(()))
}

fn text_encoder_encode(
    t: &JsValue,
    a: &[JsValue],
    max: usize,
    c: &mut Context,
) -> JsResult<JsValue> {
    require_text_encoder(t)?;
    let input = a.get_or_undefined(0);
    let utf8 = if input.is_undefined() {
        String::new()
    } else {
        let js_str = input.to_string(c)?;
        check_budget(js_str.len(), max, "TextEncoder.encode")?;
        let text = js_str.to_std_string_lossy();
        check_budget(text.len(), max, "TextEncoder.encode")?;
        text
    };
    Ok(JsUint8Array::from_iter(utf8.into_bytes(), c)?.into())
}

fn text_encoder_encode_into(
    t: &JsValue,
    a: &[JsValue],
    max: usize,
    c: &mut Context,
) -> JsResult<JsValue> {
    require_text_encoder(t)?;
    require_args(a, 2, "TextEncoder.encodeInto")?;
    let src = a.get_or_undefined(0);
    let src_units: Vec<u16> = if src.is_undefined() {
        Vec::new()
    } else {
        let js_str = src.to_string(c)?;
        check_budget(js_str.len(), max, "TextEncoder.encodeInto")?;
        js_str.iter().collect()
    };

    let dest_obj = a
        .get_or_undefined(1)
        .as_object()
        .ok_or_else(|| type_err("TextEncoder.encodeInto destination must be a Uint8Array"))?;
    let dest = JsUint8Array::from_object(dest_obj)?;
    let (offset, len) = (dest.byte_offset(c)?, dest.byte_length(c)?);
    let buf_obj = dest
        .buffer(c)?
        .as_object()
        .ok_or_else(|| type_err("Uint8Array backing buffer unavailable"))?;
    let array_buf = JsArrayBuffer::from_object(buf_obj)?;
    let mut buf_data = array_buf
        .data_mut()
        .ok_or_else(|| type_err("Destination ArrayBuffer is detached"))?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| range_err("Destination view bounds overflow"))?;
    let slice = buf_data
        .get_mut(offset..end)
        .ok_or_else(|| range_err("Destination view out of bounds"))?;

    let (mut read, mut written) = (0usize, 0usize);
    let mut utf8_buf = [0u8; 4];
    for decoded in char::decode_utf16(src_units) {
        let (ch, units) = match decoded {
            Ok(ch) => (ch, ch.len_utf16()),
            Err(_) => ('\u{FFFD}', 1),
        };
        let encoded = ch.encode_utf8(&mut utf8_buf).as_bytes();
        if written.saturating_add(encoded.len()) > slice.len() {
            break;
        }
        slice[written..written + encoded.len()].copy_from_slice(encoded);
        written = written.saturating_add(encoded.len());
        read = read.saturating_add(units);
    }
    drop(buf_data);

    Ok(ObjectInitializer::new(c)
        .property(js_string!("read"), read as u32, Attribute::all())
        .property(js_string!("written"), written as u32, Attribute::all())
        .build()
        .into())
}

fn register_text_encoder(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
    let ctor = NativeFunction::from_fn_ptr(|nt, _, c| {
        let proto = require_ctor_proto(nt, "TextEncoder", c)?;
        Ok(JsObject::from_proto_and_data(proto, [0u8; 0]).into())
    });
    let m_enc = NativeFunction::from_copy_closure(move |t, a, c| text_encoder_encode(t, a, max, c));
    let m_into =
        NativeFunction::from_copy_closure(move |t, a, c| text_encoder_encode_into(t, a, max, c));
    let get_enc = NativeFunction::from_fn_ptr(|t, _, _| {
        require_text_encoder(t)?;
        Ok(js_str("utf-8"))
    });
    let mut b = ConstructorBuilder::new(ctx, ctor);
    b.name("TextEncoder")
        .length(0)
        .method(m_enc, js_string!("encode"), 0)
        .method(m_into, js_string!("encodeInto"), 2);
    add_getter(&mut b, "encoding", get_enc);
    let std_ctor = b.build();
    register_global_ctor(ctx, "TextEncoder", std_ctor.constructor())
}

// === TextDecoder ===

fn read_buffer_slice(buf_val: JsValue, offset: usize, len: usize, max: usize) -> JsResult<Vec<u8>> {
    check_budget(len, max, "TextDecoder.decode")?;
    let buf_obj = buf_val
        .as_object()
        .ok_or_else(|| type_err("BufferSource backing buffer unavailable"))?;
    let array_buf = JsArrayBuffer::from_object(buf_obj)?;
    let data = array_buf
        .data()
        .ok_or_else(|| type_err("Input ArrayBuffer is detached"))?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| range_err("BufferSource view bounds overflow"))?;
    Ok(data
        .get(offset..end)
        .ok_or_else(|| range_err("BufferSource view out of bounds"))?
        .to_vec())
}

fn extract_buffer_bytes(val: &JsValue, max: usize, ctx: &mut Context) -> JsResult<Vec<u8>> {
    if val.is_undefined() {
        return Ok(Vec::new());
    }
    let err = || type_err("Value is not of type '(ArrayBuffer or ArrayBufferView)'");
    let obj = val.as_object().ok_or_else(err)?;
    if let Ok(typed) = JsTypedArray::from_object(obj.clone()) {
        let (off, len) = (typed.byte_offset(ctx)?, typed.byte_length(ctx)?);
        return read_buffer_slice(typed.buffer(ctx)?, off, len, max);
    }
    if let Ok(buf) = JsArrayBuffer::from_object(obj.clone()) {
        let data = buf
            .data()
            .ok_or_else(|| type_err("ArrayBuffer is detached"))?;
        check_budget(data.len(), max, "TextDecoder.decode")?;
        return Ok(data.to_vec());
    }
    if let Ok(view) = JsDataView::from_object(obj) {
        let (off, len) = (
            view.byte_offset(ctx)? as usize,
            view.byte_length(ctx)? as usize,
        );
        return read_buffer_slice(view.buffer(ctx)?, off, len, max);
    }
    Err(err())
}

fn strip_matching_bom<'a>(encoding: &'static Encoding, bytes: &'a [u8]) -> &'a [u8] {
    let bom: &[u8] = if encoding == UTF_8 {
        &[0xEF, 0xBB, 0xBF]
    } else if encoding == UTF_16LE {
        &[0xFF, 0xFE]
    } else if encoding == UTF_16BE {
        &[0xFE, 0xFF]
    } else {
        return bytes;
    };
    bytes.strip_prefix(bom).unwrap_or(bytes)
}

fn decode_bytes_bounded(
    encoding: &'static Encoding,
    enc_name: &str,
    bytes: &[u8],
    fatal: bool,
    max_bytes: usize,
) -> JsResult<String> {
    let mut decoder = encoding.new_decoder_without_bom_handling();
    let mut output = String::with_capacity(bytes.len().min(max_bytes));
    let mut scratch = [0u8; 4096];
    let mut offset = 0usize;

    loop {
        let (done, read, written) = if fatal {
            let (res, r, w) =
                decoder.decode_to_utf8_without_replacement(&bytes[offset..], &mut scratch, true);
            match res {
                DecoderResult::InputEmpty => (true, r, w),
                DecoderResult::OutputFull => (false, r, w),
                DecoderResult::Malformed(_, _) => {
                    return Err(type_err(format!(
                        "Invalid byte sequence for encoding {enc_name}"
                    )));
                }
            }
        } else {
            let (res, r, w, _) = decoder.decode_to_utf8(&bytes[offset..], &mut scratch, true);
            (matches!(res, CoderResult::InputEmpty), r, w)
        };

        offset = offset.saturating_add(read);
        if written > 0 {
            check_budget(
                output.len().saturating_add(written),
                max_bytes,
                "TextDecoder.decode",
            )?;
            match std::str::from_utf8(&scratch[..written]) {
                Ok(text) => output.push_str(text),
                Err(_) => output.push_str(&String::from_utf8_lossy(&scratch[..written])),
            }
        }
        if done {
            break;
        }
    }
    Ok(output)
}

fn require_text_decoder(this: &JsValue) -> JsResult<DecoderData> {
    with_native_ref::<DecoderData, DecoderData>(this, "TextDecoder", |d| Ok(d.clone()))
}

fn text_decoder_construct(nt: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let proto = require_ctor_proto(nt, "TextDecoder", ctx)?;
    let label_val = args.get_or_undefined(0);
    let encoding = if label_val.is_undefined() {
        UTF_8
    } else {
        let label = label_val.to_string(ctx)?.to_std_string_lossy();
        let trimmed = label.trim_matches(|c: char| matches!(c, '\t' | '\n' | '\x0C' | '\r' | ' '));
        match Encoding::for_label(trimmed.as_bytes()) {
            Some(enc) if enc != REPLACEMENT => enc,
            _ => {
                return Err(range_err(format!(
                    "TextDecoder: unsupported encoding '{label}'"
                )));
            }
        }
    };

    let opts_val = args.get_or_undefined(1);
    let (fatal, ignore_bom) = if opts_val.is_null_or_undefined() {
        (false, false)
    } else if let Some(opts) = opts_val.as_object() {
        (
            opts.get(js_string!("fatal"), ctx)?.to_boolean(),
            opts.get(js_string!("ignoreBOM"), ctx)?.to_boolean(),
        )
    } else {
        return Err(type_err("TextDecoder options must be an object"));
    };

    let data: DecoderData = (encoding.name().to_ascii_lowercase(), fatal, ignore_bom);
    Ok(JsObject::from_proto_and_data(proto, data).into())
}

fn text_decoder_decode(
    t: &JsValue,
    a: &[JsValue],
    max: usize,
    c: &mut Context,
) -> JsResult<JsValue> {
    let (enc_name, fatal, ignore_bom) = require_text_decoder(t)?;
    let encoding = Encoding::for_label(enc_name.as_bytes()).unwrap_or(UTF_8);
    let bytes = extract_buffer_bytes(a.get_or_undefined(0), max, c)?;
    let effective = if ignore_bom {
        bytes.as_slice()
    } else {
        strip_matching_bom(encoding, &bytes)
    };
    let decoded = decode_bytes_bounded(encoding, &enc_name, effective, fatal, max)?;
    Ok(JsValue::from(JsString::from(decoded.as_str())))
}

fn register_text_decoder(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
    let mut b = ConstructorBuilder::new(ctx, NativeFunction::from_fn_ptr(text_decoder_construct));
    b.name("TextDecoder").length(0);
    let get_enc = NativeFunction::from_fn_ptr(|t, _, _| Ok(js_str(&require_text_decoder(t)?.0)));
    let get_fatal =
        NativeFunction::from_fn_ptr(|t, _, _| Ok(JsValue::from(require_text_decoder(t)?.1)));
    let get_bom =
        NativeFunction::from_fn_ptr(|t, _, _| Ok(JsValue::from(require_text_decoder(t)?.2)));
    add_getter(&mut b, "encoding", get_enc);
    add_getter(&mut b, "fatal", get_fatal);
    add_getter(&mut b, "ignoreBOM", get_bom);
    let m_dec = NativeFunction::from_copy_closure(move |t, a, c| text_decoder_decode(t, a, max, c));
    b.method(m_dec, js_string!("decode"), 0);

    let std_ctor = b.build();
    register_global_ctor(ctx, "TextDecoder", std_ctor.constructor())
}

// === atob / btoa ===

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

fn register_base64_globals(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
    let btoa_fn = NativeFunction::from_copy_closure(move |_, a, c| host_btoa(a, max, c));
    let atob_fn = NativeFunction::from_copy_closure(move |_, a, c| host_atob(a, max, c));
    ctx.register_global_builtin_callable(js_string!("btoa"), 1, btoa_fn)
        .map_err(bootstrap_err)?;
    ctx.register_global_builtin_callable(js_string!("atob"), 1, atob_fn)
        .map_err(bootstrap_err)?;
    Ok(())
}
