//! WHATWG `URLSearchParams` bindings for `boa_engine`.

use boa_engine::object::ConstructorBuilder;
use boa_engine::object::builtins::JsArray;
use boa_engine::property::PropertyKey;
use boa_engine::{Context, JsArgs, JsObject, JsResult, JsValue, NativeFunction, js_string};
use url::{Url, form_urlencoded};

use super::url::UrlData;
use super::{
    add_getter, arg_str, check_budget, js_str, opt_arg_str, register_global_ctor, require_args,
    require_ctor_proto, type_err, with_native_ref,
};
use crate::backend::EngineError;

pub(super) type ParamsData = (Vec<(String, String)>, Option<JsObject>);

pub(super) fn pairs_byte_size(pairs: &[(String, String)]) -> usize {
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

pub(super) fn register_url_search_params(
    ctx: &mut Context,
    max: usize,
) -> Result<JsObject, EngineError> {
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
