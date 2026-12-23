//! WHATWG `URL` bindings for `boa_engine`.

use boa_engine::object::ConstructorBuilder;
use boa_engine::{Context, JsArgs, JsObject, JsResult, JsValue, NativeFunction, js_string};
use url::Url;

use super::url_search_params::{ParamsData, pairs_byte_size};
use super::{
    add_getter, add_rw_accessor, check_budget, js_str, register_global_ctor, require_args,
    require_ctor_proto, type_err, with_native_ref,
};
use crate::backend::EngineError;

pub(super) type UrlData = (String, JsObject);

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

pub(super) fn register_url(
    ctx: &mut Context,
    params_proto: JsObject,
    max: usize,
) -> Result<(), EngineError> {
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
