//! WHATWG `TextEncoder` bindings for `boa_engine`.

use boa_engine::object::builtins::{JsArrayBuffer, JsUint8Array};
use boa_engine::object::{ConstructorBuilder, ObjectInitializer};
use boa_engine::property::Attribute;
use boa_engine::{Context, JsArgs, JsObject, JsResult, JsValue, NativeFunction, js_string};

use super::{
    add_getter, check_budget, js_str, range_err, register_global_ctor, require_args,
    require_ctor_proto, type_err, with_native_ref,
};
use crate::backend::EngineError;

type EncoderData = [u8; 0];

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

pub(super) fn register_text_encoder(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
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
