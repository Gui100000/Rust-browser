//! WHATWG `TextDecoder` bindings for `boa_engine`.

use boa_engine::object::ConstructorBuilder;
use boa_engine::object::builtins::{JsArrayBuffer, JsDataView, JsTypedArray};
use boa_engine::{
    Context, JsArgs, JsObject, JsResult, JsString, JsValue, NativeFunction, js_string,
};
use encoding_rs::{CoderResult, DecoderResult, Encoding, REPLACEMENT, UTF_8, UTF_16BE, UTF_16LE};

use super::{
    add_getter, check_budget, js_str, range_err, register_global_ctor, require_ctor_proto,
    type_err, with_native_ref,
};
use crate::backend::EngineError;

type DecoderData = (String, bool, bool);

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

pub(super) fn register_text_decoder(ctx: &mut Context, max: usize) -> Result<(), EngineError> {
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
