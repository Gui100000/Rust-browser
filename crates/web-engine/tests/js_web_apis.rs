#![cfg(feature = "js")]
#![forbid(unsafe_code)]

use std::io::{Cursor, Read, Write};

use web_engine::js::{
    BoaJsRuntime, JsExecutionLimits, JsPageContext, JsRuntime, run_js_worker_loop,
};

fn default_page() -> JsPageContext {
    JsPageContext {
        url: "https://example.com/".to_owned(),
        title: "Web APIs Test".to_owned(),
        ..JsPageContext::default()
    }
}

fn eval_ok(rt: &mut BoaJsRuntime, script: &str) -> String {
    rt.eval(script, &default_page()).unwrap_or_else(|err| {
        panic!("expected script to succeed, got error: {err}\nscript:\n{script}")
    })
}

#[test]
fn url_parsing_getters_setters_and_live_search_params() {
    let mut rt = BoaJsRuntime::new();

    assert_eq!(
        eval_ok(
            &mut rt,
            r#"new URL("path?a=1", "https://example.com").href"#
        ),
        "https://example.com/path?a=1"
    );

    let fields = eval_ok(
        &mut rt,
        r#"
        const u = new URL("https://alice:secret@sub.example.com:8443/dir/page?x=1&y=two#sec");
        JSON.stringify({
            href: u.href,
            origin: u.origin,
            protocol: u.protocol,
            username: u.username,
            password: u.password,
            host: u.host,
            hostname: u.hostname,
            port: u.port,
            pathname: u.pathname,
            search: u.search,
            hash: u.hash,
            str: u.toString(),
            json: u.toJSON(),
            hasX: u.searchParams.has("x"),
            getY: u.searchParams.get("y")
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&fields).expect("valid JSON");
    assert_eq!(
        v["href"],
        "https://alice:secret@sub.example.com:8443/dir/page?x=1&y=two#sec"
    );
    assert_eq!(v["origin"], "https://sub.example.com:8443");
    assert_eq!(v["protocol"], "https:");
    assert_eq!(v["username"], "alice");
    assert_eq!(v["password"], "secret");
    assert_eq!(v["host"], "sub.example.com:8443");
    assert_eq!(v["hostname"], "sub.example.com");
    assert_eq!(v["port"], "8443");
    assert_eq!(v["pathname"], "/dir/page");
    assert_eq!(v["search"], "?x=1&y=two");
    assert_eq!(v["hash"], "#sec");
    assert_eq!(v["str"], v["href"]);
    assert_eq!(v["json"], v["href"]);
    assert_eq!(v["hasX"], true);
    assert_eq!(v["getY"], "two");

    // Live sync between URL.searchParams and URL.href / URL.search
    let synced = eval_ok(
        &mut rt,
        r#"
        (() => {
            const u = new URL("https://example.com/api?b=2&a=1");
            u.searchParams.append("c", "hello world");
            const afterAppend = u.search;
            u.searchParams.sort();
            const afterSort = u.href;
            u.search = "?k=99";
            const afterSetSearch = u.searchParams.get("k") + "|" + u.searchParams.size;
            u.href = "https://other.test/next?z=7";
            const afterSetHref = u.hostname + "|" + u.searchParams.get("z");
            return JSON.stringify({ afterAppend, afterSort, afterSetSearch, afterSetHref });
        })();
        "#,
    );
    let s: serde_json::Value = serde_json::from_str(&synced).expect("valid JSON");
    assert_eq!(s["afterAppend"], "?b=2&a=1&c=hello+world");
    assert_eq!(
        s["afterSort"],
        "https://example.com/api?a=1&b=2&c=hello+world"
    );
    assert_eq!(s["afterSetSearch"], "99|1");
    assert_eq!(s["afterSetHref"], "other.test|7");

    // Error cases throw TypeError
    let errs = eval_ok(
        &mut rt,
        r#"
        const check = (fn) => { try { fn(); return "ok"; } catch (e) { return e.name; } };
        JSON.stringify([
            check(() => new URL("not-a-valid-url")),
            check(() => new URL("/rel", "bad-base")),
            check(() => new URL()),
            check(() => URL("https://example.com"))
        ]);
        "#,
    );
    assert_eq!(errs, r#"["TypeError","TypeError","TypeError","TypeError"]"#);
}

#[test]
fn url_search_params_constructors_and_methods() {
    let mut rt = BoaJsRuntime::new();

    let res = eval_ok(
        &mut rt,
        r#"
        const p1 = new URLSearchParams("?b=2&a=1&a=3");
        const initSize = p1.size;
        const getA = p1.get("a");
        const getAllA = p1.getAll("a").join(",");
        const hasA3 = p1.has("a", "3");
        const hasA9 = p1.has("a", "9");
        p1.delete("a", "1");
        const afterDelVal = p1.getAll("a").join(",");
        p1.set("a", "42");
        p1.append("c", "x y");
        p1.sort();
        const sortedStr = p1.toString();
        p1.delete("b");
        const afterDelKey = p1.toString();

        const fromPairs = new URLSearchParams([["k1", "v1"], ["k2", "v2"]]).toString();
        const fromObj = new URLSearchParams({ alpha: "1", beta: "2" }).toString();
        const fromClone = new URLSearchParams(p1).toString();
        const missing = p1.get("nope") === null;

        JSON.stringify({
            initSize, getA, getAllA, hasA3, hasA9,
            afterDelVal, sortedStr, afterDelKey,
            fromPairs, fromObj, fromClone, missing
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&res).expect("valid JSON");
    assert_eq!(v["initSize"], 3);
    assert_eq!(v["getA"], "1");
    assert_eq!(v["getAllA"], "1,3");
    assert_eq!(v["hasA3"], true);
    assert_eq!(v["hasA9"], false);
    assert_eq!(v["afterDelVal"], "3");
    assert_eq!(v["sortedStr"], "a=42&b=2&c=x+y");
    assert_eq!(v["afterDelKey"], "a=42&c=x+y");
    assert_eq!(v["fromPairs"], "k1=v1&k2=v2");
    assert_eq!(v["fromObj"], "alpha=1&beta=2");
    assert_eq!(v["fromClone"], "a=42&c=x+y");
    assert_eq!(v["missing"], true);
}

#[test]
fn text_encoder_encode_and_encode_into() {
    let mut rt = BoaJsRuntime::new();

    let res = eval_ok(
        &mut rt,
        r#"
        const enc = new TextEncoder();
        const hello = Array.from(enc.encode("hello"));
        const empty = Array.from(enc.encode());
        const utf8 = Array.from(enc.encode("€"));
        const lone = Array.from(enc.encode("\uD800"));

        const buf = new Uint8Array(5);
        const partial = enc.encodeInto("a€b", buf);
        // 'a' (1 byte) + '€' (3 bytes) = 4 bytes; 'b' (1 byte) = 5 bytes
        const fullSlice = Array.from(buf);

        const small = new Uint8Array(3);
        const trunc = enc.encodeInto("a€", small);
        // 'a' fits (1 byte), '€' needs 3 bytes so cannot fit in remaining 2 bytes

        const backing = new Uint8Array(10);
        const sub = backing.subarray(2, 6);
        const subRes = enc.encodeInto("rust", sub);
        const subBytes = Array.from(backing.slice(2, 6));

        JSON.stringify({
            encoding: enc.encoding,
            hello, empty, utf8, lone,
            partial, fullSlice,
            trunc, smallFirst: small[0],
            subRes, subBytes
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&res).expect("valid JSON");
    assert_eq!(v["encoding"], "utf-8");
    assert_eq!(v["hello"], serde_json::json!([104, 101, 108, 108, 111]));
    assert_eq!(v["empty"], serde_json::json!([]));
    assert_eq!(v["utf8"], serde_json::json!([0xE2, 0x82, 0xAC]));
    assert_eq!(v["lone"], serde_json::json!([0xEF, 0xBF, 0xBD]));
    assert_eq!(v["partial"], serde_json::json!({"read": 3, "written": 5}));
    assert_eq!(
        v["fullSlice"],
        serde_json::json!([0x61, 0xE2, 0x82, 0xAC, 0x62])
    );
    assert_eq!(v["trunc"], serde_json::json!({"read": 1, "written": 1}));
    assert_eq!(v["smallFirst"], 0x61);
    assert_eq!(v["subRes"], serde_json::json!({"read": 4, "written": 4}));
    assert_eq!(v["subBytes"], serde_json::json!([114, 117, 115, 116]));
}

#[test]
fn text_decoder_utf8_labels_fatal_bom_and_buffer_sources() {
    let mut rt = BoaJsRuntime::new();

    let res = eval_ok(
        &mut rt,
        r#"
        const dec = new TextDecoder();
        const defaults = [dec.encoding, dec.fatal, dec.ignoreBOM];
        const roundTrip = dec.decode(new TextEncoder().encode("hello 🌍"));
        const empty = dec.decode();

        // BOM handling
        const withBom = new Uint8Array([0xEF, 0xBB, 0xBF, 0x68, 0x69]);
        const bomStripped = dec.decode(withBom);
        const bomKept = new TextDecoder("utf-8", { ignoreBOM: true }).decode(withBom);

        // Fatal vs non-fatal invalid UTF-8
        const badUtf8 = new Uint8Array([0xFF, 0xFE]);
        const nonFatal = dec.decode(badUtf8);
        let fatalErr = "none";
        try {
            new TextDecoder("utf-8", { fatal: true }).decode(badUtf8);
        } catch (e) {
            fatalErr = e.name;
        }

        // WHATWG labels: windows-1252 and utf-16le
        const win1252 = new TextDecoder("  LATIN1 ").decode(new Uint8Array([0x80, 0xE9]));
        const winEnc = new TextDecoder("latin1").encoding;
        const utf16le = new TextDecoder("utf-16le").decode(new Uint8Array([0x41, 0x00, 0x42, 0x00]));

        // ArrayBuffer, subarray, and DataView sources
        const ab = new Uint8Array([0x58, 0x61, 0x62, 0x59]).buffer;
        const fromAb = dec.decode(ab);
        const fromSub = dec.decode(new Uint8Array(ab).subarray(1, 3));
        const fromDv = dec.decode(new DataView(ab, 1, 2));

        // Unsupported / replacement labels throw RangeError; non-buffer throws TypeError
        const errOf = (fn) => { try { fn(); return "ok"; } catch (e) { return e.name; } };
        const badLabel = errOf(() => new TextDecoder("not-a-real-encoding"));
        const replLabel = errOf(() => new TextDecoder("replacement"));
        const badInput = errOf(() => dec.decode("not-a-buffer"));

        JSON.stringify({
            defaults, roundTrip, empty,
            bomStripped, bomKeptCode: bomKept.charCodeAt(0), bomKeptLen: bomKept.length,
            nonFatal, fatalErr,
            win1252, winEnc, utf16le,
            fromAb, fromSub, fromDv,
            badLabel, replLabel, badInput
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&res).expect("valid JSON");
    assert_eq!(v["defaults"], serde_json::json!(["utf-8", false, false]));
    assert_eq!(v["roundTrip"], "hello 🌍");
    assert_eq!(v["empty"], "");
    assert_eq!(v["bomStripped"], "hi");
    assert_eq!(v["bomKeptCode"], 0xFEFF);
    assert_eq!(v["bomKeptLen"], 3);
    assert_eq!(v["nonFatal"], "\u{FFFD}\u{FFFD}");
    assert_eq!(v["fatalErr"], "TypeError");
    assert_eq!(v["win1252"], "€é");
    assert_eq!(v["winEnc"], "windows-1252");
    assert_eq!(v["utf16le"], "AB");
    assert_eq!(v["fromAb"], "XabY");
    assert_eq!(v["fromSub"], "ab");
    assert_eq!(v["fromDv"], "ab");
    assert_eq!(v["badLabel"], "RangeError");
    assert_eq!(v["replLabel"], "RangeError");
    assert_eq!(v["badInput"], "TypeError");
}

#[test]
fn atob_and_btoa_standard_and_error_cases() {
    let mut rt = BoaJsRuntime::new();

    let res = eval_ok(
        &mut rt,
        r#"
        const enc = btoa("hello");
        const dec = atob("aGVsbG8=");
        const wsDec = atob(" aGVs \t\n\f\r bG8 ");
        const unpadded = atob("aGVsbG8");

        // Full Latin-1 0x00..=0xFF round-trip
        let latin1 = "";
        for (let i = 0; i < 256; i++) latin1 += String.fromCharCode(i);
        const rtLatin1 = atob(btoa(latin1));
        let allMatch = rtLatin1.length === 256;
        for (let i = 0; i < 256; i++) {
            if (rtLatin1.charCodeAt(i) !== i) allMatch = false;
        }

        const errOf = (fn) => { try { fn(); return "ok"; } catch (e) { return e.name; } };
        const nonLatin1 = errOf(() => btoa("héllo 🌍"));
        const badB64 = errOf(() => atob("!!!invalid!!!"));
        const badLen = errOf(() => atob("abcde"));
        const missingBtoa = errOf(() => btoa());
        const missingAtob = errOf(() => atob());

        JSON.stringify({
            enc, dec, wsDec, unpadded, allMatch,
            nonLatin1, badB64, badLen, missingBtoa, missingAtob
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&res).expect("valid JSON");
    assert_eq!(v["enc"], "aGVsbG8=");
    assert_eq!(v["dec"], "hello");
    assert_eq!(v["wsDec"], "hello");
    assert_eq!(v["unpadded"], "hello");
    assert_eq!(v["allMatch"], true);
    assert_eq!(v["nonLatin1"], "InvalidCharacterError");
    assert_eq!(v["badB64"], "InvalidCharacterError");
    assert_eq!(v["badLen"], "InvalidCharacterError");
    assert_eq!(v["missingBtoa"], "TypeError");
    assert_eq!(v["missingAtob"], "TypeError");
}

#[test]
fn execution_limits_enforce_byte_budgets_across_web_apis() {
    // MIN_MAX_OUTPUT_BYTES is 1024; test with the minimum clamped budget so oversized payloads
    // (> 1024 bytes) are deterministically rejected with RangeError.
    let limits = JsExecutionLimits {
        max_output_bytes: 1024,
        ..JsExecutionLimits::default()
    };
    let mut rt = BoaJsRuntime::with_limits(limits);

    let res = eval_ok(
        &mut rt,
        r#"
        const big = "a".repeat(2048);
        const bigB64 = "AAAA".repeat(400);
        const bigBuf = new Uint8Array(2048);
        const errOf = (fn) => { try { fn(); return "ok"; } catch (e) { return e.name; } };
        JSON.stringify({
            url: errOf(() => new URL("https://example.com/" + big)),
            params: errOf(() => new URLSearchParams("k=" + big)),
            encode: errOf(() => new TextEncoder().encode(big)),
            decode: errOf(() => new TextDecoder().decode(bigBuf)),
            btoa: errOf(() => btoa(big)),
            atob: errOf(() => atob(bigB64))
        });
        "#,
    );
    let v: serde_json::Value = serde_json::from_str(&res).expect("valid JSON");
    assert_eq!(v["url"], "RangeError");
    assert_eq!(v["params"], "RangeError");
    assert_eq!(v["encode"], "RangeError");
    assert_eq!(v["decode"], "RangeError");
    assert_eq!(v["btoa"], "RangeError");
    assert_eq!(v["atob"], "RangeError");
}

#[test]
fn reset_restores_clean_web_api_globals() {
    let mut rt = BoaJsRuntime::new();

    eval_ok(
        &mut rt,
        r#"
        globalThis.URL = 123;
        globalThis.atob = null;
        globalThis.TextEncoder = "tampered";
        "mutated";
        "#,
    );
    assert_eq!(eval_ok(&mut rt, "typeof URL"), "number");

    rt.reset();

    assert_eq!(
        eval_ok(
            &mut rt,
            r#"
            [
                typeof URL,
                typeof URLSearchParams,
                typeof TextEncoder,
                typeof TextDecoder,
                typeof atob,
                typeof btoa,
                new URL("x", "https://example.com").href,
                atob(btoa("fresh"))
            ].join("|");
            "#
        ),
        "function|function|function|function|function|function|https://example.com/x|fresh"
    );
}

fn write_ipc_frame(out: &mut Vec<u8>, payload: &serde_json::Value) {
    let bytes = serde_json::to_vec(payload).expect("serialize IPC frame");
    let len = u32::try_from(bytes.len()).expect("frame fits u32");
    out.write_all(&len.to_be_bytes()).expect("write frame len");
    out.write_all(&bytes).expect("write frame body");
}

fn read_ipc_frame(reader: &mut Cursor<Vec<u8>>) -> Option<serde_json::Value> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return None,
        Err(err) => panic!("failed reading IPC frame length: {err}"),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).expect("read IPC frame body");
    Some(serde_json::from_slice(&body).expect("parse IPC response JSON"))
}

#[test]
fn subprocess_worker_loop_exposes_and_resets_web_api_globals() {
    let mut input = Vec::new();
    let page = default_page();

    write_ipc_frame(
        &mut input,
        &serde_json::json!({ "Init": { "limits": JsExecutionLimits::default() } }),
    );
    write_ipc_frame(
        &mut input,
        &serde_json::json!({
            "Eval": {
                "script": r#"
                    const u = new URL("path?a=1", "https://example.com");
                    u.searchParams.set("b", "2");
                    const bytes = new TextEncoder().encode("worker");
                    const text = new TextDecoder().decode(bytes);
                    const b64 = atob(btoa(text));
                    globalThis.URL = "clobbered";
                    u.href + "|" + b64;
                "#,
                "page": page
            }
        }),
    );
    write_ipc_frame(&mut input, &serde_json::json!("Reset"));
    write_ipc_frame(
        &mut input,
        &serde_json::json!({
            "Eval": {
                "script": r#"new URL("/ok", "https://example.com").href"#,
                "page": default_page()
            }
        }),
    );
    write_ipc_frame(&mut input, &serde_json::json!("Shutdown"));

    let mut output = Vec::new();
    run_js_worker_loop(Cursor::new(input), &mut output).expect("run_js_worker_loop should succeed");

    let mut reader = Cursor::new(output);
    assert_eq!(read_ipc_frame(&mut reader), Some(serde_json::json!("Ack")));
    assert_eq!(
        read_ipc_frame(&mut reader),
        Some(serde_json::json!({
            "EvalResult": { "output": "https://example.com/path?a=1&b=2|worker" }
        }))
    );
    assert_eq!(read_ipc_frame(&mut reader), Some(serde_json::json!("Ack")));
    assert_eq!(
        read_ipc_frame(&mut reader),
        Some(serde_json::json!({
            "EvalResult": { "output": "https://example.com/ok" }
        }))
    );
    assert_eq!(read_ipc_frame(&mut reader), Some(serde_json::json!("Ack")));
    assert_eq!(read_ipc_frame(&mut reader), None);
}
