//! FFI lifecycle and safety integration tests for `browser_app_inspect_file_metadata_json`
//! and `browser_app_edit_captured_media_json`.

use std::ffi::{CStr, CString, c_char};
use std::ptr;

use browser_app::{AppHostTarget, BrowserApp, encode_base64};
use browser_app_ffi::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_MODE_HEADLESS,
    BrowserAppHandle, FfiStatus, browser_app_create, browser_app_destroy,
    browser_app_edit_captured_media_json, browser_app_inspect_file_metadata_json,
    browser_app_string_free,
};
use browser_core::{BrowserConfig, ViewportSize};
use serde_json::{Value, json};

fn sample_png_bytes() -> Vec<u8> {
    let app = BrowserApp::new(
        AppHostTarget::Desktop,
        BrowserConfig::default(),
        ViewportSize::new(64, 48, 1.0),
    );
    app.capture_viewport_screenshot()
        .expect("capture sample png")
        .png_bytes
}

unsafe fn take_owned_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON output pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON output must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("FFI JSON output must parse")
}

#[test]
fn ffi_inspect_file_metadata_valid_png_and_spoofing_detection() {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_DESKTOP,
                BROWSER_APP_MODE_HEADLESS,
                1280,
                720,
                1.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    let png = sample_png_bytes();

    // 1. Valid PNG with matching extension.
    let valid_name = CString::new("capture.png").expect("valid cstr");
    let source = CString::new("ffi:test").expect("valid cstr");
    let mut out_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_inspect_file_metadata_json(
                handle,
                png.as_ptr(),
                png.len(),
                valid_name.as_ptr(),
                source.as_ptr(),
                &mut out_json,
            )
        },
        FfiStatus::Ok as i32
    );
    let report = unsafe { take_owned_json(out_json) };
    assert_eq!(report["canonical_extension"], "png");
    assert_eq!(report["mime_type"], "image/png");
    assert_eq!(report["extension_mismatch"], false);
    assert_eq!(report["sha256_hex"].as_str().map(str::len), Some(64));

    // 2. Spoofed `.jpg` extension wrapping PNG magic bytes.
    let spoofed_name = CString::new("spoofed.jpg").expect("valid cstr");
    let mut spoof_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_inspect_file_metadata_json(
                handle,
                png.as_ptr(),
                png.len(),
                spoofed_name.as_ptr(),
                ptr::null(),
                &mut spoof_json,
            )
        },
        FfiStatus::Ok as i32
    );
    let spoof_report = unsafe { take_owned_json(spoof_json) };
    assert_eq!(spoof_report["canonical_extension"], "png");
    assert_eq!(spoof_report["extension_mismatch"], true);

    // 3. Null-pointer safety checks.
    assert_eq!(
        unsafe {
            browser_app_inspect_file_metadata_json(
                ptr::null_mut(),
                png.as_ptr(),
                png.len(),
                ptr::null(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_inspect_file_metadata_json(
                handle,
                ptr::null(),
                png.len(),
                ptr::null(),
                ptr::null(),
                &mut out_json,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_inspect_file_metadata_json(
                handle,
                png.as_ptr(),
                png.len(),
                ptr::null(),
                ptr::null(),
                ptr::null_mut(),
            )
        },
        FfiStatus::NullPointer as i32
    );

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn ffi_edit_captured_media_base64_and_mobile_fail_closed() {
    let png = sample_png_bytes();
    let png_b64 = encode_base64(&png);

    // 1. Desktop: PNG -> PPM with zoom + resize.
    let mut desktop_handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_DESKTOP,
                BROWSER_APP_MODE_HEADLESS,
                1280,
                720,
                1.0,
                &mut desktop_handle,
            )
        },
        FfiStatus::Ok as i32
    );

    let req_json = json!({
        "payload_base64": png_b64,
        "source_format": "png",
        "target_format": "ppm",
        "zoom": { "kind": "zoom", "factor": 2.0, "focal": { "kind": "center" } },
        "resize": { "width": 32, "height": 24, "mode": "exact", "filter": "bilinear" },
        "provenance": "ffi:e2e"
    })
    .to_string();
    let req_cstr = CString::new(req_json).expect("valid cstr");
    let mut out_json: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_edit_captured_media_json(desktop_handle, req_cstr.as_ptr(), &mut out_json)
        },
        FfiStatus::Ok as i32
    );
    let parsed = unsafe { take_owned_json(out_json) };
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["denied"], false);
    assert_eq!(parsed["final_width"], 32);
    assert_eq!(parsed["final_height"], 24);
    assert!(
        parsed["output_base64"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(parsed["metadata_report"]["canonical_extension"], "ppm");

    // Null-pointer and invalid JSON guards.
    assert_eq!(
        unsafe {
            browser_app_edit_captured_media_json(ptr::null_mut(), req_cstr.as_ptr(), &mut out_json)
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe { browser_app_edit_captured_media_json(desktop_handle, ptr::null(), &mut out_json) },
        FfiStatus::NullPointer as i32
    );
    assert_eq!(
        unsafe {
            browser_app_edit_captured_media_json(desktop_handle, req_cstr.as_ptr(), ptr::null_mut())
        },
        FfiStatus::NullPointer as i32
    );
    let bad_json = CString::new("{not valid json").expect("valid cstr");
    assert_eq!(
        unsafe {
            browser_app_edit_captured_media_json(desktop_handle, bad_json.as_ptr(), &mut out_json)
        },
        FfiStatus::InvalidArgument as i32
    );

    assert_eq!(
        unsafe { browser_app_destroy(desktop_handle) },
        FfiStatus::Ok as i32
    );

    // 2. Android mobile host: external codec export (PNG -> JPEG) must fail closed with diagnostic JSON.
    let mut mobile_handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                390,
                844,
                3.0,
                &mut mobile_handle,
            )
        },
        FfiStatus::Ok as i32
    );

    let mobile_req = json!({
        "payload_base64": png_b64,
        "source_format": "png",
        "target_format": "jpeg"
    })
    .to_string();
    let mobile_cstr = CString::new(mobile_req).expect("valid cstr");
    let mut mobile_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_edit_captured_media_json(
                mobile_handle,
                mobile_cstr.as_ptr(),
                &mut mobile_out,
            )
        },
        FfiStatus::Ok as i32
    );
    let mobile_parsed = unsafe { take_owned_json(mobile_out) };
    assert_eq!(mobile_parsed["ok"], false);
    assert_eq!(mobile_parsed["denied"], true);
    assert_eq!(mobile_parsed["route"], "mobile_fallback_denied");

    assert_eq!(
        unsafe { browser_app_destroy(mobile_handle) },
        FfiStatus::Ok as i32
    );
}
