//! Integration tests for the additive `browser_app_set_privacy_signals` C-ABI entrypoint.

use std::ffi::CStr;
use std::ptr;

use browser_app_ffi::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_HEADLESS, BrowserAppHandle, FfiStatus,
    browser_app_create, browser_app_destroy, browser_app_set_privacy_signals,
    browser_app_string_free, browser_app_ui_snapshot_json,
};

#[test]
fn browser_app_set_privacy_signals_validates_arguments_and_updates_handle_live() {
    // Null handle rejected fail-closed.
    assert_eq!(
        unsafe { browser_app_set_privacy_signals(ptr::null_mut(), 1, 0) },
        FfiStatus::NullPointer as i32
    );

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                412,
                915,
                2.5,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    // Invalid boolean discriminants rejected fail-closed.
    assert_eq!(
        unsafe { browser_app_set_privacy_signals(handle, 2, 0) },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(
        unsafe { browser_app_set_privacy_signals(handle, 1, u32::MAX) },
        FfiStatus::InvalidArgument as i32
    );

    // Valid toggles succeed and bump accessibility revision.
    let read_revision = |h: *const BrowserAppHandle| -> u64 {
        let mut json_ptr: *mut std::ffi::c_char = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_ui_snapshot_json(h, 0, 0, 0, &mut json_ptr) },
            FfiStatus::Ok as i32
        );
        let text = unsafe { CStr::from_ptr(json_ptr) }
            .to_str()
            .expect("valid UTF-8 JSON")
            .to_owned();
        assert_eq!(
            unsafe { browser_app_string_free(json_ptr) },
            FfiStatus::Ok as i32
        );
        let val: serde_json::Value = serde_json::from_str(&text).expect("parse snapshot JSON");
        val["a11y_revision"].as_u64().expect("a11y_revision u64")
    };

    let rev0 = read_revision(handle);
    assert_eq!(
        unsafe { browser_app_set_privacy_signals(handle, 0, 1) },
        FfiStatus::Ok as i32
    );
    let rev1 = read_revision(handle);
    assert!(rev1 > rev0);

    assert_eq!(
        unsafe { browser_app_set_privacy_signals(handle, 1, 1) },
        FfiStatus::Ok as i32
    );
    let rev2 = read_revision(handle);
    assert!(rev2 > rev1);

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}
