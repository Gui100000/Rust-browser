//! Integration tests verifying that the checked-in C99 header `include/browser_app_ffi.h`
//! matches the exported Rust C-ABI symbols, parameter types, and integer constants.

use std::ffi::c_char;
use std::path::PathBuf;

use browser_app_ffi::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI,
    BROWSER_APP_MODE_HEADLESS, BrowserAppHandle, FfiStatus, browser_app_close_tab,
    browser_app_create, browser_app_destroy, browser_app_handle_viewport_resize,
    browser_app_hot_swap_mode, browser_app_open_tab, browser_app_status_summary_json,
    browser_app_string_free,
};

fn header_contents() -> String {
    let header_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("include")
        .join("browser_app_ffi.h");
    std::fs::read_to_string(&header_path).expect("include/browser_app_ffi.h should be readable")
}

#[test]
fn c_header_declares_all_exported_symbols_and_constants() {
    let header = header_contents();

    // Compile-time function pointer type assertions verifying exact C-ABI signatures.
    let _create: unsafe extern "C" fn(u32, u32, u32, u32, f32, *mut *mut BrowserAppHandle) -> i32 =
        browser_app_create;
    let _destroy: unsafe extern "C" fn(*mut BrowserAppHandle) -> i32 = browser_app_destroy;
    let _hot_swap: unsafe extern "C" fn(*mut BrowserAppHandle, u32) -> i32 =
        browser_app_hot_swap_mode;
    let _resize: unsafe extern "C" fn(
        *mut BrowserAppHandle,
        u32,
        u32,
        f32,
        u32,
        u32,
        u32,
        u32,
    ) -> i32 = browser_app_handle_viewport_resize;
    let _open_tab: unsafe extern "C" fn(*mut BrowserAppHandle, *const c_char, *mut u64) -> i32 =
        browser_app_open_tab;
    let _close_tab: unsafe extern "C" fn(*mut BrowserAppHandle, u64) -> i32 = browser_app_close_tab;
    let _status: unsafe extern "C" fn(*const BrowserAppHandle, *mut *mut c_char) -> i32 =
        browser_app_status_summary_json;
    let _string_free: unsafe extern "C" fn(*mut c_char) -> i32 = browser_app_string_free;

    assert!(header.contains("typedef struct BrowserAppHandle BrowserAppHandle;"));
    assert!(header.contains("#include <stdint.h>"));
    assert!(header.contains("extern \"C\""));

    for expected_decl in [
        "int32_t browser_app_create(",
        "int32_t browser_app_destroy(BrowserAppHandle *handle);",
        "int32_t browser_app_hot_swap_mode(",
        "int32_t browser_app_handle_viewport_resize(",
        "int32_t browser_app_open_tab(",
        "int32_t browser_app_close_tab(",
        "int32_t browser_app_status_summary_json(",
        "int32_t browser_app_string_free(char *ptr);",
    ] {
        assert!(
            header.contains(expected_decl),
            "C99 header missing expected declaration: {expected_decl}"
        );
    }

    for (macro_name, value) in [
        (
            "BROWSER_APP_HOST_DESKTOP",
            i64::from(BROWSER_APP_HOST_DESKTOP),
        ),
        (
            "BROWSER_APP_HOST_ANDROID",
            i64::from(BROWSER_APP_HOST_ANDROID),
        ),
        ("BROWSER_APP_HOST_IOS", i64::from(BROWSER_APP_HOST_IOS)),
        (
            "BROWSER_APP_MODE_HEADLESS",
            i64::from(BROWSER_APP_MODE_HEADLESS),
        ),
        ("BROWSER_APP_MODE_GUI", i64::from(BROWSER_APP_MODE_GUI)),
        ("BROWSER_APP_FFI_OK", i64::from(FfiStatus::Ok as i32)),
        (
            "BROWSER_APP_FFI_ERR_NULL_POINTER",
            i64::from(FfiStatus::NullPointer as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INVALID_ARGUMENT",
            i64::from(FfiStatus::InvalidArgument as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INVALID_UTF8",
            i64::from(FfiStatus::InvalidUtf8 as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_NAVIGATION_BLOCKED",
            i64::from(FfiStatus::NavigationBlocked as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_TAB_NOT_FOUND",
            i64::from(FfiStatus::TabNotFound as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_SERIALIZATION",
            i64::from(FfiStatus::SerializationError as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_INTERNAL",
            i64::from(FfiStatus::InternalError as i32),
        ),
        (
            "BROWSER_APP_FFI_ERR_PANIC",
            i64::from(FfiStatus::Panic as i32),
        ),
    ] {
        let expected_suffix = format!("){value})");
        assert!(
            header
                .lines()
                .any(|line| line.contains(macro_name) && line.contains(&expected_suffix)),
            "C99 header missing constant `{macro_name}` with value `{value}`"
        );
    }
}
