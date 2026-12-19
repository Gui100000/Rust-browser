//! Integration and adversarial ABI tests for `browser_app_create_with_profile`.

#[cfg(feature = "persistence")]
use std::ffi::CStr;
use std::ffi::{CString, c_char};
use std::ptr;
#[cfg(feature = "persistence")]
use std::sync::atomic::{AtomicU64, Ordering};

use browser_app_ffi::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_HEADLESS, BrowserAppHandle, FfiStatus,
    browser_app_create_with_profile, browser_app_destroy,
};
#[cfg(feature = "persistence")]
use browser_app_ffi::{
    browser_app_open_tab, browser_app_string_free, browser_app_tab_count,
    browser_app_ui_snapshot_json,
};

#[cfg(feature = "persistence")]
static COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(feature = "persistence")]
fn temp_profile_dir(tag: &str) -> std::path::PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "rust-browser-ffi-profile-{tag}-{}-{n}",
        std::process::id()
    ))
}

#[test]
fn create_with_profile_null_out_handle_and_null_profile_dir_and_invalid_inputs() {
    // 1. Null out_handle -> NullPointer.
    let status = unsafe {
        browser_app_create_with_profile(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_HEADLESS,
            390,
            844,
            3.0,
            ptr::null(),
            ptr::null_mut(),
        )
    };
    assert_eq!(status, FfiStatus::NullPointer as i32);

    // 2. Null profile_dir_utf8 -> in-memory fallback (Ok).
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create_with_profile(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_HEADLESS,
            390,
            844,
            3.0,
            ptr::null(),
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!handle.is_null());
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);

    // 3. Invalid UTF-8 -> InvalidUtf8.
    let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let mut handle2: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create_with_profile(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_HEADLESS,
            390,
            844,
            3.0,
            invalid_utf8.as_ptr().cast::<c_char>(),
            &mut handle2,
        )
    };
    assert_eq!(status, FfiStatus::InvalidUtf8 as i32);
    assert!(handle2.is_null());

    // 4. Empty, whitespace, traversal, and control chars -> InvalidArgument.
    for bad in ["", "   ", "../escape", "/tmp/a/../b", "/tmp/bad\u{202E}dir"] {
        let c_bad = CString::new(bad).expect("valid C string");
        let mut h: *mut BrowserAppHandle = ptr::null_mut();
        let st = unsafe {
            browser_app_create_with_profile(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                390,
                844,
                3.0,
                c_bad.as_ptr(),
                &mut h,
            )
        };
        assert_eq!(
            st,
            FfiStatus::InvalidArgument as i32,
            "expected InvalidArgument for {bad:?}"
        );
        assert!(h.is_null());
    }
}

#[cfg(not(feature = "persistence"))]
#[test]
fn create_with_profile_without_persistence_feature_returns_feature_disabled() {
    let dir = CString::new("/tmp/rust-browser-ffi-no-persistence-test").expect("valid C string");
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create_with_profile(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_HEADLESS,
            390,
            844,
            3.0,
            dir.as_ptr(),
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::FeatureDisabled as i32);
    assert!(handle.is_null());
}

#[cfg(feature = "persistence")]
#[test]
fn create_with_profile_persists_tabs_and_stores_across_destroy_and_recreate() {
    let dir = temp_profile_dir("roundtrip");
    let _ = std::fs::remove_dir_all(&dir);
    let c_dir = CString::new(dir.to_str().expect("utf8 path")).expect("valid C string");

    // First session: create with profile, open two tabs, destroy.
    let mut handle1: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create_with_profile(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                412,
                915,
                2.625,
                c_dir.as_ptr(),
                &mut handle1,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle1.is_null());
    assert!(dir.join("tabs.redb").exists());
    assert!(dir.join("audit.redb").exists());
    assert!(dir.join("profile.redb").exists());

    // Initial tab count is 0 because FFI sets ensure_initial_tab: false.
    let mut initial_count: u64 = 99;
    assert_eq!(
        unsafe { browser_app_tab_count(handle1, &mut initial_count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(initial_count, 0);

    let url1 = CString::new("https://example.org/one").expect("valid C string");
    let url2 = CString::new("https://www.rust-lang.org/").expect("valid C string");
    let mut tab1: u64 = 0;
    let mut tab2: u64 = 0;
    assert_eq!(
        unsafe { browser_app_open_tab(handle1, url1.as_ptr(), &mut tab1) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_open_tab(handle1, url2.as_ptr(), &mut tab2) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_destroy(handle1) },
        FfiStatus::Ok as i32
    );

    // Second session: recreate against the same profile directory and verify tabs restored.
    let mut handle2: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create_with_profile(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_HEADLESS,
                412,
                915,
                2.625,
                c_dir.as_ptr(),
                &mut handle2,
            )
        },
        FfiStatus::Ok as i32
    );
    let mut restored_count: u64 = 0;
    assert_eq!(
        unsafe { browser_app_tab_count(handle2, &mut restored_count) },
        FfiStatus::Ok as i32
    );
    assert_eq!(restored_count, 2);

    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_ui_snapshot_json(handle2, 1, 0, 0, &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap = unsafe { CStr::from_ptr(snap_ptr) }
        .to_str()
        .expect("valid UTF-8");
    assert!(snap.contains("https://example.org/one"));
    assert!(snap.contains("https://www.rust-lang.org/"));
    assert_eq!(
        unsafe { browser_app_string_free(snap_ptr) },
        FfiStatus::Ok as i32
    );

    assert_eq!(
        unsafe { browser_app_destroy(handle2) },
        FfiStatus::Ok as i32
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(all(unix, feature = "persistence"))]
#[test]
fn create_with_profile_rejects_symlink_profile_dir() {
    use std::os::unix::fs::symlink;

    let root = temp_profile_dir("symlink");
    let _ = std::fs::remove_dir_all(&root);
    let real_dir = root.join("real");
    let link_dir = root.join("link");
    std::fs::create_dir_all(&real_dir).expect("create real dir");
    symlink(&real_dir, &link_dir).expect("create symlink");

    let c_link = CString::new(link_dir.to_str().expect("utf8 path")).expect("valid C string");
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create_with_profile(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_HEADLESS,
            412,
            915,
            2.625,
            c_link.as_ptr(),
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::InvalidArgument as i32);
    assert!(handle.is_null());

    let _ = std::fs::remove_dir_all(&root);
}
