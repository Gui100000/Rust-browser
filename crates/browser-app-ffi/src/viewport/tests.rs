use std::ffi::{CStr, c_char};
use std::ptr;

use browser_app::DeviceClass;

use super::render::{FFI_VIEWPORT_RGBA_SCRATCH, browser_app_render_viewport_rgba_into};
use super::*;
use crate::string_ffi::browser_app_string_free;
use crate::types::{
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_DESKTOP, BROWSER_APP_HOST_IOS, BROWSER_APP_MODE_GUI,
    BROWSER_APP_ORIENTATION_LANDSCAPE, BrowserAppHandle, FfiStatus,
};
use crate::{browser_app_create, browser_app_destroy};

fn take_json(ptr: *mut c_char) -> serde_json::Value {
    assert!(!ptr.is_null());
    // SAFETY: `ptr` was allocated by `write_json_string`.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("valid UTF-8 JSON")
        .to_owned();
    // SAFETY: `ptr` was allocated by this FFI library and has not been freed.
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("valid JSON payload")
}

#[test]
fn viewport_geometry_reports_shortest_side_breakpoints_and_preserves_landscape_classes() {
    // 1. Android & iOS landscape tablet (820x1180 -> 1180x820) preserves Tablet + DeviceClass::Tablet.
    for host in [BROWSER_APP_HOST_ANDROID, BROWSER_APP_HOST_IOS] {
        let mut handle: *mut BrowserAppHandle = ptr::null_mut();
        assert_eq!(
            unsafe { browser_app_create(host, BROWSER_APP_MODE_GUI, 820, 1180, 2.0, &mut handle) },
            FfiStatus::Ok as i32
        );
        assert!(!handle.is_null());
        let mut geom_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            unsafe {
                browser_app_update_viewport_geometry_json(
                    handle,
                    820,
                    1180,
                    2.0,
                    24,
                    0,
                    20,
                    0,
                    BROWSER_APP_ORIENTATION_LANDSCAPE,
                    &mut geom_ptr,
                )
            },
            FfiStatus::Ok as i32
        );
        let geom = take_json(geom_ptr);
        assert_eq!(geom["orientation"], "landscape");
        assert_eq!(geom["layout"]["form_factor"], "tablet");
        assert_eq!(geom["layout"]["mode"], "tablet_split_view");
        assert!(geom["touch_target_min_px"].as_u64().unwrap_or(0) >= 44);
        assert_eq!(
            geom["breakpoints"]["classification_basis"],
            "shortest_logical_side"
        );
        assert_eq!(geom["breakpoints"]["phone_max_shortest_side_px"], 599);
        assert_eq!(geom["breakpoints"]["tablet_min_shortest_side_px"], 600);
        assert_eq!(geom["breakpoints"]["tablet_max_shortest_side_px"], 899);
        assert_eq!(geom["breakpoints"]["desktop_min_shortest_side_px"], 900);
        // Legacy width keys preserved for backward compatibility.
        assert_eq!(geom["breakpoints"]["phone_max_width_px"], 599);
        assert_eq!(geom["breakpoints"]["tablet_min_width_px"], 600);
        assert_eq!(geom["breakpoints"]["tablet_max_width_px"], 1023);
        assert_eq!(geom["breakpoints"]["desktop_min_width_px"], 1024);

        // SAFETY: `handle` is live and non-null.
        let handle_ref = unsafe { handle.as_ref() }.expect("non-null handle");
        assert_eq!(handle_ref.app.device_class(), DeviceClass::Tablet);

        assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
    }

    // 2. Landscape phone (844x390) stays PhoneCompactSinglePane with BottomReachableBar.
    let mut phone_handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                390,
                844,
                3.0,
                &mut phone_handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!phone_handle.is_null());
    let mut phone_geom_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                phone_handle,
                390,
                844,
                3.0,
                0,
                44,
                21,
                44,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
                &mut phone_geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let phone_geom = take_json(phone_geom_ptr);
    assert_eq!(phone_geom["layout"]["form_factor"], "phone");
    assert_eq!(phone_geom["layout"]["mode"], "phone_compact_single_pane");
    assert_eq!(
        phone_geom["layout"]["chrome_placement"],
        "bottom_reachable_bar"
    );
    assert_eq!(phone_geom["sidebar_visible"], false);
    // SAFETY: `phone_handle` is live and non-null.
    let phone_handle_ref = unsafe { phone_handle.as_ref() }.expect("non-null phone handle");
    assert_eq!(phone_handle_ref.app.device_class(), DeviceClass::Phone);
    assert_eq!(
        unsafe { browser_app_destroy(phone_handle) },
        FfiStatus::Ok as i32
    );

    // 3. Desktop (1440x900) stays DesktopMultiPane.
    let mut desktop_handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_DESKTOP,
                BROWSER_APP_MODE_GUI,
                1440,
                900,
                1.0,
                &mut desktop_handle,
            )
        },
        FfiStatus::Ok as i32
    );
    let mut desktop_geom_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_update_viewport_geometry_json(
                desktop_handle,
                1440,
                900,
                1.0,
                0,
                0,
                0,
                0,
                BROWSER_APP_ORIENTATION_LANDSCAPE,
                &mut desktop_geom_ptr,
            )
        },
        FfiStatus::Ok as i32
    );
    let desktop_geom = take_json(desktop_geom_ptr);
    assert_eq!(desktop_geom["layout"]["form_factor"], "desktop");
    assert_eq!(desktop_geom["layout"]["mode"], "desktop_multi_pane");
    assert_eq!(
        unsafe { browser_app_destroy(desktop_handle) },
        FfiStatus::Ok as i32
    );
}

#[test]
fn dispatch_viewport_text_input_validates_pointers_and_updates_focused_input() {
    let mut out_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_viewport_text_input(ptr::null_mut(), ptr::null(), 0, &mut out_ptr)
        },
        FfiStatus::NullPointer as i32
    );

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());

    assert_eq!(
        unsafe {
            browser_app_dispatch_viewport_text_input(handle, ptr::null(), 0, ptr::null_mut())
        },
        FfiStatus::NullPointer as i32
    );

    // Invalid UTF-8 rejected fail-closed.
    let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let mut invalid_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_viewport_text_input(
                handle,
                invalid_utf8.as_ptr().cast::<c_char>(),
                0,
                &mut invalid_out,
            )
        },
        FfiStatus::InvalidUtf8 as i32
    );
    assert!(invalid_out.is_null());

    // Load a page with an editable <input> and focus it via touch tap.
    {
        // SAFETY: `handle` is live and exclusively borrowed in this single-threaded test.
        let handle_ref = unsafe { handle.as_mut() }
            .expect("browser_app_create should initialize non-null handle");
        handle_ref.app.web_engine_mut().load_html(
            "https://example.test/form",
            "<html><body><input id=\"q\" type=\"text\" value=\"ab\" aria-label=\"Search\"></body></html>",
        );
        handle_ref.app.sync_viewport_accessibility();
    }

    // Before tapping/focusing an input, text input is an unconsumed no-op.
    let noop_text = std::ffi::CString::new("x").expect("valid cstr");
    let mut noop_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_viewport_text_input(handle, noop_text.as_ptr(), 0, &mut noop_out)
        },
        FfiStatus::Ok as i32
    );
    let noop_json = take_json(noop_out);
    assert_eq!(noop_json["consumed"], false);

    // Find the input's center in viewport coordinates and tap it.
    let (tap_x, tap_y, input_node_id) = {
        use browser_app::WebEngineBackend;
        // SAFETY: `handle` is live and non-null.
        let handle_ref = unsafe { handle.as_ref() }
            .expect("browser_app_create should initialize non-null handle");
        let graph = handle_ref
            .app
            .web_engine()
            .semantic_graph_ref()
            .expect("semantic graph should exist");
        let input = graph
            .nodes
            .values()
            .find(|n| n.attributes.get("id").map(String::as_str) == Some("q"))
            .expect("input node should exist");
        let rect = input.bounds.expect("input should have bounds");
        (
            rect.x + rect.width / 2.0,
            rect.y + rect.height / 2.0,
            input.id.0,
        )
    };

    let mut tap_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(handle, tap_x, tap_y, 0, &mut tap_out) },
        FfiStatus::Ok as i32
    );
    let tap_json = take_json(tap_out);
    assert_eq!(tap_json["consumed"], true);
    assert_eq!(tap_json["focused_viewport_node_id"], input_node_id);
    assert_eq!(tap_json["focused_node_editable"], true);

    // Commit UTF-8 text "cd" -> value becomes "abcd".
    let rev_before = unsafe { handle.as_ref() }
        .expect("browser_app_create should initialize non-null handle")
        .accessibility_snapshot_revision;
    let commit_text = std::ffi::CString::new("cd").expect("valid cstr");
    let mut commit_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_dispatch_viewport_text_input(
                handle,
                commit_text.as_ptr(),
                0,
                &mut commit_out,
            )
        },
        FfiStatus::Ok as i32
    );
    let commit_json = take_json(commit_out);
    assert_eq!(commit_json["consumed"], true);
    assert_eq!(commit_json["node_id"], input_node_id);
    assert_eq!(commit_json["value"], "abcd");
    assert!(
        unsafe { handle.as_ref() }
            .expect("browser_app_create should initialize non-null handle")
            .accessibility_snapshot_revision
            > rev_before
    );

    // Apply 1 backspace with NULL text_utf8 -> value becomes "abc".
    let mut del_out: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_dispatch_viewport_text_input(handle, ptr::null(), 1, &mut del_out) },
        FfiStatus::Ok as i32
    );
    let del_json = take_json(del_out);
    assert_eq!(del_json["consumed"], true);
    assert_eq!(del_json["value"], "abc");

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn render_viewport_rgba_into_reuses_pooled_scratch_and_matches_legacy_ffi() {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                240,
                160,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    assert!(!handle.is_null());
    {
        // SAFETY: `handle` is live and exclusively borrowed in this single-threaded test.
        let handle_ref = unsafe { handle.as_mut() }
            .expect("browser_app_create should initialize non-null handle");
        handle_ref.load_html_for_testing(
            "https://example.test/pooled-ffi",
            r#"<html><body><main style="height: 800px;"><button style="width: 100px; height: 32px;">Go</button></main></body></html>"#,
        );
    }

    // Null pointer and zero dimension validation fail closed.
    let mut out_len = 99usize;
    let mut out_w = 99u32;
    let mut out_h = 99u32;
    let mut small_buf = vec![0u8; 16];
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba_into(
                ptr::null_mut(),
                240,
                160,
                small_buf.as_mut_ptr(),
                small_buf.len(),
                &mut out_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::NullPointer as i32
    );
    assert_eq!((out_len, out_w, out_h), (0, 0, 0));

    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba_into(
                handle,
                0,
                160,
                small_buf.as_mut_ptr(),
                small_buf.len(),
                &mut out_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::InvalidArgument as i32
    );

    // Insufficient destination capacity returns InvalidArgument and reports required size.
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba_into(
                handle,
                240,
                160,
                small_buf.as_mut_ptr(),
                small_buf.len(),
                &mut out_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::InvalidArgument as i32
    );
    assert_eq!(out_w, 240);
    assert_eq!(out_h, 160);
    assert_eq!(out_len, 240 * 160 * 4);

    // Caller-reused buffer renders cleanly across repeated steady-size frames and reuses
    // the thread-local scratch allocation without reallocating.
    let mut caller_buf = vec![0u8; out_len];
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba_into(
                handle,
                240,
                160,
                caller_buf.as_mut_ptr(),
                caller_buf.len(),
                &mut out_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::Ok as i32
    );
    let (scratch_ptr_1, scratch_cap_1) = FFI_VIEWPORT_RGBA_SCRATCH.with(|cell| {
        let buf = cell.borrow();
        (buf.as_ptr(), buf.capacity())
    });

    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba_into(
                handle,
                240,
                160,
                caller_buf.as_mut_ptr(),
                caller_buf.len(),
                &mut out_len,
                &mut out_w,
                &mut out_h,
            )
        },
        FfiStatus::Ok as i32
    );
    let (scratch_ptr_2, scratch_cap_2) = FFI_VIEWPORT_RGBA_SCRATCH.with(|cell| {
        let buf = cell.borrow();
        (buf.as_ptr(), buf.capacity())
    });
    assert_eq!(scratch_ptr_1, scratch_ptr_2);
    assert_eq!(scratch_cap_1, scratch_cap_2);

    // Legacy `browser_app_render_viewport_rgba` + `browser_app_bytes_free` remains 100%
    // compatible and produces byte-identical pixels.
    let mut legacy_ptr: *mut u8 = ptr::null_mut();
    let mut legacy_len = 0usize;
    let mut legacy_w = 0u32;
    let mut legacy_h = 0u32;
    assert_eq!(
        unsafe {
            browser_app_render_viewport_rgba(
                handle,
                240,
                160,
                &mut legacy_ptr,
                &mut legacy_len,
                &mut legacy_w,
                &mut legacy_h,
            )
        },
        FfiStatus::Ok as i32
    );
    assert_eq!((legacy_w, legacy_h, legacy_len), (out_w, out_h, out_len));
    assert!(!legacy_ptr.is_null());
    let legacy_slice = unsafe { std::slice::from_raw_parts(legacy_ptr, legacy_len) };
    assert_eq!(caller_buf.as_slice(), legacy_slice);
    assert_eq!(
        unsafe { browser_app_bytes_free(legacy_ptr, legacy_len) },
        FfiStatus::Ok as i32
    );
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}
