use std::ffi::{CStr, CString, c_char};
use std::ptr;

use serde_json::Value;

use crate::{
    BROWSER_APP_ACTION_LOG_FORMAT_JSON, BROWSER_APP_ACTION_LOG_FORMAT_NDJSON,
    BROWSER_APP_ACTION_LOG_IMPORT_APPEND, BROWSER_APP_ACTION_LOG_IMPORT_REPLACE,
    BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT, BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
    BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN, BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM,
    BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI, BrowserAppHandle, FfiStatus,
    browser_app_action_log_clear_all, browser_app_action_log_delete_ids,
    browser_app_action_log_export, browser_app_action_log_import,
    browser_app_action_log_query_json, browser_app_ai_inspector_inject_directive,
    browser_app_ai_inspector_pause, browser_app_ai_inspector_resume,
    browser_app_ai_inspector_snapshot_json, browser_app_browsing_drawers_json,
    browser_app_cancel_download, browser_app_clear_history, browser_app_create,
    browser_app_destroy, browser_app_list_preauth_grants_json, browser_app_navigate_tab,
    browser_app_open_tab, browser_app_pending_preauth_json, browser_app_remove_bookmark,
    browser_app_remove_download, browser_app_remove_history_entry, browser_app_restore_checkpoint,
    browser_app_revoke_preauth_grant, browser_app_rollback_agent_steps, browser_app_string_free,
    browser_app_toggle_bookmark,
};

const OK: i32 = FfiStatus::Ok as i32;
const NULL_PTR: i32 = FfiStatus::NullPointer as i32;
const INVALID_ARG: i32 = FfiStatus::InvalidArgument as i32;
const INVALID_UTF8: i32 = FfiStatus::InvalidUtf8 as i32;

fn create_test_handle() -> *mut BrowserAppHandle {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_GUI,
            390,
            844,
            3.0,
            &mut handle,
        )
    };
    assert_eq!(status, OK);
    assert!(!handle.is_null());
    handle
}

fn take_c_string(ptr_str: *mut c_char) -> String {
    assert!(!ptr_str.is_null());
    let text = unsafe { CStr::from_ptr(ptr_str) }
        .to_str()
        .expect("valid UTF-8 C string")
        .to_owned();
    unsafe { browser_app_string_free(ptr_str) };
    text
}

fn take_json(ptr_str: *mut c_char) -> Value {
    let raw = take_c_string(ptr_str);
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("invalid JSON `{raw}`: {e}"))
}

#[test]
fn oversight_functions_reject_null_pointers_fail_closed() {
    let handle = create_test_handle();
    let mut out_ptr: *mut c_char = ptr::null_mut();
    let mut out_u32: u32 = 99;
    let mut out_u64: u64 = 99;
    let valid_cstr = CString::new("valid").unwrap();

    unsafe {
        // Pre-auth
        assert_eq!(
            browser_app_pending_preauth_json(ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_pending_preauth_json(handle, ptr::null_mut()),
            NULL_PTR
        );
        assert_eq!(
            browser_app_list_preauth_grants_json(ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_list_preauth_grants_json(handle, ptr::null_mut()),
            NULL_PTR
        );
        assert_eq!(
            browser_app_revoke_preauth_grant(ptr::null_mut(), valid_cstr.as_ptr(), &mut out_u32),
            NULL_PTR
        );
        assert_eq!(
            browser_app_revoke_preauth_grant(handle, ptr::null(), &mut out_u32),
            NULL_PTR
        );

        // AI Inspector & Rollback
        assert_eq!(
            browser_app_ai_inspector_snapshot_json(ptr::null_mut(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_snapshot_json(handle, ptr::null_mut()),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_pause(ptr::null_mut(), valid_cstr.as_ptr(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_pause(handle, ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_pause(handle, valid_cstr.as_ptr(), ptr::null_mut()),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_resume(ptr::null_mut(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_resume(handle, ptr::null_mut()),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_inject_directive(
                ptr::null_mut(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            NULL_PTR
        );
        assert_eq!(
            browser_app_ai_inspector_inject_directive(handle, ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_rollback_agent_steps(ptr::null_mut(), 1, valid_cstr.as_ptr(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_rollback_agent_steps(handle, 1, ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_restore_checkpoint(ptr::null_mut(), 1, valid_cstr.as_ptr(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_restore_checkpoint(handle, 1, ptr::null(), &mut out_ptr),
            NULL_PTR
        );

        // Action Log
        assert_eq!(
            browser_app_action_log_query_json(
                ptr::null(),
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                ptr::null(),
                &mut out_ptr
            ),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_query_json(
                handle,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                ptr::null(),
                ptr::null_mut()
            ),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_delete_ids(ptr::null_mut(), ptr::null(), 0, &mut out_u64),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_delete_ids(handle, ptr::null(), 2, &mut out_u64),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_clear_all(ptr::null_mut(), &mut out_u64),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_export(
                ptr::null(),
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                &mut out_ptr
            ),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_import(
                ptr::null_mut(),
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_IMPORT_APPEND,
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            NULL_PTR
        );
        assert_eq!(
            browser_app_action_log_import(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_IMPORT_APPEND,
                ptr::null(),
                &mut out_ptr
            ),
            NULL_PTR
        );

        // Browsing Drawers
        assert_eq!(
            browser_app_browsing_drawers_json(ptr::null(), ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_toggle_bookmark(ptr::null_mut(), ptr::null(), &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_remove_bookmark(ptr::null_mut(), 1, &mut out_u32),
            NULL_PTR
        );
        assert_eq!(
            browser_app_remove_history_entry(ptr::null_mut(), 1, &mut out_u32),
            NULL_PTR
        );
        assert_eq!(
            browser_app_clear_history(ptr::null_mut(), &mut out_u64),
            NULL_PTR
        );
        assert_eq!(
            browser_app_cancel_download(ptr::null_mut(), 1, &mut out_ptr),
            NULL_PTR
        );
        assert_eq!(
            browser_app_remove_download(ptr::null_mut(), 1, &mut out_u32),
            NULL_PTR
        );

        browser_app_destroy(handle);
    }
}

#[test]
fn invalid_utf8_discriminants_and_blank_reasons_fail_closed() {
    let handle = create_test_handle();
    let blank = CString::new("   \t ").unwrap();
    let ctrl = CString::new("bad\nreason").unwrap();
    let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let bad_ptr = bad_utf8.as_ptr().cast::<c_char>();
    let mut out_ptr: *mut c_char = ptr::null_mut();
    let mut out_u32: u32 = 0;

    unsafe {
        // Blank & control reasons rejected
        assert_eq!(
            browser_app_revoke_preauth_grant(handle, blank.as_ptr(), &mut out_u32),
            INVALID_ARG
        );
        assert_eq!(
            browser_app_ai_inspector_pause(handle, blank.as_ptr(), &mut out_ptr),
            INVALID_ARG
        );
        assert_eq!(
            browser_app_ai_inspector_inject_directive(handle, ctrl.as_ptr(), &mut out_ptr),
            INVALID_ARG
        );
        let ok_reason = CString::new("ok").unwrap();
        assert_eq!(
            browser_app_rollback_agent_steps(handle, 0, ok_reason.as_ptr(), &mut out_ptr),
            INVALID_ARG
        );
        assert_eq!(
            browser_app_rollback_agent_steps(handle, 1, blank.as_ptr(), &mut out_ptr),
            INVALID_ARG
        );
        assert_eq!(
            browser_app_restore_checkpoint(handle, 1, blank.as_ptr(), &mut out_ptr),
            INVALID_ARG
        );

        // Invalid UTF-8 rejected
        assert_eq!(
            browser_app_ai_inspector_pause(handle, bad_ptr, &mut out_ptr),
            INVALID_UTF8
        );
        assert_eq!(
            browser_app_action_log_query_json(
                handle,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                bad_ptr,
                &mut out_ptr
            ),
            INVALID_UTF8
        );
        assert_eq!(
            browser_app_browsing_drawers_json(handle, bad_ptr, &mut out_ptr),
            INVALID_UTF8
        );

        // Invalid discriminants rejected
        assert_eq!(
            browser_app_action_log_query_json(handle, 99, ptr::null(), &mut out_ptr),
            INVALID_ARG
        );
        assert_eq!(
            browser_app_action_log_export(
                handle,
                99,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                &mut out_ptr
            ),
            INVALID_ARG
        );
        let empty_arr = CString::new("[]").unwrap();
        assert_eq!(
            browser_app_action_log_import(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                99,
                empty_arr.as_ptr(),
                &mut out_ptr
            ),
            INVALID_ARG
        );

        browser_app_destroy(handle);
    }
}

#[test]
fn preauth_and_ai_inspector_round_trip_json() {
    let handle = create_test_handle();
    let url = CString::new("https://example.com").unwrap();
    let mut tab_id: u64 = 0;
    let mut out_ptr: *mut c_char = ptr::null_mut();

    unsafe {
        assert_eq!(browser_app_open_tab(handle, url.as_ptr(), &mut tab_id), OK);

        // Pending pre-auth initially false
        assert_eq!(browser_app_pending_preauth_json(handle, &mut out_ptr), OK);
        let pending = take_json(out_ptr);
        assert_eq!(pending["has_pending"], Value::Bool(false));

        // Pre-auth grants list initially empty
        assert_eq!(
            browser_app_list_preauth_grants_json(handle, &mut out_ptr),
            OK
        );
        let grants = take_json(out_ptr);
        assert_eq!(grants["count"], Value::from(0));

        // Revoking unknown grant returns Ok with out_revoked == 0
        let unknown_id = CString::new("grant-does-not-exist").unwrap();
        let mut revoked: u32 = 1;
        assert_eq!(
            browser_app_revoke_preauth_grant(handle, unknown_id.as_ptr(), &mut revoked),
            OK
        );
        assert_eq!(revoked, 0);

        // AI Inspector snapshot
        assert_eq!(
            browser_app_ai_inspector_snapshot_json(handle, &mut out_ptr),
            OK
        );
        let snap = take_json(out_ptr);
        assert_eq!(snap["is_paused"], Value::Bool(false));
        assert!(snap["activity_stream"].is_array());
        assert!(snap["checkpoints"].is_array());

        // Pause agent
        let pause_reason = CString::new("Inspecting checkout step").unwrap();
        assert_eq!(
            browser_app_ai_inspector_pause(handle, pause_reason.as_ptr(), &mut out_ptr),
            OK
        );
        let _pause_out = take_json(out_ptr);

        assert_eq!(
            browser_app_ai_inspector_snapshot_json(handle, &mut out_ptr),
            OK
        );
        let snap_paused = take_json(out_ptr);
        assert_eq!(snap_paused["is_paused"], Value::Bool(true));

        // Inject directive
        let directive = CString::new("Only read prices, do not submit").unwrap();
        assert_eq!(
            browser_app_ai_inspector_inject_directive(handle, directive.as_ptr(), &mut out_ptr),
            OK
        );
        let _dir_out = take_json(out_ptr);

        // Resume agent
        assert_eq!(browser_app_ai_inspector_resume(handle, &mut out_ptr), OK);
        let _resume_out = take_json(out_ptr);
        assert_eq!(
            browser_app_ai_inspector_snapshot_json(handle, &mut out_ptr),
            OK
        );
        let snap_resumed = take_json(out_ptr);
        assert_eq!(snap_resumed["is_paused"], Value::Bool(false));

        // Rollback with no checkpoints fails cleanly without panicking
        let rb_reason = CString::new("Undo last navigation").unwrap();
        let rb_status =
            browser_app_rollback_agent_steps(handle, 1, rb_reason.as_ptr(), &mut out_ptr);
        if rb_status == OK {
            let _ = take_json(out_ptr);
        } else {
            assert!(out_ptr.is_null());
        }

        // Restore unknown checkpoint fails cleanly without panicking
        let cp_status =
            browser_app_restore_checkpoint(handle, 9999, rb_reason.as_ptr(), &mut out_ptr);
        if cp_status == OK {
            let _ = take_json(out_ptr);
        } else {
            assert!(out_ptr.is_null());
        }

        browser_app_destroy(handle);
    }
}

#[test]
fn action_log_query_delete_clear_export_import_round_trip() {
    let handle = create_test_handle();
    let mut out_ptr: *mut c_char = ptr::null_mut();

    unsafe {
        let url = CString::new("https://example.org").unwrap();
        let mut tab_id: u64 = 0;
        assert_eq!(browser_app_open_tab(handle, url.as_ptr(), &mut tab_id), OK);
        let pause_reason = CString::new("Checking log").unwrap();
        assert_eq!(
            browser_app_ai_inspector_pause(handle, pause_reason.as_ptr(), &mut out_ptr),
            OK
        );
        let _ = take_json(out_ptr);

        for seg in [
            BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
            BROWSER_APP_ACTION_LOG_SEGMENT_HUMAN,
            BROWSER_APP_ACTION_LOG_SEGMENT_AI_AGENT,
            BROWSER_APP_ACTION_LOG_SEGMENT_NON_AGENTIC_LLM,
        ] {
            assert_eq!(
                browser_app_action_log_query_json(handle, seg, ptr::null(), &mut out_ptr),
                OK
            );
            let q = take_json(out_ptr);
            assert!(q["entries"].is_array());
            assert!(q["analysis_report"].is_object());
        }

        assert_eq!(
            browser_app_action_log_export(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                &mut out_ptr
            ),
            OK
        );
        let exported_json = take_c_string(out_ptr);
        assert!(!exported_json.is_empty());

        assert_eq!(
            browser_app_action_log_export(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_NDJSON,
                BROWSER_APP_ACTION_LOG_SEGMENT_ALL,
                &mut out_ptr
            ),
            OK
        );
        let _exported_ndjson = take_c_string(out_ptr);

        let mut removed: u64 = 42;
        assert_eq!(
            browser_app_action_log_delete_ids(handle, ptr::null(), 0, &mut removed),
            OK
        );
        assert_eq!(removed, 0);

        assert_eq!(browser_app_action_log_clear_all(handle, &mut removed), OK);

        let payload_c = CString::new(exported_json).unwrap();
        assert_eq!(
            browser_app_action_log_import(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_IMPORT_REPLACE,
                payload_c.as_ptr(),
                &mut out_ptr
            ),
            OK
        );
        let report_replace = take_json(out_ptr);
        assert!(report_replace.is_object());

        assert_eq!(
            browser_app_action_log_import(
                handle,
                BROWSER_APP_ACTION_LOG_FORMAT_JSON,
                BROWSER_APP_ACTION_LOG_IMPORT_APPEND,
                payload_c.as_ptr(),
                &mut out_ptr
            ),
            OK
        );
        let report_append = take_json(out_ptr);
        assert!(report_append.is_object());

        browser_app_destroy(handle);
    }
}

#[test]
fn browsing_drawers_bookmarks_history_downloads_round_trip() {
    let handle = create_test_handle();
    let mut out_ptr: *mut c_char = ptr::null_mut();
    let mut tab_id: u64 = 0;

    unsafe {
        let url = CString::new("https://rust-lang.org").unwrap();
        assert_eq!(browser_app_open_tab(handle, url.as_ptr(), &mut tab_id), OK);
        let url2 = CString::new("https://docs.rs").unwrap();
        assert_eq!(browser_app_navigate_tab(handle, tab_id, url2.as_ptr()), OK);

        // Toggle bookmark on
        let folder = CString::new("Reading").unwrap();
        assert_eq!(
            browser_app_toggle_bookmark(handle, folder.as_ptr(), &mut out_ptr),
            OK
        );
        let toggled = take_json(out_ptr);
        assert_eq!(toggled["bookmarked"], Value::Bool(true));
        let bookmark_id = toggled["bookmark"]["id"].as_u64().expect("bookmark id");

        // Query browsing drawers with search filter
        let search = CString::new("docs.rs").unwrap();
        assert_eq!(
            browser_app_browsing_drawers_json(handle, search.as_ptr(), &mut out_ptr),
            OK
        );
        let drawers = take_json(out_ptr);
        assert_eq!(drawers["active_tab_bookmarked"], Value::Bool(true));
        assert_eq!(drawers["bookmarks"].as_array().unwrap().len(), 1);

        // Remove bookmark by ID
        let mut removed: u32 = 0;
        assert_eq!(
            browser_app_remove_bookmark(handle, bookmark_id, &mut removed),
            OK
        );
        assert_eq!(removed, 1);

        // History removal & clear
        let mut hist_removed: u32 = 0;
        assert_eq!(
            browser_app_remove_history_entry(handle, 99999, &mut hist_removed),
            OK
        );
        assert_eq!(hist_removed, 0);

        let mut cleared: u64 = 0;
        assert_eq!(browser_app_clear_history(handle, &mut cleared), OK);

        // Download cancel (not found) & remove (not found)
        let cancel_status = browser_app_cancel_download(handle, 99999, &mut out_ptr);
        assert_ne!(cancel_status, OK);
        assert!(out_ptr.is_null());

        let mut dl_removed: u32 = 1;
        assert_eq!(
            browser_app_remove_download(handle, 99999, &mut dl_removed),
            OK
        );
        assert_eq!(dl_removed, 0);

        browser_app_destroy(handle);
    }
}
