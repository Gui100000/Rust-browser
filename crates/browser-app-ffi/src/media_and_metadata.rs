//! Panic-safe C-ABI entrypoints for the **Universal File Metadata & Properties Inspector** and
//! **Post-Capture Screenshot & Video Editor + Universal Export**.

use std::ffi::c_char;
use std::ptr;
use std::slice;

use browser_app::{
    AgentError, ConversionRoute, FpsAdjustment, MAX_CONVERSION_INPUT_BYTES, MediaEditRequest,
    MediaFormat, MediaMetadata, ResampleFilter, ResizeSpec, ZoomAdjustment, decode_base64_bounded,
    encode_base64,
};
use browser_core::{ActorIdentity, TrustLevel};
use serde_json::{Value, json};

use crate::string_ffi::{read_c_str_utf8, write_json_string};
use crate::types::{BrowserAppHandle, FfiStatus, run_ffi_boundary};

fn parse_media_format_value(val: &Value) -> Result<MediaFormat, FfiStatus> {
    if let Ok(fmt) = serde_json::from_value::<MediaFormat>(val.clone()) {
        return Ok(fmt);
    }
    if let Some(raw) = val.as_str()
        && let Some(fmt) = MediaFormat::from_extension(raw.trim())
    {
        return Ok(fmt);
    }
    Err(FfiStatus::InvalidArgument)
}

/// Inspects arbitrary file bytes using `FileMetadataInspector`, updates the active
/// `HeadlessUiShell::metadata_inspector()` state (including `extension_mismatch` spoofing
/// warnings and `AccessibilitySnapshot`), records redacted audit and action-log entries, and
/// serializes the resulting `FileMetadataReport` as a UTF-8 JSON string into `out_json`.
///
/// - `file_name_utf8` and `source_label_utf8` are optional (pass `NULL` to omit).
/// - Fails closed with [`FfiStatus::NullPointer`] if `handle`, `data_ptr`, or `out_json` is null.
/// - Fails closed with [`FfiStatus::InvalidArgument`] if `data_len` exceeds
///   `MAX_CONVERSION_INPUT_BYTES`.
/// - On success, writes a heap-allocated NUL-terminated UTF-8 JSON string into `out_json` that
///   the caller must free with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `data_ptr` must be null or valid for reads of `data_len` contiguous bytes.
/// - `file_name_utf8` and `source_label_utf8` must each be null or a valid pointer to a
///   NUL-terminated UTF-8 C string.
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_inspect_file_metadata_json(
    handle: *mut BrowserAppHandle,
    data_ptr: *const u8,
    data_len: usize,
    file_name_utf8: *const c_char,
    source_label_utf8: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_json.is_null() {
            // SAFETY: `out_json` was verified non-null and writable per the safety contract.
            unsafe {
                *out_json = ptr::null_mut();
            }
        }
        if handle.is_null() || data_ptr.is_null() || out_json.is_null() {
            return FfiStatus::NullPointer;
        }
        if data_len > MAX_CONVERSION_INPUT_BYTES {
            return FfiStatus::InvalidArgument;
        }

        let file_name = if file_name_utf8.is_null() {
            None
        } else {
            // SAFETY: `file_name_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(file_name_utf8) } {
                Ok(s) => Some(s),
                Err(status) => return status,
            }
        };

        let source_label = if source_label_utf8.is_null() {
            None
        } else {
            // SAFETY: `source_label_utf8` was verified non-null and NUL-terminated.
            match unsafe { read_c_str_utf8(source_label_utf8) } {
                Ok(s) => Some(s),
                Err(status) => return status,
            }
        };

        let bytes: &[u8] = if data_len == 0 {
            &[]
        } else {
            // SAFETY: `data_ptr` is non-null and valid for `data_len` bytes per the safety contract.
            unsafe { slice::from_raw_parts(data_ptr, data_len) }
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };
        match handle_ref.app.inspect_file_metadata(
            bytes,
            file_name,
            source_label,
            ActorIdentity::Human,
            TrustLevel::UserDirect,
        ) {
            Ok(report) => {
                handle_ref.bump_accessibility_revision();
                // SAFETY: `out_json` was verified non-null and writable.
                unsafe { write_json_string(serde_json::to_string(&report), out_json) }
            }
            Err(AgentError::Protocol(_)) => FfiStatus::InvalidArgument,
            Err(_) => FfiStatus::InternalError,
        }
    })
}

/// Applies post-capture screenshot/video edits (zoom in/out, pixel crop, dimension resize, video
/// FPS retiming) and universal format export from a JSON request, writing a structured UTF-8 JSON
/// result into `out_json`.
///
/// The JSON request object supports:
/// - `capture_id` (string, optional): references a capture stored in `BrowserApp`'s bounded
///   capture buffer registry; OR
/// - `payload_base64` (string, optional) + `source_format` (string, required when using
///   `payload_base64`, plus optional `source_width`, `source_height`, `source_fps`).
/// - `target_format` (string, required): target export format (e.g. `"png"`, `"ppm"`,
///   `"raw_rgba"`, `"avi_png"`, `"png_frame_sequence"`, `"mp4"`, `"jpeg"`).
/// - `zoom` (object, optional): serialized `ZoomAdjustment`.
/// - `resize` (object, optional): serialized `ResizeSpec`.
/// - `fps_adjustment` (object, optional): serialized `FpsAdjustment`.
/// - `resample_filter` (string, optional): `"nearest_neighbor"` or `"bilinear"`.
/// - `provenance` (string, optional): provenance label.
///
/// On success, writes a JSON object with `ok: true`, `output_base64`, dimensions/FPS/frame
/// counts, `route`, and the attached `metadata_report` (`FileMetadataReport`) into `out_json`.
/// When a mobile/tablet target denies an external codec export fail-closed, writes a structured
/// diagnostic JSON object (`ok: false`, `denied: true`, `route: "mobile_fallback_denied"`,
/// `error: "..."`) into `out_json` and returns [`FfiStatus::Ok`].
///
/// The caller must free `*out_json` with [`browser_app_string_free`](crate::browser_app_string_free).
///
/// # Safety
///
/// - `handle` must be null or a valid, exclusively borrowed pointer from
///   [`browser_app_create`](crate::browser_app_create).
/// - `request_json_utf8` must be null or a valid pointer to a NUL-terminated UTF-8 C string.
/// - `out_json` must be null or a valid, writable pointer to a `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn browser_app_edit_captured_media_json(
    handle: *mut BrowserAppHandle,
    request_json_utf8: *const c_char,
    out_json: *mut *mut c_char,
) -> i32 {
    run_ffi_boundary(|| {
        if !out_json.is_null() {
            // SAFETY: `out_json` was verified non-null and writable per the safety contract.
            unsafe {
                *out_json = ptr::null_mut();
            }
        }
        if handle.is_null() || request_json_utf8.is_null() || out_json.is_null() {
            return FfiStatus::NullPointer;
        }

        // SAFETY: `request_json_utf8` was verified non-null and NUL-terminated.
        let raw_json = match unsafe { read_c_str_utf8(request_json_utf8) } {
            Ok(s) => s,
            Err(status) => return status,
        };
        let req_val: Value = match serde_json::from_str(raw_json) {
            Ok(val) => val,
            Err(_) => return FfiStatus::InvalidArgument,
        };
        let Some(obj) = req_val.as_object() else {
            return FfiStatus::InvalidArgument;
        };

        let Some(target_format_val) = obj.get("target_format") else {
            return FfiStatus::InvalidArgument;
        };
        let target_format = match parse_media_format_value(target_format_val) {
            Ok(fmt) => fmt,
            Err(status) => return status,
        };

        let zoom: Option<ZoomAdjustment> = match obj.get("zoom") {
            None | Some(Value::Null) => None,
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(z) => Some(z),
                Err(_) => return FfiStatus::InvalidArgument,
            },
        };
        let resize: Option<ResizeSpec> = match obj.get("resize") {
            None | Some(Value::Null) => None,
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(r) => Some(r),
                Err(_) => return FfiStatus::InvalidArgument,
            },
        };
        let fps_adjustment: Option<FpsAdjustment> = match obj.get("fps_adjustment") {
            None | Some(Value::Null) => None,
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(f) => Some(f),
                Err(_) => return FfiStatus::InvalidArgument,
            },
        };
        let resample_filter: ResampleFilter = match obj.get("resample_filter") {
            None | Some(Value::Null) => ResampleFilter::Bilinear,
            Some(v) => match serde_json::from_value(v.clone()) {
                Ok(f) => f,
                Err(_) => return FfiStatus::InvalidArgument,
            },
        };

        // SAFETY: `handle` is non-null and exclusively accessible per the safety contract.
        let handle_ref = unsafe { &mut *handle };

        let edit_outcome = if let Some(capture_id) = obj.get("capture_id").and_then(Value::as_str) {
            handle_ref.app.export_captured_media(
                capture_id,
                zoom,
                resize,
                fps_adjustment,
                resample_filter,
                target_format,
                ActorIdentity::Human,
                TrustLevel::UserDirect,
            )
        } else if let Some(payload_b64) = obj.get("payload_base64").and_then(Value::as_str) {
            let Some(source_format_val) = obj.get("source_format") else {
                return FfiStatus::InvalidArgument;
            };
            let source_format = match parse_media_format_value(source_format_val) {
                Ok(fmt) => fmt,
                Err(status) => return status,
            };
            let payload = match decode_base64_bounded(payload_b64, MAX_CONVERSION_INPUT_BYTES) {
                Ok(bytes) => bytes,
                Err(_) => return FfiStatus::InvalidArgument,
            };

            let mut metadata = MediaMetadata::default();
            if let Some(w) = obj.get("source_width").and_then(Value::as_u64) {
                metadata.width = u32::try_from(w).ok();
            }
            if let Some(h) = obj.get("source_height").and_then(Value::as_u64) {
                metadata.height = u32::try_from(h).ok();
            }
            if let Some(fps) = obj.get("source_fps").and_then(Value::as_u64) {
                metadata.fps = u8::try_from(fps).ok();
            }

            let provenance = obj
                .get("provenance")
                .and_then(Value::as_str)
                .unwrap_or("ffi:edit_captured_media");

            let mut request = MediaEditRequest::new(source_format, target_format, payload)
                .with_metadata(metadata)
                .with_resample_filter(resample_filter)
                .with_trust(TrustLevel::UserDirect)
                .with_provenance(provenance)
                .with_device_class(handle_ref.app.device_class());
            if let Some(z) = zoom {
                request = request.with_zoom(z);
            }
            if let Some(r) = resize {
                request = request.with_resize(r);
            }
            if let Some(f) = fps_adjustment {
                request = request.with_fps(f);
            }

            handle_ref.app.edit_captured_media(
                request,
                ActorIdentity::Human,
                TrustLevel::UserDirect,
            )
        } else {
            return FfiStatus::InvalidArgument;
        };

        handle_ref.bump_accessibility_revision();

        let response_json = match edit_outcome {
            Ok(result) => {
                let output_base64 = match &result.route {
                    ConversionRoute::PureRustInProcess => Some(encode_base64(&result.output_bytes)),
                    ConversionRoute::RequiresDesktopConverterFallback { .. } => None,
                };
                json!({
                    "ok": true,
                    "denied": false,
                    "output_base64": output_base64,
                    "source_format": result.source_format,
                    "target_format": result.target_format,
                    "route": result.route,
                    "original_width": result.original_width,
                    "original_height": result.original_height,
                    "final_width": result.final_width,
                    "final_height": result.final_height,
                    "original_fps": result.original_fps,
                    "final_fps": result.final_fps,
                    "original_frame_count": result.original_frame_count,
                    "final_frame_count": result.final_frame_count,
                    "trust": result.trust,
                    "provenance": result.provenance,
                    "metadata_report": result.metadata_report,
                })
            }
            Err(AgentError::TaintDenied(reason)) => json!({
                "ok": false,
                "denied": true,
                "route": "mobile_fallback_denied",
                "error": reason,
            }),
            Err(AgentError::Protocol(_)) => return FfiStatus::InvalidArgument,
            Err(_) => return FfiStatus::InternalError,
        };

        // SAFETY: `out_json` was verified non-null and writable.
        unsafe { write_json_string(serde_json::to_string(&response_json), out_json) }
    })
}
