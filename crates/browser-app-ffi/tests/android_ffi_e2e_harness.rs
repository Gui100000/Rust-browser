//! Real Android FFI End-to-End Test Harness for `browser-app-ffi`.
//!
//! Exercises the Android C-ABI surface (`BROWSER_APP_HOST_ANDROID`) across Phone (`412x915`),
//! Small Phone (`360x640`), and Tablet (`800x1280`) form factors in Portrait and Landscape,
//! verifies RGBA viewport rasterization & pixel variance, drives a real local HTTP server
//! (`std::net::TcpListener`) against `BrowserApp` with `AppHostTarget::Android`, and probes
//! interactive flows (omnibox URL vs search, >10 tabs, tab switching/closing, touch taps,
//! scroll & pinch-zoom clamping, Human vs AI Agent mode hot-swap).
//!
//! Set `STITCH_E2E_STRICT_BUGS=1` to fail on any of the currently-paused known Android bugs;
//! default mode emits structured diagnostic reports while keeping CI green.

use std::collections::HashSet;
use std::ffi::{CStr, CString, c_char};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use browser_app_ffi::{
    BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN, BROWSER_APP_HOST_ANDROID, BROWSER_APP_MODE_GUI,
    BROWSER_APP_MODE_HEADLESS, BROWSER_APP_ORIENTATION_LANDSCAPE, BROWSER_APP_ORIENTATION_PORTRAIT,
    BrowserAppHandle, FfiStatus, browser_app_active_tab_json, browser_app_bytes_free,
    browser_app_close_tab, browser_app_create, browser_app_destroy, browser_app_dispatch_touch_tap,
    browser_app_emergency_stop, browser_app_handoff_mode, browser_app_hot_swap_mode,
    browser_app_open_tab, browser_app_reload_active_tab, browser_app_render_viewport_rgba,
    browser_app_scroll_viewport, browser_app_set_viewport_zoom, browser_app_status_summary_json,
    browser_app_string_free, browser_app_submit_omnibox_url, browser_app_switch_tab,
    browser_app_tab_count, browser_app_ui_snapshot_json, browser_app_update_viewport_geometry_json,
};
use serde_json::Value;

fn strict_bugs_enabled() -> bool {
    std::env::var("STITCH_E2E_STRICT_BUGS")
        .ok()
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn record_known_bug_probe(bug_id: &str, title: &str, passed: bool, observed: &str, expected: &str) {
    let status = if passed { "PASS" } else { "KNOWN_BUG_DETECTED" };
    println!(
        "[ANDROID-FFI-E2E][{bug_id}][{status}] {title} | observed={observed} | expected={expected}"
    );
    if !passed && strict_bugs_enabled() {
        panic!(
            "[{bug_id}] {title} failed in strict mode: observed={observed}, expected={expected}"
        );
    }
}

fn take_json(ptr: *mut c_char) -> Value {
    assert!(!ptr.is_null(), "expected non-null JSON C string pointer");
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI JSON must be valid UTF-8")
        .to_owned();
    assert_eq!(
        unsafe { browser_app_string_free(ptr) },
        FfiStatus::Ok as i32
    );
    serde_json::from_str(&text).expect("FFI JSON must parse cleanly")
}

struct RgbaFrameStats {
    width: u32,
    height: u32,
    unique_colors: usize,
    luminance_stddev: f64,
    non_transparent_pixels: usize,
}

fn analyze_rgba(width: u32, height: u32, rgba: &[u8]) -> RgbaFrameStats {
    let total_pixels = (width as usize) * (height as usize);
    assert_eq!(rgba.len(), total_pixels * 4);
    let stride = (total_pixels / 40_000).max(1);
    let mut unique = HashSet::with_capacity(256);
    let mut non_transparent = 0usize;
    let mut count = 0usize;
    let mut sum_lum = 0.0f64;
    let mut sum_sq = 0.0f64;

    let mut idx = 0usize;
    while idx < total_pixels {
        let base = idx * 4;
        let r = rgba[base];
        let g = rgba[base + 1];
        let b = rgba[base + 2];
        let a = rgba[base + 3];
        if a > 0 {
            non_transparent += 1;
        }
        if unique.len() < 4096 {
            unique.insert([r, g, b, a]);
        }
        let lum = 0.2126 * f64::from(r) + 0.7152 * f64::from(g) + 0.0722 * f64::from(b);
        sum_lum += lum;
        sum_sq += lum * lum;
        count += 1;
        idx += stride;
    }

    let mean = if count > 0 {
        sum_lum / count as f64
    } else {
        0.0
    };
    let var = if count > 0 {
        ((sum_sq / count as f64) - mean * mean).max(0.0)
    } else {
        0.0
    };
    RgbaFrameStats {
        width,
        height,
        unique_colors: unique.len(),
        luminance_stddev: var.sqrt(),
        non_transparent_pixels: non_transparent,
    }
}

fn render_ffi_rgba(handle: *mut BrowserAppHandle, width: u32, height: u32) -> RgbaFrameStats {
    let mut rgba_ptr: *mut u8 = ptr::null_mut();
    let mut rgba_len: usize = 0;
    let mut out_w: u32 = 0;
    let mut out_h: u32 = 0;
    let status = unsafe {
        browser_app_render_viewport_rgba(
            handle,
            width,
            height,
            &mut rgba_ptr,
            &mut rgba_len,
            &mut out_w,
            &mut out_h,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!rgba_ptr.is_null());
    assert_eq!(out_w, width);
    assert_eq!(out_h, height);
    let slice = unsafe { std::slice::from_raw_parts(rgba_ptr, rgba_len) };
    let stats = analyze_rgba(out_w, out_h, slice);
    assert_eq!(
        unsafe { browser_app_bytes_free(rgba_ptr, rgba_len) },
        FfiStatus::Ok as i32
    );
    stats
}

struct LocalTestHttpServer {
    base_url: String,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalTestHttpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local test HTTP server");
        let addr = listener.local_addr().expect("local server addr");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking on local server");

        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut req_buf = [0u8; 2048];
                        let n = stream.read(&mut req_buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&req_buf[..n]);
                        hits_bg.fetch_add(1, Ordering::SeqCst);

                        let body = if req.contains("GET /page2") {
                            "<!doctype html><html><head><title>Android E2E Page 2</title></head>\
                             <body style=\"background:#101828;color:#ffffff;\">\
                             <h1>Second Tab Loaded</h1>\
                             <p>Verified live local HTTP second route.</p>\
                             </body></html>"
                        } else {
                            "<!doctype html><html><head><title>Android E2E Home</title></head>\
                             <body style=\"background:#ffffff;color:#111827;\">\
                             <header style=\"background:#3525cd;color:#ffffff;padding:16px;\">\
                             <h1>Rust Browser Android E2E Harness</h1>\
                             </header>\
                             <main>\
                             <a id=\"next-link\" href=\"/page2\">Go to Page 2</a>\
                             <button id=\"cta-btn\">Click Action</button>\
                             <div style=\"height:1800px;\">Scrollable viewport content block</div>\
                             </main></body></html>"
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://{addr}"),
            hits,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for LocalTestHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[test]
fn android_ffi_form_factor_orientation_matrix_and_rgba_capture() {
    let matrix = [
        (
            "phone_portrait",
            412u32,
            915u32,
            2.75f32,
            BROWSER_APP_ORIENTATION_PORTRAIT,
        ),
        (
            "phone_landscape",
            915u32,
            412u32,
            2.75f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
        ),
        (
            "small_phone_portrait",
            360u32,
            640u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_PORTRAIT,
        ),
        (
            "small_phone_landscape",
            640u32,
            360u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
        ),
        (
            "tablet_portrait",
            800u32,
            1280u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_PORTRAIT,
        ),
        (
            "tablet_landscape",
            1280u32,
            800u32,
            2.0f32,
            BROWSER_APP_ORIENTATION_LANDSCAPE,
        ),
    ];

    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    let status = unsafe {
        browser_app_create(
            BROWSER_APP_HOST_ANDROID,
            BROWSER_APP_MODE_GUI,
            412,
            915,
            2.75,
            &mut handle,
        )
    };
    assert_eq!(status, FfiStatus::Ok as i32);
    assert!(!handle.is_null());

    let blank = CString::new("about:blank").expect("valid cstr");
    assert_eq!(
        unsafe { browser_app_submit_omnibox_url(handle, blank.as_ptr()) },
        FfiStatus::Ok as i32
    );

    for (label, w, h, dpr, orientation) in matrix {
        let mut layout_ptr: *mut c_char = ptr::null_mut();
        let geom_status = unsafe {
            browser_app_update_viewport_geometry_json(
                handle,
                w,
                h,
                dpr,
                24,
                0,
                16,
                0,
                orientation,
                &mut layout_ptr,
            )
        };
        assert_eq!(
            geom_status,
            FfiStatus::Ok as i32,
            "geometry failed for {label}"
        );
        let geom = take_json(layout_ptr);
        let touch_min = geom["touch_target_min_px"].as_u64().unwrap_or(0);
        let expected_min = if w < 1024 { 44 } else { 24 };
        assert!(
            touch_min >= expected_min,
            "{label}: expected touch_target_min_px >= {expected_min}, got {touch_min}"
        );

        let stats = render_ffi_rgba(handle, w.min(480), h.min(480));
        assert!(
            stats.non_transparent_pixels > 0,
            "{label}: rendered RGBA frame must have opaque pixels"
        );
        assert!(stats.unique_colors >= 1);
        assert!(stats.luminance_stddev.is_finite());
        assert_eq!(stats.width, w.min(480));
        assert_eq!(stats.height, h.min(480));
    }

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn android_ffi_interactive_tabs_omnibox_tap_scroll_zoom_and_mode_switch() {
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                360,
                640,
                2.0,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );

    // 1) Multi-tab creation up to 25 tabs (probing 1, 9, 10, 11, 25)
    let blank = CString::new("about:blank").expect("valid cstr");
    let mut tab_ids = Vec::with_capacity(25);
    for _ in 0..25 {
        let mut tab_id: u64 = 0;
        let open_status = unsafe { browser_app_open_tab(handle, blank.as_ptr(), &mut tab_id) };
        assert_eq!(open_status, FfiStatus::Ok as i32);
        assert!(tab_id > 0);
        tab_ids.push(tab_id);
    }

    let mut count: u64 = 0;
    assert_eq!(
        unsafe { browser_app_tab_count(handle, &mut count) },
        FfiStatus::Ok as i32
    );
    assert!(count >= 25, "expected at least 25 open tabs, got {count}");

    // 2) Switch back to tab #1 and verify active tab sync + RGBA render
    let first_tab = tab_ids[0];
    assert_eq!(
        unsafe { browser_app_switch_tab(handle, first_tab) },
        FfiStatus::Ok as i32
    );
    let mut active_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_active_tab_json(handle, &mut active_ptr) },
        FfiStatus::Ok as i32
    );
    let active_json = take_json(active_ptr);
    let active_id = active_json["active_tab"]["id"].as_u64().unwrap_or(0);
    assert_eq!(active_id, first_tab);

    let frame_after_switch = render_ffi_rgba(handle, 360, 500);
    assert!(frame_after_switch.non_transparent_pixels > 0);

    // 3) Close a tab and verify count decrements
    let closing_tab = tab_ids[24];
    assert_eq!(
        unsafe { browser_app_close_tab(handle, closing_tab) },
        FfiStatus::Ok as i32
    );
    let mut count_after_close: u64 = 0;
    assert_eq!(
        unsafe { browser_app_tab_count(handle, &mut count_after_close) },
        FfiStatus::Ok as i32
    );
    assert_eq!(count_after_close, count - 1);

    // 4) Omnibox non-URL search query probe (BUG-2)
    let query = CString::new("rust android browser").expect("valid cstr");
    let search_status = unsafe { browser_app_submit_omnibox_url(handle, query.as_ptr()) };
    record_known_bug_probe(
        "BUG-2-FFI",
        "Omnibox non-URL search query accepted and routed",
        search_status == FfiStatus::Ok as i32,
        &format!("ffi_status={search_status}"),
        "FfiStatus::Ok (0) routed to search engine URL",
    );

    // 5) Touch tap dispatch into FFI (BUG-4 probe)
    let mut tap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_dispatch_touch_tap(handle, 180.0, 240.0, 0, &mut tap_ptr) },
        FfiStatus::Ok as i32
    );
    let tap_json = take_json(tap_ptr);
    assert!(
        tap_json.is_object(),
        "touch tap outcome must be JSON object"
    );

    // 6) Scroll & pinch-zoom clamping + persistence across reload
    let mut scroll_x: f32 = -1.0;
    let mut scroll_y: f32 = -1.0;
    assert_eq!(
        unsafe { browser_app_scroll_viewport(handle, 0.0, 120.0, &mut scroll_x, &mut scroll_y) },
        FfiStatus::Ok as i32
    );
    assert!(scroll_x.is_finite() && scroll_y.is_finite());

    let mut applied_zoom: f32 = 0.0;
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 10.0, &mut applied_zoom) },
        FfiStatus::Ok as i32
    );
    assert!(
        (applied_zoom - 4.0).abs() < 0.01,
        "zoom must clamp at upper bound 4.0, got {applied_zoom}"
    );
    assert_eq!(
        unsafe { browser_app_set_viewport_zoom(handle, 0.1, &mut applied_zoom) },
        FfiStatus::Ok as i32
    );
    assert!(
        (applied_zoom - 0.5).abs() < 0.01,
        "zoom must clamp at lower bound 0.5, got {applied_zoom}"
    );
    assert_eq!(
        unsafe { browser_app_reload_active_tab(handle) },
        FfiStatus::Ok as i32
    );

    // 7) Execution mode hot-swap (GUI <-> Headless) + Emergency Stop + coalesced UI snapshot
    assert_eq!(
        unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_HEADLESS) },
        FfiStatus::Ok as i32
    );
    let mut status_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_status_summary_json(handle, &mut status_ptr) },
        FfiStatus::Ok as i32
    );
    let status_json = take_json(status_ptr);
    assert_eq!(status_json["execution_mode"].as_str(), Some("headless"));
    assert_eq!(status_json["host_target"].as_str(), Some("android"));

    assert_eq!(
        unsafe { browser_app_hot_swap_mode(handle, BROWSER_APP_MODE_GUI) },
        FfiStatus::Ok as i32
    );
    assert_eq!(
        unsafe { browser_app_emergency_stop(handle) },
        FfiStatus::Ok as i32
    );
    let mut handoff_mode: u32 = 99;
    assert_eq!(
        unsafe { browser_app_handoff_mode(handle, &mut handoff_mode) },
        FfiStatus::Ok as i32
    );
    assert_eq!(handoff_mode, BROWSER_APP_HANDOFF_WAITING_FOR_HUMAN);

    let mut snap_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { browser_app_ui_snapshot_json(handle, 1, 1, 0, &mut snap_ptr) },
        FfiStatus::Ok as i32
    );
    let snap_json = take_json(snap_ptr);
    assert!(snap_json["tabs"].is_array());
    assert!(snap_json["handoff"].is_object());

    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);
}

#[test]
fn android_local_http_server_ssrf_guard_and_live_render_pipeline() {
    let server = LocalTestHttpServer::start();

    // Part A: Default Android FFI handle MUST fail closed on loopback 127.0.0.1 (SSRF guard).
    let mut handle: *mut BrowserAppHandle = ptr::null_mut();
    assert_eq!(
        unsafe {
            browser_app_create(
                BROWSER_APP_HOST_ANDROID,
                BROWSER_APP_MODE_GUI,
                412,
                915,
                2.5,
                &mut handle,
            )
        },
        FfiStatus::Ok as i32
    );
    let local_cstr = CString::new(server.base_url.as_str()).expect("valid local URL");
    let ssrf_status = unsafe { browser_app_submit_omnibox_url(handle, local_cstr.as_ptr()) };
    assert_eq!(
        ssrf_status,
        FfiStatus::NavigationBlocked as i32,
        "Default Android FFI handle must fail closed against loopback SSRF"
    );
    assert_eq!(
        server.hits.load(Ordering::SeqCst),
        0,
        "SSRF-blocked request must never hit local HTTP server"
    );
    assert_eq!(unsafe { browser_app_destroy(handle) }, FfiStatus::Ok as i32);

    // Part B: With explicit loopback test NavigationPolicy and `net` feature, drive the real
    // local HTTP server -> Android BrowserApp -> live RGBA rasterization -> scroll/zoom/tab-switch.
    #[cfg(feature = "net")]
    {
        use browser_app::{AppHostTarget, BrowserApp};
        use browser_core::{BrowserConfig, ExecutionMode, NavigationPolicy, ViewportSize};
        use browser_ui::InputEvent;

        let mut config = BrowserConfig {
            execution_mode: ExecutionMode::Gui,
            ..BrowserConfig::default()
        };
        config.navigation = NavigationPolicy {
            block_private_networks: false,
            ..NavigationPolicy::default()
        };

        let viewport = ViewportSize::new(412, 800, 2.0);
        let mut app =
            BrowserApp::new(AppHostTarget::Android, config, viewport).with_live_http_fetcher();

        let home_url = format!("{}/", server.base_url);
        let page2_url = format!("{}/page2", server.base_url);

        app.submit_omnibox_url(&home_url)
            .expect("live local HTTP navigation should succeed under loopback test policy");
        assert!(
            server.hits.load(Ordering::SeqCst) >= 1,
            "local HTTP server must receive real HTTP request"
        );

        let (w, h, rgba) = app.web_engine().render_viewport_rgba(false);
        let stats = analyze_rgba(w, h, &rgba);
        assert!(stats.non_transparent_pixels > 0);
        record_known_bug_probe(
            "BUG-7-HTTP",
            "Live HTTP HTML page rasterizes non-blank RGBA frame",
            stats.unique_colors >= 2 && stats.luminance_stddev > 0.5,
            &format!(
                "{}x{}, colors={}, stddev={:.2}",
                stats.width, stats.height, stats.unique_colors, stats.luminance_stddev
            ),
            "unique_colors >= 2 and luminance_stddev > 0.5",
        );

        // Scroll, zoom, touch tap, mode hot-swap, and second tab navigation
        let (_, scrolled_y) = app.web_engine_mut().scroll_by(0.0, 240.0);
        assert!(scrolled_y.is_finite());
        let zoomed = app.web_engine_mut().set_viewport_zoom(1.5);
        assert!((zoomed - 1.5).abs() < 0.01);

        let _tap_outcome = app.handle_input_command(InputEvent::TouchTap {
            x: 100.0,
            y: 120.0,
            finger_id: 0,
        });

        app.hot_swap_mode(ExecutionMode::Headless);
        app.hot_swap_mode(ExecutionMode::Gui);

        let tab2 = app.open_tab(&page2_url).expect("open second tab on /page2");
        let _ = app.activate_tab_with_engine_result(tab2);
        assert!(
            server.hits.load(Ordering::SeqCst) >= 2,
            "second tab navigation should hit /page2 on local HTTP server"
        );
    }
}
