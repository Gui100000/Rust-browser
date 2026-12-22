#![forbid(unsafe_code)]
//! Wave 33P integration tests verifying `browser-app` desktop host GPU texture presentation,
//! automatic `CpuRgba` fallback when no GPU surface is attached, and `send_active_page_frame`
//! behavior across `gui-wgpu` and `gui-wgpu,gpu-vello` feature combinations.

#![cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]

use browser_app::desktop_host::{present_active_page_frame_with_buffer, send_active_page_frame};
use browser_app::{AppHostTarget, BrowserApp};
use browser_core::{BrowserConfig, ExecutionMode, ViewportSize};
use browser_ui::{
    FrameSurfaceUpdate, PRIMARY_GPU_VIEWPORT_HANDLE, UiHost, ViewportSurfaceBinding,
    WgpuEguiUiHost, WgpuHostConfig, WgpuHostProxy,
};

#[test]
fn wave_33p_present_active_page_falls_back_to_cpu_rgba_when_no_gpu_surface_attached() {
    let viewport = ViewportSize::new(640, 360, 1.0);
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(AppHostTarget::Desktop, config, viewport);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig::default());
    host.attach_surface(viewport)
        .expect("attach_surface should succeed");

    let mut rgba_buf = Vec::new();
    present_active_page_frame_with_buffer(&app, &mut host, &mut rgba_buf)
        .expect("CPU fallback should succeed when no live GPU surface is attached");

    assert_eq!(host.viewport_textures().cpu_upload_count(), 1);
    assert_eq!(host.viewport_textures().gpu_bind_count(), 0);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::CpuFallback { .. })
    ));
    assert!(!rgba_buf.is_empty());

    // Presenting a FramePayloadRef::GpuTexture update directly onto the host transitions the
    // active binding to GpuZeroCopy and increments gpu_bind_count.
    let gpu_update = FrameSurfaceUpdate::gpu_texture(
        viewport,
        PRIMARY_GPU_VIEWPORT_HANDLE,
        Vec::new(),
        Some(99),
    );
    host.present_frame(&gpu_update)
        .expect("GpuTexture frame update should succeed");
    assert_eq!(host.viewport_textures().gpu_bind_count(), 1);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::GpuZeroCopy { handle_id, .. })
            if handle_id == PRIMARY_GPU_VIEWPORT_HANDLE
    ));
}

#[test]
fn wave_33p_send_active_page_frame_records_valid_rgba_fallback_on_recording_proxy() {
    let viewport = ViewportSize::new(640, 360, 1.0);
    let config = BrowserConfig {
        execution_mode: ExecutionMode::Gui,
        ..BrowserConfig::default()
    };
    let app = BrowserApp::new(AppHostTarget::Desktop, config, viewport);
    let proxy = WgpuHostProxy::recording();

    send_active_page_frame(&app, &proxy)
        .expect("send_active_page_frame should succeed via recording proxy");
    let frames = proxy.drain_recorded_frames();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].viewport, viewport);
    assert!(frames[0].width > 0 && frames[0].height > 0);
    assert_eq!(
        frames[0].rgba_bytes.len(),
        (frames[0].width as usize) * (frames[0].height as usize) * 4
    );
}
