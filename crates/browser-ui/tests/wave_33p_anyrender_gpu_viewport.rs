#![forbid(unsafe_code)]
//! Wave 33P integration tests for `browser-ui` `WgpuEguiUiHost` offscreen GPU texture wiring,
//! `ViewportTextureStore::gpu_bind_count`, and automatic `CpuRgba` fallback when no GPU surface
//! is attached.

#![cfg(all(
    feature = "gui-wgpu",
    not(any(target_os = "android", target_os = "ios"))
))]

use browser_core::ViewportSize;
use browser_ui::{
    FrameSurfaceUpdate, GpuViewportFramePayload, PRIMARY_GPU_VIEWPORT_HANDLE, UiHost,
    ViewportSurfaceBinding, WgpuEguiUiHost, WgpuHostConfig, WgpuHostProxy,
};

#[test]
fn wave_33p_gpu_texture_update_increments_gpu_bind_count_and_clears_on_detach() {
    let viewport = ViewportSize::new(800, 600, 1.0);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig::default());
    host.attach_surface(viewport)
        .expect("attach_surface should succeed");

    assert_eq!(host.viewport_textures().gpu_bind_count(), 0);
    assert_eq!(host.viewport_textures().cpu_upload_count(), 0);

    let update =
        FrameSurfaceUpdate::gpu_texture(viewport, PRIMARY_GPU_VIEWPORT_HANDLE, Vec::new(), Some(1));
    host.present_frame(&update)
        .expect("GpuTexture frame presentation should succeed");

    assert_eq!(host.viewport_textures().gpu_bind_count(), 1);
    assert_eq!(host.viewport_textures().cpu_upload_count(), 0);
    assert!(matches!(
        host.viewport_textures().active_binding(),
        Some(ViewportSurfaceBinding::GpuZeroCopy {
            handle_id,
            width: 800,
            height: 600,
            ..
        }) if handle_id == PRIMARY_GPU_VIEWPORT_HANDLE
    ));

    host.detach_surface()
        .expect("detach_surface should succeed");
    assert!(host.viewport_textures().active_binding().is_none());
}

#[test]
fn wave_33p_render_offscreen_gpu_viewport_returns_false_without_live_gpu_surface() {
    let viewport = ViewportSize::new(640, 480, 1.0);
    let mut host = WgpuEguiUiHost::new(WgpuHostConfig::default());

    // Detached host returns Ok(false) without invoking callback.
    let mut invoked = false;
    let detached_result = host
        .render_offscreen_gpu_viewport(viewport, 640, 480, Some(1), |_, _, _, _, _, _| {
            invoked = true;
            Ok(())
        })
        .expect("detached host should return Ok(false)");
    assert!(!detached_result);
    assert!(!invoked);
    assert_eq!(host.viewport_textures().gpu_bind_count(), 0);

    // Logically attached host without a live wgpu::Device also returns Ok(false) so callers
    // automatically fall back to CpuRgba.
    host.attach_surface(viewport)
        .expect("attach_surface should succeed");
    let attached_no_gpu_result = host
        .render_offscreen_gpu_viewport(viewport, 640, 480, Some(2), |_, _, _, _, _, _| {
            invoked = true;
            Ok(())
        })
        .expect("no-GPU host should return Ok(false)");
    assert!(!attached_no_gpu_result);
    assert!(!invoked);
    assert_eq!(host.viewport_textures().gpu_bind_count(), 0);
}

#[test]
fn wave_33p_recording_proxy_falls_back_to_cpu_rgba_for_gpu_viewport_payload() {
    let viewport = ViewportSize::new(16, 12, 1.0);
    let proxy = WgpuHostProxy::recording();

    let payload = GpuViewportFramePayload {
        viewport,
        width: 16,
        height: 12,
        frame_sequence: Some(42),
        render_gpu: Box::new(|_, _, _, _, _, _| {
            Err("should not be called on recording proxy".to_owned())
        }),
        fallback_cpu_rgba: Box::new(|| (16, 12, vec![255u8; 16 * 12 * 4])),
    };

    proxy
        .present_gpu_viewport_frame(payload)
        .expect("recording proxy should fall back to CPU RGBA");
    let recorded = proxy.drain_recorded_frames();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].width, 16);
    assert_eq!(recorded[0].height, 12);
    assert_eq!(recorded[0].frame_sequence, Some(42));
    assert_eq!(recorded[0].rgba_bytes.len(), 16 * 12 * 4);
}
