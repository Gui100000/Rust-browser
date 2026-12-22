#![forbid(unsafe_code)]
//! Wave 33P integration tests verifying `anyrender 0.15.1` scene recording parity across
//! `vector-render`, `gpu-vello`, and `--no-default-features` builds.

use web_engine::{
    AutoFallbackRenderer, LayoutViewport, PureRustWebEngine, RenderMode, ScreenshotRenderer,
    WebEngineBackend,
};

#[test]
fn wave_33p_auto_fallback_renderer_produces_deterministic_png_across_modes() {
    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/wave-33p",
        r#"<html><body>
            <h1>Anyrender Scene Parity</h1>
            <p style="color: #0f172a; background-color: #e2e8f0; border-radius: 6px; padding: 8px;">
                Dual GPU and CPU scene recording test.
            </p>
            <button style="width: 140px; height: 36px;">Submit</button>
        </body></html>"#,
    );
    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(480, 320);
    let viewport = LayoutViewport::from_dimensions(480, 320);

    let cpu = AutoFallbackRenderer::new(RenderMode::CpuSoftware)
        .render_png(&graph, Some(&som), viewport)
        .expect("CpuSoftware render succeeds");
    let auto = AutoFallbackRenderer::new(RenderMode::Auto)
        .render_png(&graph, Some(&som), viewport)
        .expect("Auto render succeeds");
    let gpu_fallback = AutoFallbackRenderer::new(RenderMode::GpuVello)
        .render_png(&graph, Some(&som), viewport)
        .expect("GpuVello without live wgpu device falls back to CPU");

    assert_eq!(cpu.width, 480);
    assert_eq!(cpu.height, 320);
    assert_eq!(cpu.mode_used, RenderMode::CpuSoftware);
    assert_eq!(auto.mode_used, RenderMode::CpuSoftware);
    assert_eq!(gpu_fallback.mode_used, RenderMode::CpuSoftware);
    assert_eq!(cpu.png_bytes, auto.png_bytes);
    assert_eq!(cpu.png_bytes, gpu_fallback.png_bytes);
    assert_eq!(cpu.som_marker_count, som.items.len());
}

#[cfg(feature = "vector-render")]
#[test]
fn wave_33p_paint_scene_vector_matches_cpu_software_renderer_pixels() {
    use anyrender::ImageRenderer;
    use anyrender_vello_cpu::VelloCpuImageRenderer;
    use web_engine::{CpuSoftwareRenderer, MAX_RENDER_DIMENSION};

    let mut engine = PureRustWebEngine::new();
    engine.load_html(
        "https://example.org/scene-parity",
        r#"<html><body>
            <div style="background-color: #dbeafe; border: 2px solid #2563eb; border-radius: 12px; padding: 12px;">
                <a href="https://example.org/docs">Read Docs</a>
            </div>
        </body></html>"#,
    );
    let graph = engine.extract_semantic_graph();
    let som = engine.capture_set_of_mark(320, 200);
    let viewport = LayoutViewport::from_dimensions(320, 200);

    let (w_cpu, h_cpu, rgba_cpu, som_cpu) =
        CpuSoftwareRenderer::new().rasterize_rgba(&graph, Some(&som), viewport);

    let mut direct_renderer = VelloCpuImageRenderer::new(w_cpu, h_cpu);
    let mut direct_rgba = vec![0u8; (w_cpu as usize) * (h_cpu as usize) * 4];
    let mut direct_som = 0usize;
    direct_renderer.render(
        |scene| {
            let (w, h, count) = web_engine::paint_scene_vector(
                scene,
                MAX_RENDER_DIMENSION,
                &graph,
                Some(&som),
                viewport,
                0.0,
                0.0,
                1.0,
            );
            assert_eq!((w, h), (w_cpu, h_cpu));
            direct_som = count;
        },
        &mut direct_rgba,
    );

    assert_eq!(direct_som, som_cpu);
    assert_eq!(direct_rgba.len(), rgba_cpu.len());
    // Both paths paint through `paint_scene_vector` into `VelloCpuImageRenderer`;
    // opaque pixels must match identically (CpuSoftwareRenderer additionally unpremultiplies
    // semi-transparent edge pixels, while opaque pixels have alpha == 255).
    for (a, b) in direct_rgba
        .as_chunks::<4>()
        .0
        .iter()
        .zip(rgba_cpu.as_chunks::<4>().0.iter())
    {
        assert_eq!(a[3], b[3], "alpha channel must match");
        if a[3] == 255 {
            assert_eq!(a, b, "opaque RGBA pixel must match identically");
        }
    }
}
